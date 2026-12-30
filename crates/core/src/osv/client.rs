//! Lookups with the OSV API, through [`Client`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{
    BatchResult, Finding, LookedUp, MAX_BATCH_QUERIES, MAX_MATCHES, MAX_RETAINED_BYTES,
    MAX_VULNERABILITIES, Report, SkipReason, Skipped, Vulnerability, YARN_LOCAL_VERSION, names,
    parse_batch, parse_vulnerability, quote,
};
use crate::error::{Error, Result};
use crate::net::cache::sha256_hex;
use crate::net::{
    Checked, Client, Fetched, OfflineSource, Origin, Request, Response, cache_warnings,
};
use crate::sbom::{Component, Ecosystem, Sbom, SbomFormat, is_unknown_version};
use crate::shown::{label, shown_version, without_qualifiers};

/// The batch query endpoint of the OSV API.
pub const QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";

/// The prefix of `GET /v1/vulns/{id}`, which returns one record.
pub const VULNS_URL: &str = "https://api.osv.dev/v1/vulns/";

/// Most rounds of `querybatch` requests: the first page and the pages
/// asked for with `page_token`. More pages are an error, not a silent cut.
pub const MAX_PAGES: usize = 10;

/// Most package URLs of one lookup that OSV may reject. One that is asked for
/// in two spellings (see [`LookedUp::queries`]) counts once. OSV names one
/// query per response, so each costs a request, or two with two spellings.
pub const MAX_REJECTED: usize = 25;

/// Most `GET /v1/vulns/{id}` requests in flight at once.
pub const MAX_PARALLEL: usize = 8;

/// After this time (15 minutes) a lookup starts no new request and fails.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(15 * 60);

/// Largest `querybatch` response body (16 MiB). It holds only IDs and
/// modification times.
const BATCH_RESPONSE_LIMIT: u64 = 16 * 1024 * 1024;

/// Largest vulnerability record (4 MiB).
const VULN_RESPONSE_LIMIT: u64 = 4 * 1024 * 1024;

const HOST: &str = "api.osv.dev";

/// Warnings beyond this many are counted, not listed.
const MAX_WARNINGS: usize = 20;

/// How a lookup runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Where offline mode was turned on, if it is on; used in the warning
    /// about cached data (see [`cache_warnings`]). The client decides
    /// whether requests are sent.
    pub offline: Option<OfflineSource>,
    /// No new request starts after this time; see [`DEFAULT_DEADLINE`].
    pub deadline: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            offline: None,
            deadline: DEFAULT_DEADLINE,
        }
    }
}

/// Looks up the components of `sbom` in OSV and returns the
/// vulnerabilities that affect them.
///
/// Only package identifiers are sent: each component with a package URL that
/// has a version and a supported ecosystem is looked up by that purl,
/// without qualifiers and subpath (canonical form, so npm names keep their
/// case), or by the name OSV uses (see [`LookedUp::queries`]). For Go, the
/// ecosystem, name and version are sent instead of the purl, because OSV
/// converts the name in a Go purl to lowercase and then misses records with
/// capitals.
/// Names and versions that no published package has, such as a local path or
/// a URL, are not sent ([`SkipReason::NotPublished`]).
///
/// The product the SBOM describes (see [`Sbom::is_product`]) and
/// components that are not looked up (see [`SkipReason`]) are listed in
/// [`Report::skipped`]; if more than one component matches the product, a
/// warning says so, and so does a component marked as the product by its
/// `bom-ref` whose package URL has another type, namespace or name than the
/// product's. Components with the same purl share one query, and a
/// vulnerability is one [`Finding`], however many packages it affects.
///
/// 1. `POST` [`QUERYBATCH_URL`] with at most [`super::MAX_BATCH_QUERIES`]
///    purls per request, in sorted order. A query whose result has a
///    `next_page_token` is sent again with that `page_token`, for up to
///    [`MAX_PAGES`] rounds. If OSV rejects a purl and names it, the request
///    is repeated without it ([`SkipReason::Rejected`]), for up to
///    [`MAX_REJECTED`] purls.
/// 2. `GET` [`VULNS_URL`]`{id}` for every different ID, with up to
///    [`MAX_PARALLEL`] requests at once. After the first error no new
///    request starts.
///
/// All requests go through [`Client::get_checked`], so responses that can be
/// parsed are cached. Batch responses are cached by the hash of the request
/// body (the sorted purls and page tokens): repeating a check of the same
/// SBOM, also offline, needs no request, unless OSV rejected a purl: then the
/// rejected request is sent again. For offline mode, the cache keeps which
/// purl it was. Any change to the set of purls asks OSV again. No new request
/// starts after `options.deadline`; one that is running
/// may take up to [`crate::net::DEADLINE`] more.
///
/// # Errors
/// - The errors of [`Client::get`], such as [`Error::OfflineCacheMiss`]
///   when an offline run finds a request that is not cached.
/// - [`Error::HttpStatus`] with status 400 if OSV rejects a request and does
///   not name the purl, or rejects more than [`MAX_REJECTED`].
/// - [`Error::OsvResponse`] if a response cannot be parsed (see
///   [`super::parse_batch`] and [`super::parse_vulnerability`]).
/// - [`Error::OsvLimit`] if the deadline passes, for more than
///   [`MAX_PAGES`] rounds, more than
///   [`super::MAX_VULNERABILITIES`] different vulnerabilities, more than
///   [`super::MAX_MATCHES`] pairs of a vulnerability and a package URL, or
///   records that hold more than [`super::MAX_RETAINED_BYTES`].
pub fn query(client: &Client, sbom: &Sbom, options: &Options) -> Result<Report> {
    let deadline = Deadline(Instant::now(), options.deadline);
    let mut report = Report::default();
    let mut notes = Notes::new(options.offline);
    let mut packages: BTreeMap<String, LookedUp> = BTreeMap::new();
    for (index, component) in sbom.components.iter().enumerate() {
        if let Some(warning) = product_ref_warning(sbom, component) {
            notes.warn(warning);
        }
        match lookup_purl(sbom, component) {
            Ok(found) => (packages.entry(found.purl.clone()).or_insert(found))
                .components
                .push(index),
            Err(reason) => report.skipped.push(Skipped {
                component: index,
                reason,
            }),
        }
    }
    let products = (report.skipped.iter())
        .filter(|s| s.reason == SkipReason::Product)
        .count();
    if products > 1 {
        notes.warn(format!(
            "{products} components match the product the SBOM describes and were not checked"
        ));
    }
    report.packages = packages.into_values().collect();
    let (found, rejected) = find_ids(client, &report.packages, &deadline, &mut notes)?;
    for (index, package) in report.packages.iter().enumerate() {
        if rejected.contains(&index) {
            (report.skipped).extend(package.components.iter().map(|c| Skipped {
                component: *c,
                reason: SkipReason::Rejected,
            }));
        } else {
            report.checked += package.components.len();
        }
    }
    report.skipped.sort_by_key(|s| s.component);
    let ids: Vec<&str> = found.keys().map(String::as_str).collect();
    let vulns = fetch_all(client, &ids, &deadline, &mut notes)?;
    report.findings = (vulns.into_iter().zip(found.into_values()))
        .map(|(vulnerability, packages)| Finding {
            vulnerability,
            packages,
        })
        .collect();
    report.warnings = notes.into_warnings();
    Ok(report)
}

/// How many components of `sbom` [`query`] looks up: the
/// [`Report::checked`] of its result, unless OSV rejects some.
pub fn count_lookups(sbom: &Sbom) -> usize {
    (sbom.components.iter())
        .filter(|c| lookup_purl(sbom, c).is_ok())
        .count()
}

/// What to ask OSV about `component` of `sbom` (without the index of the
/// component), or why it is skipped.
fn lookup_purl(sbom: &Sbom, component: &Component) -> std::result::Result<LookedUp, SkipReason> {
    if sbom.is_product(component) {
        return Err(SkipReason::Product);
    }
    osv_purl(component)
}

/// [`lookup_purl`] for a component that is not the product.
fn osv_purl(component: &Component) -> std::result::Result<LookedUp, SkipReason> {
    let purl = component.purl.as_ref().ok_or(SkipReason::NoPurl)?;
    let version = (purl.version())
        .filter(|v| !is_unknown_version(v))
        .ok_or(SkipReason::NoVersion)?;
    let ecosystem = Ecosystem::from_purl_type(purl.ty());
    if ecosystem == Ecosystem::Npm && version == YARN_LOCAL_VERSION {
        return Err(SkipReason::LocalPackage);
    }
    if ecosystem.osv_name().is_none() {
        return Err(match ecosystem {
            Ecosystem::Deb | Ecosystem::Rpm | Ecosystem::Apk => SkipReason::DistroNotSupportedYet,
            Ecosystem::CocoaPods => SkipReason::UnsupportedEcosystem,
            _ => SkipReason::TypeNotSupportedYet,
        });
    }
    let queries = names::queries(purl, version, &ecosystem)?;
    // The version of the Go standard library can have more text after it,
    // which must not get into reports if it can be a path.
    let shown = match (shown_version(version), queries.first()) {
        (None, Some(query)) => query.clone(),
        _ => without_qualifiers(purl),
    };
    Ok(LookedUp {
        purl: shown,
        queries,
        components: Vec::new(),
    })
}

/// The start and length of the time a lookup may take.
struct Deadline(Instant, Duration);

impl Deadline {
    /// An error once the deadline has passed.
    fn check(&self) -> Result<()> {
        if self.0.elapsed() < self.1 {
            return Ok(());
        }
        Err(limit(format!(
            "the lookup did not finish within {} seconds",
            self.1.as_secs()
        )))
    }
}

/// The indices of packages.
type Indices = BTreeSet<usize>;

/// A package URL to ask OSV about and the packages it stands for.
type Query<'a> = (&'a str, Vec<usize>);

/// The vulnerability IDs for `packages`, each with the indices of the
/// packages it affects, sorted; and the packages for which OSV rejected
/// every query.
fn find_ids(
    client: &Client,
    packages: &[LookedUp],
    deadline: &Deadline,
    notes: &mut Notes,
) -> Result<(BTreeMap<String, Vec<usize>>, Indices)> {
    let mut queries: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, package) in packages.iter().enumerate() {
        for query in &package.queries {
            queries.entry(query).or_default().push(index);
        }
    }
    let queries: Vec<Query> = queries.into_iter().collect();
    let mut found: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut rejected: Vec<&Query> = Vec::new();
    let mut matches = 0usize;
    // Each query with the page token, if this is a later page.
    let mut pending: Vec<(&Query, Option<String>)> = queries.iter().map(|q| (q, None)).collect();
    for _ in 0..MAX_PAGES {
        let mut next = Vec::new();
        for chunk in pending.chunks(MAX_BATCH_QUERIES) {
            let mut chunk = chunk.to_vec();
            // An answer from before a rejection, with the state before it.
            let mut older = None;
            let results = loop {
                if chunk.is_empty() {
                    break Vec::new();
                }
                deadline.check()?;
                match send_batch(client, &chunk, notes) {
                    Ok(Batch::Results(results)) => break results,
                    Ok(Batch::Rejected(index, answer)) => {
                        if let Some((results, origin)) = answer {
                            older = Some((chunk.clone(), rejected.len(), results, origin));
                        }
                        let (query, token) = chunk.remove(index);
                        rejected.push(query);
                        // With a token, OSV accepted this purl on an earlier
                        // page, so it is not the problem.
                        if token.is_some() || too_many(&rejected) {
                            return Err(bad_request());
                        }
                    }
                    // The run that stored the rejection ended before the next
                    // answer: the older one is better than none.
                    Err(err @ Error::OfflineCacheMiss { .. }) => {
                        let (all, n, results, origin) = older.ok_or(err)?;
                        chunk = all;
                        rejected.truncate(n);
                        notes.cache(origin, None);
                        break results;
                    }
                    Err(err) => return Err(err),
                }
            };
            for ((query, _), result) in chunk.into_iter().zip(results) {
                matches += result.ids.len() * query.1.len();
                if matches > MAX_MATCHES {
                    return Err(limit(format!(
                        "more than {MAX_MATCHES} matches of a vulnerability and a package"
                    )));
                }
                for id in result.ids {
                    if found.len() == MAX_VULNERABILITIES && !found.contains_key(&id) {
                        return Err(limit(format!(
                            "more than {MAX_VULNERABILITIES} different vulnerabilities"
                        )));
                    }
                    found.entry(id).or_default().extend(&query.1);
                }
                if let Some(token) = result.next_page_token {
                    next.push((query, Some(token)));
                }
            }
        }
        pending = next;
        if pending.is_empty() {
            for packages in found.values_mut() {
                packages.sort_unstable();
                packages.dedup();
            }
            // How many queries of each package were rejected.
            let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
            for package in rejected.iter().flat_map(|(_, packages)| packages) {
                *counts.entry(*package).or_default() += 1;
            }
            // A package with another accepted query was checked.
            let rejected = (counts.into_iter())
                .filter(|(i, n)| packages.get(*i).is_some_and(|p| p.queries.len() == *n))
                .map(|(i, _)| i)
                .collect();
            return Ok((found, rejected));
        }
    }
    Err(limit(format!(
        "more than {MAX_PAGES} pages of querybatch results"
    )))
}

fn limit(message: String) -> Error {
    Error::OsvLimit { message }
}

/// OSV rejected a request and we cannot tell which package URL to leave out.
fn bad_request() -> Error {
    Error::HttpStatus {
        host: HOST,
        status: 400,
        retry_after: None,
    }
}

/// Whether OSV rejected more package URLs than [`MAX_REJECTED`]. Two spellings
/// of a name count once, but an SBOM can have more than two.
fn too_many(rejected: &[&Query]) -> bool {
    let names: BTreeSet<String> = (rejected.iter())
        .map(|(query, _)| query.to_ascii_lowercase())
        .collect();
    names.len() > MAX_REJECTED || rejected.len() > 2 * MAX_REJECTED
}

/// The answer to one `querybatch` request.
enum Batch {
    /// One result per query.
    Results(Vec<BatchResult>),
    /// OSV rejected the request because of the query with this index; in
    /// offline mode with the older answer to the same request, if there is one.
    Rejected(usize, Option<(Vec<BatchResult>, Origin)>),
}

/// Sends one `querybatch` request, or takes the answer from the cache.
///
/// The cache holds only usable answers. A rejection is kept as a note, for
/// offline mode only: without it, the shorter request that follows could
/// not be found there. OSV can reject a package URL that it accepted before,
/// or accept it again, so offline mode takes the newer of answer and note.
fn send_batch(
    client: &Client,
    queries: &[(&Query, Option<String>)],
    notes: &mut Notes,
) -> Result<Batch> {
    let body = batch_body(queries);
    let note = format!("osv-rejected-{}", sha256_hex(&body));
    let request = Request::post_json(QUERYBATCH_URL, body)
        .with_max_response_size(BATCH_RESPONSE_LIMIT)
        .with_bad_request_accepted();
    let answer = client.get_checked(&request, |response, _| {
        if response.status == 400 {
            let index = rejected_index(&response.body, queries.len()).ok_or_else(bad_request)?;
            return Ok(Checked::KeepCached(Batch::Rejected(index, None)));
        }
        let results = parse_batch(&response.body, queries.len())?;
        Ok(Checked::Store(Batch::Results(results)))
    });
    let cache = client.cache();
    // The rejected query in the note, if there is a usable one, and its age.
    let noted = || {
        let cache = cache?;
        let (body, age) = cache.load_note(&note, 64).ok()??;
        let origin = Origin::Cache {
            age,
            expired: age >= cache.ttl(),
            source: cache.location().source(),
        };
        Some((rejected_index(&body, queries.len())?, age, origin))
    };
    match answer {
        Ok((batch, fetched)) => {
            if client.is_offline()
                && let Origin::Cache { age, .. } = fetched.origin
                && let Some((index, noted_age, origin)) = noted()
                && noted_age < age
            {
                notes.cache(origin, None);
                let older = match batch {
                    Batch::Results(results) => Some((results, fetched.origin)),
                    Batch::Rejected(..) => None,
                };
                return Ok(Batch::Rejected(index, older));
            }
            notes.cache(fetched.origin, fetched.cache_error);
            if let (Batch::Rejected(index, _), Some(cache)) = (&batch, cache) {
                let stored = cache.store_note(&note, rejection(*index).as_bytes());
                notes.cache(Origin::Network, stored.err());
            }
            Ok(batch)
        }
        Err(Error::OfflineCacheMiss { host }) => {
            let (index, _, origin) = noted().ok_or(Error::OfflineCacheMiss { host })?;
            notes.cache(origin, None);
            Ok(Batch::Rejected(index, None))
        }
        Err(err) => Err(err),
    }
}

/// The part of OSV's error message that names a query.
const REJECTED: &str = "query at index ";

/// The text of a note about a rejection, read by [`rejected_index`].
fn rejection(index: usize) -> String {
    format!("{REJECTED}{index}:")
}

/// The index of the query that OSV rejected, from the untrusted `body` of
/// its answer, such as `{"code":3,"message":"error in query at index 1: rpc
/// error: ..."}`; `None` if there is none or it is not below `queries`.
fn rejected_index(body: &[u8], queries: usize) -> Option<usize> {
    let text = String::from_utf8_lossy(body.get(..1024).unwrap_or(body));
    let (_, rest) = text.split_once(REJECTED)?;
    let (index, _) = rest.split_once(':')?;
    let digits = index.bytes().all(|b| b.is_ascii_digit());
    (index.parse().ok()).filter(|i| digits && *i < queries)
}

/// `{"queries":[{"package":{"purl":"..."},"page_token":"..."},...]}`; see
/// [`names::query_fields`] for the fields that name the package.
fn batch_body(queries: &[(&Query, Option<String>)]) -> Vec<u8> {
    let mut body = String::from(r#"{"queries":["#);
    for (i, ((purl, _), token)) in queries.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push('{');
        body.push_str(&names::query_fields(purl));
        if let Some(token) = token {
            body.push_str(&format!(r#","page_token":{}"#, Value::from(token.as_str())));
        }
        body.push('}');
    }
    body.push_str("]}");
    body.into_bytes()
}

/// A fetched record, its warnings, and where it came from.
type Fetch = (Vulnerability, Vec<String>, Origin, Option<Error>);

/// The records of `ids`, in the same order, fetched by up to
/// [`MAX_PARALLEL`] threads. After the first error no new request starts,
/// and the error of the lowest index is returned.
fn fetch_all(
    client: &Client,
    ids: &[&str],
    deadline: &Deadline,
    notes: &mut Notes,
) -> Result<Vec<Vulnerability>> {
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let retained = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        while !failed.load(Ordering::SeqCst) {
            let index = next.fetch_add(1, Ordering::SeqCst);
            let Some(id) = ids.get(index) else { break };
            let result = deadline
                .check()
                .and_then(|()| fetch_one(client, id, &retained));
            if result.is_err() {
                failed.store(true, Ordering::SeqCst);
            }
            done.push((index, result));
        }
        done
    };
    let mut slots: Vec<Option<Result<Fetch>>> = ids.iter().map(|_| None).collect();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..MAX_PARALLEL.min(ids.len()))
            .map(|_| scope.spawn(work))
            .collect();
        for worker in workers {
            match worker.join() {
                Ok(done) => {
                    for (index, result) in done {
                        if let Some(slot) = slots.get_mut(index) {
                            *slot = Some(result);
                        }
                    }
                }
                // Not a new panic: a worker's panic goes on in this thread.
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
    });
    let mut vulns = Vec::with_capacity(ids.len());
    for slot in slots {
        match slot {
            Some(Ok((vuln, warnings, origin, cache_error))) => {
                warnings.into_iter().for_each(|w| notes.warn(w));
                notes.cache(origin, cache_error);
                vulns.push(vuln);
            }
            Some(Err(err)) => return Err(err),
            None => {}
        }
    }
    if vulns.len() != ids.len() {
        return Err(Error::OsvResponse {
            message: "some vulnerability records were not fetched".to_owned(),
        });
    }
    Ok(vulns)
}

fn fetch_one(client: &Client, id: &str, retained: &AtomicUsize) -> Result<Fetch> {
    // `id` passed `is_valid_id`: letters, digits and `-._:` only.
    let request =
        Request::get(format!("{VULNS_URL}{id}")).with_max_response_size(VULN_RESPONSE_LIMIT);
    let (parsed, fetched) = client.get_checked(&request, |response, _| {
        parse_vulnerability(&response.body, id).map(Checked::Store)
    })?;
    let warnings: usize = parsed.warnings.iter().map(|w| w.len() + 32).sum();
    let size = parsed.vulnerability.retained_bytes() + warnings;
    if retained
        .fetch_add(size, Ordering::SeqCst)
        .saturating_add(size)
        > MAX_RETAINED_BYTES
    {
        return Err(limit(format!(
            "vulnerability records hold more than {MAX_RETAINED_BYTES} bytes"
        )));
    }
    Ok((
        parsed.vulnerability,
        parsed.warnings,
        fetched.origin,
        fetched.cache_error,
    ))
}

/// A warning for a component with a package URL that the SBOM marks as
/// the product ([`Component::is_product`]) when the SBOM cannot confirm
/// it: the product has no valid package URL, or one with another type,
/// namespace or name. The component is skipped as the product all the
/// same. Another version of the product's package gives no warning: the
/// `bom-ref` names the product, and its version may differ in the
/// component list. In SPDX the package itself describes the product, so
/// there is nothing to compare it with.
fn product_ref_warning(sbom: &Sbom, component: &Component) -> Option<String> {
    if matches!(sbom.format, Some(SbomFormat::Spdx(_))) {
        return None;
    }
    let purl = component.purl.as_ref().filter(|_| component.is_product)?;
    let version = component.version.as_deref();
    let quoted = quote(&label(&component.name, version, Some(purl)));
    let Some(product) = sbom.product.as_ref().and_then(|p| p.purl.as_ref()) else {
        return Some(format!(
            "component {quoted} has the product's bom-ref; the product has no package URL; not checked"
        ));
    };
    let same = purl.ty() == product.ty()
        && purl.namespace() == product.namespace()
        && purl.name() == product.name();
    (!same).then(|| {
        format!(
            "component {quoted} has the product's bom-ref but a different package URL; not checked"
        )
    })
}

/// Collects [`Report::warnings`]: dropped values, cache problems and, in
/// offline mode, the age of the oldest cached response.
struct Notes {
    offline: Option<OfflineSource>,
    oldest: Option<Origin>,
    warnings: Vec<String>,
    more: usize,
    /// Whether a cache problem was reported. Another one has the same cause
    /// (one that affects every request, or a directory that is not
    /// writable) and would only name another file.
    cache_problem: bool,
}

impl Notes {
    fn new(offline: Option<OfflineSource>) -> Self {
        Self {
            offline,
            oldest: None,
            warnings: Vec::new(),
            more: 0,
            cache_problem: false,
        }
    }

    fn warn(&mut self, warning: String) {
        if self.warnings.contains(&warning) {
            return;
        }
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(warning);
        } else {
            self.more += 1;
        }
    }

    fn cache(&mut self, origin: Origin, cache_error: Option<Error>) {
        if let Origin::Cache { age, .. } = origin {
            let older = match self.oldest {
                Some(Origin::Cache { age: oldest, .. }) => age > oldest,
                _ => true,
            };
            if older {
                self.oldest = Some(origin);
            }
        }
        if cache_error.is_some() && !self.cache_problem {
            self.cache_problem = true;
            for warning in self.warnings_for(Origin::Network, cache_error) {
                self.warn(warning);
            }
        }
    }

    fn warnings_for(&self, origin: Origin, cache_error: Option<Error>) -> Vec<String> {
        let fetched = Fetched {
            response: Response::default(),
            origin,
            cache_error,
        };
        cache_warnings(HOST, &fetched, self.offline)
    }

    fn into_warnings(self) -> Vec<String> {
        let mut warnings = (self.oldest)
            .map(|origin| self.warnings_for(origin, None))
            .unwrap_or_default();
        warnings.extend(self.warnings);
        if self.more > 0 {
            warnings.push(format!("{} more warnings not shown", self.more));
        }
        warnings
    }
}
