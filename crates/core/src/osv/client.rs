//! Lookups with the OSV API, through [`Client`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{
    Finding, LookedUp, MAX_BATCH_QUERIES, MAX_MATCHES, MAX_RETAINED_BYTES, MAX_VULNERABILITIES,
    Report, SkipReason, Skipped, Vulnerability, YARN_WORKSPACE_VERSION, parse_batch,
    parse_vulnerability, quote,
};
use crate::error::{Error, Result};
use crate::net::{Client, Fetched, OfflineSource, Origin, Request, Response, cache_warnings};
use crate::sbom::{Component, Ecosystem, Sbom, is_unknown_version};

/// The batch query endpoint of the OSV API.
pub const QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";

/// The prefix of `GET /v1/vulns/{id}`, which returns one record.
pub const VULNS_URL: &str = "https://api.osv.dev/v1/vulns/";

/// Most rounds of `querybatch` requests: the first page and the pages
/// asked for with `page_token`. More pages are an error, not a silent cut.
pub const MAX_PAGES: usize = 10;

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
/// Only package URLs are sent: each component with a package URL that has
/// a version and a supported ecosystem is looked up by that purl,
/// without qualifiers and subpath (canonical form, so npm and Go names
/// keep their case). The product the SBOM describes (see
/// [`crate::sbom::Product::matches`]) and components that are not looked
/// up (see [`SkipReason`]) are listed in [`Report::skipped`]; if
/// more than one component matches the product, a warning says so, and so
/// does a component marked as the product by its `bom-ref` whose package
/// URL has another type, namespace or name than the product's.
/// Components
/// with the same purl share one query, and a vulnerability is one
/// [`Finding`], however many packages it affects.
///
/// 1. `POST` [`QUERYBATCH_URL`] with at most [`super::MAX_BATCH_QUERIES`]
///    purls per request, in sorted order. A query whose result has a
///    `next_page_token` is sent again with that `page_token`, for up to
///    [`MAX_PAGES`] rounds.
/// 2. `GET` [`VULNS_URL`]`{id}` for every different ID, with up to
///    [`MAX_PARALLEL`] requests at once. After the first error no new
///    request starts.
///
/// All requests go through [`Client::get`], so both are cached. Batch
/// responses are cached by the hash of the request body (the sorted purls
/// and page tokens): repeating a check of the same SBOM, also offline,
/// needs no request, while any change to the set of purls asks OSV again.
/// No new request starts after `options.deadline`; one that is running
/// may take up to [`crate::net::DEADLINE`] more.
///
/// # Errors
/// - The errors of [`Client::get`], such as [`Error::OfflineCacheMiss`]
///   when an offline run finds a request that is not cached.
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
    let mut purls: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, component) in sbom.components.iter().enumerate() {
        if let Some(warning) = product_ref_warning(sbom, component) {
            notes.warn(warning);
        }
        match lookup_purl(sbom, component) {
            Ok(purl) => purls.entry(purl).or_default().push(index),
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
    report.checked = purls.values().map(Vec::len).sum();
    report.packages = (purls.into_iter())
        .map(|(purl, components)| LookedUp { purl, components })
        .collect();
    let found = find_ids(client, &report.packages, &deadline, &mut notes)?;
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
/// [`Report::checked`] of its result.
pub fn count_lookups(sbom: &Sbom) -> usize {
    (sbom.components.iter())
        .filter(|c| lookup_purl(sbom, c).is_ok())
        .count()
}

/// The purl to send to OSV for `component` of `sbom`, or why it is
/// skipped.
fn lookup_purl(sbom: &Sbom, component: &Component) -> std::result::Result<String, SkipReason> {
    let product = component.is_product
        || (sbom.product.as_ref()).is_some_and(|product| product.matches(component));
    if product {
        return Err(SkipReason::Product);
    }
    osv_purl(component)
}

/// The purl to send to OSV for a component that is not the product, or
/// why it is skipped.
fn osv_purl(component: &Component) -> std::result::Result<String, SkipReason> {
    let purl = component.purl.as_ref().ok_or(SkipReason::NoPurl)?;
    let version = (purl.version())
        .filter(|v| !is_unknown_version(v))
        .ok_or(SkipReason::NoVersion)?;
    let ecosystem = Ecosystem::from_purl_type(purl.ty());
    if ecosystem == Ecosystem::Npm && version == YARN_WORKSPACE_VERSION {
        return Err(SkipReason::LocalWorkspace);
    }
    if ecosystem.osv_name().is_none() {
        return Err(match ecosystem {
            Ecosystem::Deb | Ecosystem::Rpm | Ecosystem::Apk => SkipReason::DistroNotSupportedYet,
            Ecosystem::CocoaPods => SkipReason::UnsupportedEcosystem,
            _ => SkipReason::TypeNotSupportedYet,
        });
    }
    // The canonical form encodes `?` and `#` inside components, so the
    // first of them starts the qualifiers or the subpath.
    let canonical = purl.to_string();
    let end = canonical.find(['?', '#']).unwrap_or(canonical.len());
    Ok(canonical[..end].to_owned())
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

/// The vulnerability IDs for `packages`, each with the indices of the
/// packages it affects, sorted.
fn find_ids(
    client: &Client,
    packages: &[LookedUp],
    deadline: &Deadline,
    notes: &mut Notes,
) -> Result<BTreeMap<String, Vec<usize>>> {
    let mut found: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut matches = 0usize;
    // Index into `packages` and the page token, if this is a later page.
    let mut pending: Vec<(usize, Option<String>)> =
        (0..packages.len()).map(|i| (i, None)).collect();
    for _ in 0..MAX_PAGES {
        let mut next = Vec::new();
        for chunk in pending.chunks(MAX_BATCH_QUERIES) {
            deadline.check()?;
            let request = Request::post_json(QUERYBATCH_URL, batch_body(packages, chunk))
                .with_max_response_size(BATCH_RESPONSE_LIMIT);
            let fetched = client.get(&request)?;
            let results = parse_batch(&fetched.response.body, chunk.len())?;
            notes.cache(fetched.origin, fetched.cache_error);
            for ((package, _), result) in chunk.iter().zip(results) {
                matches += result.ids.len();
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
                    found.entry(id).or_default().push(*package);
                }
                if let Some(token) = result.next_page_token {
                    next.push((*package, Some(token)));
                }
            }
        }
        pending = next;
        if pending.is_empty() {
            for packages in found.values_mut() {
                packages.sort_unstable();
                packages.dedup();
            }
            return Ok(found);
        }
    }
    Err(limit(format!(
        "more than {MAX_PAGES} pages of querybatch results"
    )))
}

fn limit(message: String) -> Error {
    Error::OsvLimit { message }
}

/// `{"queries":[{"package":{"purl":"..."},"page_token":"..."},...]}`.
fn batch_body(packages: &[LookedUp], queries: &[(usize, Option<String>)]) -> Vec<u8> {
    let mut body = String::from(r#"{"queries":["#);
    for (i, (package, token)) in queries.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        let purl = packages.get(*package).map_or("", |p| p.purl.as_str());
        // `Value`'s `Display` writes a JSON string with escapes.
        body.push_str(&format!(r#"{{"package":{{"purl":{}}}"#, Value::from(purl)));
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
    let fetched = client.get(&request)?;
    let parsed = parse_vulnerability(&fetched.response.body, id)?;
    let size = parsed.vulnerability.retained_bytes();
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
/// component list.
fn product_ref_warning(sbom: &Sbom, component: &Component) -> Option<String> {
    let purl = component.purl.as_ref().filter(|_| component.is_product)?;
    let quoted = quote(&purl.to_string());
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
}

impl Notes {
    fn new(offline: Option<OfflineSource>) -> Self {
        Self {
            offline,
            oldest: None,
            warnings: Vec::new(),
            more: 0,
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
        if cache_error.is_some() {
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
