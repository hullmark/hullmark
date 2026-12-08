//! Direct dependencies from the dependency graph between components, for
//! SBOMs whose root declares none (such as Syft SBOMs of a directory).
//!
//! The rule: components that depend on other components but on which no
//! component depends (in-degree zero) are taken to be the roots, usually
//! the project itself (`demo-app` in a Rust project). What a root depends
//! on is direct; every other component in the graph is not direct. Roots
//! and components outside the graph stay unknown. If the graph has no
//! root, for example because every component is in a cycle, `direct`
//! stays unknown for all components: there is nothing to tell direct from
//! transitive, and "no direct dependencies" would be a wrong answer.
//!
//! This is a heuristic. Only edges between components count; edges from
//! or to anything else (the scanned directory, files, unknown references)
//! are ignored. If the graph is incomplete, a transitive dependency whose
//! parents are missing becomes a root, and what it depends on is marked
//! direct. Components in a cycle not reached from a root are marked not
//! direct.
//!
//! Packages of operating system package managers (package URL types
//! `deb`, `rpm`, `apk`, `alpm`, `opkg`) are never roots and stay unknown:
//! in a scan of a root file system they are the system, not dependencies
//! of a project, and what they depend on is not direct.
//!
//! The graph is read in two passes over the document, after the
//! components: the first finds the edges into and out of each component,
//! the second marks what the roots depend on. Only a few flags per
//! distinct key are kept, charged to the memory budget, never the edges.

use super::Component;

/// The component depends on another component.
const HAS_OUT: u8 = 1;
/// Another component depends on the component.
const HAS_IN: u8 = 2;
/// A root depends on the component.
const DIRECT: u8 = 4;
/// A package of an operating system package manager.
const SYSTEM: u8 = 8;

/// Package URL types of operating system package managers.
const SYSTEM_TYPES: [&str; 5] = ["deb", "rpm", "apk", "alpm", "opkg"];

/// Bytes kept per component with a key: its place in [`Graph::order`] and
/// its flags.
pub(super) const NODE_COST: usize = size_of::<usize>() + 1;

/// Bytes charged per reference buffered while an entry is read: the
/// node and room for the list to double.
pub(super) const BUFFERED_COST: usize = 2 * size_of::<usize>();

/// The graph between the components of an SBOM, as flags per distinct
/// component key.
pub(super) struct Graph {
    /// Indices of the components that have a key, sorted by key: equal
    /// keys are adjacent and share the flags of the first of them.
    order: Vec<usize>,
    /// Flags, at the position in `order` of the first component of each
    /// key.
    flags: Vec<u8>,
    /// Whether the roots are known (second pass).
    marking: bool,
}

impl Graph {
    /// Indexes the `components` by their `keys` (in the same order).
    pub fn new(keys: &[Option<String>], components: &[Component]) -> Self {
        // Exact capacity: the budget charges one entry per node.
        let mut order = Vec::with_capacity(keys.iter().filter(|k| k.is_some()).count());
        order.extend((0..keys.len()).filter(|&i| keys.get(i).is_some_and(Option::is_some)));
        // Unstable sort: no buffer. The order within equal keys does not
        // matter, as they share their flags.
        order.sort_unstable_by(|&a, &b| key(keys, a).cmp(key(keys, b)));
        let mut graph = Self {
            flags: vec![0; order.len()],
            order,
            marking: false,
        };
        for (first, index) in members(&graph.order, keys) {
            let system = components
                .get(index)
                .and_then(|c| c.purl.as_ref())
                .is_some_and(|purl| SYSTEM_TYPES.contains(&purl.ty()));
            if let Some(flags) = graph.flags.get_mut(first).filter(|_| system) {
                *flags |= SYSTEM;
            }
        }
        graph
    }

    /// Starts the second pass.
    pub fn start_marking(&mut self) {
        self.marking = true;
    }

    /// The node of the component with `name` as its key, if any.
    pub fn node(&self, keys: &[Option<String>], name: &str) -> Option<usize> {
        let position = self.order.partition_point(|&i| key(keys, i) < name);
        let index = *self.order.get(position)?;
        (key(keys, index) == name).then_some(position)
    }

    /// Records the edge `from` depends on `to` (nodes from [`Graph::node`]).
    pub fn edge(&mut self, from: usize, to: usize) {
        let from_flags = self.flags.get(from).copied().unwrap_or(0);
        let update = if !self.marking {
            if let Some(flags) = self.flags.get_mut(from) {
                *flags |= HAS_OUT;
            }
            HAS_IN
        } else if is_root(from_flags) {
            DIRECT
        } else {
            return;
        };
        if let Some(flags) = self.flags.get_mut(to) {
            *flags |= update;
        }
    }

    /// Sets `direct` of the `components` (in the order of their `keys`);
    /// leaves all unchanged if the graph has no root.
    pub fn mark(&self, keys: &[Option<String>], components: &mut [Component]) {
        if !self.flags.iter().any(|&flags| is_root(flags)) {
            return;
        }
        for (first, index) in members(&self.order, keys) {
            let flags = self.flags.get(first).copied().unwrap_or(0);
            if let Some(component) = components.get_mut(index) {
                component.direct =
                    if flags & SYSTEM != 0 || flags & (HAS_IN | HAS_OUT) == 0 || is_root(flags) {
                        None
                    } else if flags & DIRECT != 0 {
                        Some(true)
                    } else {
                        Some(false)
                    };
            }
        }
    }
}

/// Each component in `order` (indices sorted by key), as the position in
/// `order` of the first component with its key (whose flags it shares)
/// and its index.
fn members<'k>(
    order: &'k [usize],
    keys: &'k [Option<String>],
) -> impl Iterator<Item = (usize, usize)> + 'k {
    let mut first = 0;
    order.iter().enumerate().map(move |(position, &index)| {
        if let Some(&previous) = position.checked_sub(1).and_then(|p| order.get(p))
            && key(keys, previous) != key(keys, index)
        {
            first = position;
        }
        (first, index)
    })
}

fn is_root(flags: u8) -> bool {
    flags & HAS_OUT != 0 && flags & (HAS_IN | SYSTEM) == 0
}

fn key(keys: &[Option<String>], index: usize) -> &str {
    keys.get(index).and_then(Option::as_deref).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::purl::Purl;

    fn keys(names: &[&str]) -> Vec<Option<String>> {
        names
            .iter()
            .map(|n| (!n.is_empty()).then(|| (*n).to_owned()))
            .collect()
    }

    /// `direct` for components named by `names` ("" for no key) and
    /// `edges` between names.
    fn direct(names: &[&str], edges: &[(&str, &str)]) -> Vec<Option<bool>> {
        let keys = keys(names);
        let mut components: Vec<Component> = names
            .iter()
            .map(|n| {
                let mut component = Component::new(*n);
                component.purl = Purl::parse(n).ok();
                component
            })
            .collect();
        let mut graph = Graph::new(&keys, &components);
        for marking in [false, true] {
            if marking {
                graph.start_marking();
            }
            for (from, to) in edges {
                if let (Some(from), Some(to)) = (graph.node(&keys, from), graph.node(&keys, to)) {
                    graph.edge(from, to);
                }
            }
        }
        graph.mark(&keys, &mut components);
        components.iter().map(|c| c.direct).collect()
    }

    #[test]
    fn what_roots_depend_on_is_direct() {
        let names = ["app", "a", "b", "c", "outside", ""];
        let edges = [("app", "a"), ("a", "b"), ("app", "c"), ("x", "a")];
        let expected = [None, Some(true), Some(false), Some(true), None, None];
        assert_eq!(direct(&names, &edges), expected);
    }

    #[test]
    fn several_roots() {
        let names = ["a", "b", "shared", "deep", "lib"];
        let edges = [
            ("a", "shared"),
            ("b", "shared"),
            ("b", "lib"),
            ("lib", "deep"),
        ];
        let expected = [None, None, Some(true), Some(false), Some(true)];
        assert_eq!(direct(&names, &edges), expected);
    }

    #[test]
    fn cycles() {
        // A cycle below a root: only the entry point is direct.
        let edges = [("app", "a"), ("a", "b"), ("b", "a")];
        assert_eq!(
            direct(&["app", "a", "b"], &edges),
            [None, Some(true), Some(false)]
        );
        // No root at all: nothing is known.
        let edges = [("a", "b"), ("b", "c"), ("c", "a")];
        assert_eq!(direct(&["a", "b", "c"], &edges), [None, None, None]);
        let edges = [("a", "a")];
        assert_eq!(direct(&["a", "b"], &edges), [None, None]);
        // A separate cycle next to a root is in the graph, not direct.
        let edges = [("app", "a"), ("x", "y"), ("y", "x")];
        assert_eq!(
            direct(&["app", "a", "x", "y"], &edges),
            [None, Some(true), Some(false), Some(false)]
        );
    }

    #[test]
    fn system_packages_are_never_roots_and_stay_unknown() {
        let names = [
            "pkg:deb/debian/bash@5.2",
            "pkg:deb/debian/libc6@2.36",
            "pkg:rpm/fedora/curl@8",
            "pkg:npm/lib@1",
            "app",
            "a",
        ];
        let edges = [
            ("pkg:deb/debian/bash@5.2", "pkg:deb/debian/libc6@2.36"),
            ("pkg:rpm/fedora/curl@8", "pkg:npm/lib@1"),
            ("app", "a"),
            ("app", "pkg:deb/debian/libc6@2.36"),
        ];
        let expected = [None, None, None, Some(false), None, Some(true)];
        assert_eq!(direct(&names, &edges), expected);
        // Only system packages: no root.
        let edges = [("pkg:deb/debian/bash@5.2", "pkg:deb/debian/libc6@2.36")];
        assert_eq!(direct(&names[..2], &edges), [None, None]);
    }

    #[test]
    fn repeated_keys_share_their_flags() {
        let names = ["app", "a", "a", "b"];
        let edges = [("app", "a"), ("a", "b")];
        let expected = [None, Some(true), Some(true), Some(false)];
        assert_eq!(direct(&names, &edges), expected);
    }

    #[test]
    fn no_edges_means_unknown() {
        assert_eq!(direct(&["a", "b"], &[]), [None, None]);
        assert_eq!(direct(&[], &[]), []);
    }
}
