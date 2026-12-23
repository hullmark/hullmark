//! WebAssembly wrapper over `hullmark-core` for the browser checker.
//!
//! This is a placeholder. Bindings will be added later; the crate has no
//! network or file system access.

/// Returns the version of the core library this module was built with.
pub fn core_version() -> &'static str {
    hullmark_core::VERSION
}
