//! WebAssembly wrapper over `hullmark-core` for the browser checker.
//!
//! This is a placeholder. Bindings will be added later; the crate has no
//! network or file system access.

/// Returns the version of the core library this module was built with.
pub fn core_version() -> &'static str {
    hullmark_core::VERSION
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_core_version() {
        assert_eq!(super::core_version(), hullmark_core::VERSION);
    }
}
