/// Protocol versioning for future compatibility.

use crate::constants::{PROTOCOL_VERSION, PROTOCOL_VERSION_MAJOR, PROTOCOL_VERSION_MINOR};

/// Get the current protocol version
pub fn version() -> u32 {
    PROTOCOL_VERSION
}

/// Get major version
pub fn major() -> u16 {
    PROTOCOL_VERSION_MAJOR
}

/// Get minor version
pub fn minor() -> u16 {
    PROTOCOL_VERSION_MINOR
}

/// Check if a version is compatible
pub fn is_compatible(version: u32) -> bool {
    let major = (version >> 16) as u16;
    let _minor = (version & 0xFFFF) as u16;

    // Only compatible with same major version
    major == PROTOCOL_VERSION_MAJOR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_functions() {
        assert_eq!(version(), (0 << 16) | 1);
        assert_eq!(major(), 0);
        assert_eq!(minor(), 1);
    }

    #[test]
    fn test_compatibility_check() {
        let current = version();
        assert!(is_compatible(current));

        // Different major version should not be compatible
        let incompatible = (1u32 << 16) | 0;
        assert!(!is_compatible(incompatible));
    }
}
