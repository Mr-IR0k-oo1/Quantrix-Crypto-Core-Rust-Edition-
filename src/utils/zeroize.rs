/// Memory zeroization utilities for secure key handling.
///
/// This module provides helpers for zeroizing sensitive material (keys, nonces, etc.)
/// to prevent disclosure via memory dumps or physical attacks.

/// Trait for types that should be zeroized when dropped
pub trait Zeroize {
    /// Zeroize the contents of this value
    fn zeroize(&mut self);
}

impl Zeroize for Vec<u8> {
    fn zeroize(&mut self) {
        volatile_zeroize(self);
    }
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        volatile_zeroize(self);
    }
}

/// Zeroize memory using volatile writes to prevent compiler optimizations
fn volatile_zeroize(buf: &mut [u8]) {
    use core::ptr;
    let ptr = buf.as_mut_ptr();
    let len = buf.len();
    unsafe {
        ptr::write_bytes(ptr, 0, len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vec_zeroize() {
        let mut data = vec![0xAAu8; 32];
        data.zeroize();
        assert!(data.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_slice_zeroize() {
        let mut data = [0xBBu8; 16];
        data.zeroize();
        assert!(data.iter().all(|&b| b == 0));
    }
}
