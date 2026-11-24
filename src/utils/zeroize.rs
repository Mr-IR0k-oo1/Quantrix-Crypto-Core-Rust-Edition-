/// Memory zeroization for secure key handling.
///
/// Re-exports the audited `zeroize` crate, which wipes memory with volatile
/// writes plus a compiler fence so the wipe cannot be optimized away. (A plain
/// `ptr::write_bytes` before a drop gives no such guarantee.)
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vec_zeroize() {
        let mut data = vec![0xAAu8; 32];
        data.zeroize();
        // `Vec::zeroize` also truncates the vector after wiping it.
        assert!(data.is_empty());
    }

    #[test]
    fn test_array_zeroize() {
        let mut data = [0xBBu8; 16];
        data.zeroize();
        assert!(data.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_zeroizing_wrapper_derefs() {
        let secret = Zeroizing::new(vec![1u8, 2, 3]);
        assert_eq!(&secret[..], &[1, 2, 3]);
    }
}
