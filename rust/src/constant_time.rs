// Constant-time equality — no branch on secret data.
// Fold XOR across all bytes; any difference sets bits in the accumulator.
pub(crate) fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_values() {
        let a = [0xab; 32];
        assert!(ct_eq(&a, &a));
    }

    #[test]
    fn different_values() {
        let a = [0xab; 32];
        let mut b = a;
        b[31] = 0xac;
        assert!(!ct_eq(&a, &b));
    }

    #[test]
    fn all_zeros_vs_one_bit() {
        let a = [0u8; 32];
        let mut b = [0u8; 32];
        b[0] = 1;
        assert!(!ct_eq(&a, &b));
    }
}
