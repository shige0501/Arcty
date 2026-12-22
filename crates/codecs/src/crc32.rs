//! IEEE 802.3 CRC-32 (the reflected polynomial used by ZIP and GZIP).
//!
//! Backed by the safe `crc32fast` API, which selects SIMD / carry-less
//! multiplication implementations at runtime on supported CPUs and falls back
//! to a portable table implementation elsewhere.

/// Incremental CRC-32 state. Updating with arbitrary chunks is equivalent to
/// updating with their concatenation.
#[derive(Clone)]
pub struct Crc32 {
    hasher: crc32fast::Hasher,
}

impl std::fmt::Debug for Crc32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crc32").finish_non_exhaustive()
    }
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Self {
            hasher: crc32fast::Hasher::new(),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    pub fn finalize(self) -> u32 {
        self.hasher.finalize()
    }
}

/// Compute the CRC-32 of a byte slice.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut state = Crc32::new();
    state.update(bytes);
    state.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_known_check_values_and_incremental_updates() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        let mut state = Crc32::new();
        state.update(b"1234");
        state.update(b"56789");
        assert_eq!(state.finalize(), 0xCBF4_3926);
        assert_eq!(crc32(b"hello"), 0x3610_A686);
    }

    #[test]
    fn simd_backend_matches_bitwise_reference_across_boundaries() {
        const POLYNOMIAL: u32 = 0xEDB8_8320;
        fn bitwise(bytes: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &byte in bytes {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ POLYNOMIAL
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        }
        let data: Vec<u8> = (0..1031usize).map(|i| (i * 73 + 19) as u8).collect();
        for length in [
            0usize, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1000, 1031,
        ] {
            let expected = bitwise(&data[..length]);
            assert_eq!(crc32(&data[..length]), expected, "length {length}");
            for split in [0usize, 1, 7, 8, 9, length / 2, length] {
                if split > length {
                    continue;
                }
                let mut state = Crc32::new();
                state.update(&data[..split]);
                state.update(&data[split..length]);
                assert_eq!(state.finalize(), expected, "length {length} split {split}");
            }
        }
    }
}
