//! IEEE 802.3 CRC-32 (the reflected polynomial used by ZIP and GZIP).

const POLYNOMIAL: u32 = 0xEDB8_8320;

/// Incremental CRC-32 state. Updating with arbitrary chunks is equivalent to
/// updating with their concatenation.
#[derive(Debug, Clone)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u32::from(byte);
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(self.state & 1);
                self.state = (self.state >> 1) ^ (POLYNOMIAL & mask);
            }
        }
    }

    pub const fn finalize(self) -> u32 {
        !self.state
    }
}

/// Compute the CRC-32 of a byte slice.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut state = Crc32::new();
    state.update(bytes);
    state.finalize()
}
