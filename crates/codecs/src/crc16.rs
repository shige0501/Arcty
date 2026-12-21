//! CRC-16/ARC (reflected polynomial `0xA001`, initial value `0`).
//!
//! LHA uses this CRC for two different purposes: the 16-bit CRC of each
//! member's uncompressed bytes, and the CRC-16 stored in a level-2 `0x00`
//! extended header covering the header itself (with the CRC field zeroed).

const POLYNOMIAL: u16 = 0xA001;

/// Incremental CRC-16/ARC state.
#[derive(Debug, Clone)]
pub struct Crc16 {
    state: u16,
}

impl Default for Crc16 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc16 {
    pub const fn new() -> Self {
        Self { state: 0 }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u16::from(byte);
            for _ in 0..8 {
                let mask = 0u16.wrapping_sub(self.state & 1);
                self.state = (self.state >> 1) ^ (POLYNOMIAL & mask);
            }
        }
    }

    pub const fn finalize(self) -> u16 {
        self.state
    }
}

/// Compute the CRC-16/ARC of a byte slice.
pub fn crc16(bytes: &[u8]) -> u16 {
    let mut state = Crc16::new();
    state.update(bytes);
    state.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_arc_check_value() {
        assert_eq!(crc16(b"123456789"), 0xBB3D);
        assert_eq!(crc16(b""), 0);
    }

    #[test]
    fn incremental_update_matches_one_shot() {
        let data: Vec<u8> = (0..=255).cycle().take(1000).collect();
        let mut state = Crc16::new();
        for chunk in data.chunks(7) {
            state.update(chunk);
        }
        assert_eq!(state.finalize(), crc16(&data));
    }
}
