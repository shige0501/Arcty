//! IEEE 802.3 CRC-32 (the reflected polynomial used by ZIP and GZIP).

const POLYNOMIAL: u32 = 0xEDB8_8320;

const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0usize;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ POLYNOMIAL
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

const fn make_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let base = make_table();
    let mut index = 0usize;
    while index < 256 {
        tables[0][index] = base[index];
        index += 1;
    }
    let mut level = 1usize;
    while level < 8 {
        let mut index = 0usize;
        while index < 256 {
            let previous = tables[level - 1][index];
            tables[level][index] = (previous >> 8) ^ tables[0][(previous & 0xFF) as usize];
            index += 1;
        }
        level += 1;
    }
    tables
}

static TABLES: [[u32; 256]; 8] = make_tables();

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

    #[allow(clippy::chunks_exact_to_as_chunks)]
    pub fn update(&mut self, bytes: &[u8]) {
        let mut state = self.state;
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let first = u32::from_le_bytes(chunk[0..4].try_into().unwrap()) ^ state;
            let second = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            state = TABLES[7][(first & 0xFF) as usize]
                ^ TABLES[6][((first >> 8) & 0xFF) as usize]
                ^ TABLES[5][((first >> 16) & 0xFF) as usize]
                ^ TABLES[4][(first >> 24) as usize]
                ^ TABLES[3][(second & 0xFF) as usize]
                ^ TABLES[2][((second >> 8) & 0xFF) as usize]
                ^ TABLES[1][((second >> 16) & 0xFF) as usize]
                ^ TABLES[0][(second >> 24) as usize];
        }
        for &byte in chunks.remainder() {
            let index = ((state ^ u32::from(byte)) & 0xFF) as usize;
            state = TABLES[0][index] ^ (state >> 8);
        }
        self.state = state;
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
    fn slicing_by_eight_matches_bitwise_reference_across_boundaries() {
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
