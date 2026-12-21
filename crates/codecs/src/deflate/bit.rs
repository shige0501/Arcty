//! LSB-first bit cursor and public bit reader used by DEFLATE decoding.

use crate::CodecError;

/// A non-owning, copyable bit cursor into a byte slice.
///
/// Bits are consumed least-significant-bit first inside each byte, matching
/// DEFLATE fields. Huffman tables account for the bit-reversed transmission
/// order of canonical codes when decoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub(crate) byte: usize,
    pub(crate) bit: u8,
}

impl Cursor {
    pub(crate) fn available_bits(&self, data: &[u8]) -> usize {
        if self.byte >= data.len() {
            0
        } else {
            (data.len() - self.byte) * 8 - usize::from(self.bit)
        }
    }

    pub(crate) fn peek_bit(&self, data: &[u8], offset: usize) -> Option<u32> {
        if offset >= self.available_bits(data) {
            return None;
        }
        let bit_index = usize::from(self.bit) + offset;
        let byte = data[self.byte + bit_index / 8];
        Some(u32::from((byte >> (bit_index % 8)) & 1))
    }

    pub(crate) fn peek_bits(&self, data: &[u8], count: u8) -> Option<u32> {
        if count > 32 || usize::from(count) > self.available_bits(data) {
            return None;
        }
        let mut value = 0u32;
        for offset in 0..usize::from(count) {
            value |= self.peek_bit(data, offset)? << offset;
        }
        Some(value)
    }

    pub(crate) fn consume_bits(&mut self, count: usize) {
        let total = usize::from(self.bit) + count;
        self.byte += total / 8;
        self.bit = (total % 8) as u8;
    }

    pub(crate) fn read_bits(&mut self, data: &[u8], count: u8) -> Option<u32> {
        let value = self.peek_bits(data, count)?;
        self.consume_bits(usize::from(count));
        Some(value)
    }

    pub(crate) fn align_to_byte(&mut self) {
        if self.bit != 0 {
            self.byte += 1;
            self.bit = 0;
        }
    }
}

/// Public low-level bit reader for tests and future codec building blocks.
///
/// A failed read does not advance the cursor.
#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    data: &'a [u8],
    cursor: Cursor,
}

impl<'a> BitReader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            cursor: Cursor { byte: 0, bit: 0 },
        }
    }

    pub fn available_bits(&self) -> usize {
        self.cursor.available_bits(self.data)
    }

    pub fn is_empty(&self) -> bool {
        self.available_bits() == 0
    }

    /// Read `count` bits LSB-first. `count` must be at most 32.
    pub fn read_bits(&mut self, count: u8) -> Result<u32, CodecError> {
        if count > 32 {
            return Err(CodecError::InvalidBitCount(count));
        }
        self.cursor
            .read_bits(self.data, count)
            .ok_or(CodecError::UnexpectedEof)
    }

    /// Discard the remaining bits in the current byte.
    pub fn align_to_byte(&mut self) {
        self.cursor.align_to_byte();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fields_lsb_first_across_byte_boundaries() {
        let mut reader = BitReader::new(&[0b1011_0100, 0b0000_0011]);
        assert_eq!(reader.read_bits(3).unwrap(), 0b100);
        assert_eq!(reader.read_bits(7).unwrap(), 0b111_0110);
        assert_eq!(reader.read_bits(6).unwrap(), 0);
        assert!(reader.is_empty());
    }

    #[test]
    fn failed_read_leaves_cursor_unchanged_and_alignment_discards_only_padding() {
        let mut reader = BitReader::new(&[0b1111_0010]);
        assert_eq!(reader.read_bits(4).unwrap(), 0b0010);
        assert_eq!(reader.read_bits(5), Err(CodecError::UnexpectedEof));
        assert_eq!(reader.read_bits(33), Err(CodecError::InvalidBitCount(33)));
        assert_eq!(reader.read_bits(4).unwrap(), 0b1111);
        assert!(reader.is_empty());

        let mut reader = BitReader::new(&[0xFF, 0x01]);
        assert_eq!(reader.read_bits(3).unwrap(), 0b111);
        reader.align_to_byte();
        assert_eq!(reader.available_bits(), 8);
        assert_eq!(reader.read_bits(8).unwrap(), 1);
    }

    #[test]
    fn reads_full_32_bit_lsb_field_without_overflow() {
        let mut reader = BitReader::new(&[0x78, 0x56, 0x34, 0x12]);
        assert_eq!(reader.read_bits(32).unwrap(), 0x1234_5678);
        assert_eq!(reader.read_bits(1), Err(CodecError::UnexpectedEof));
    }
}
