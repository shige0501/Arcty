//! Canonical Huffman codebook construction and symbol decoding.

use std::sync::Arc;

use super::bit::Cursor;
use crate::error::HuffmanError;
use crate::CodecError;

/// Canonical Huffman codebook in DEFLATE's bit-reversed wire order.
#[derive(Debug, Clone, Copy)]
struct FastEntry {
    symbol: u16,
    bits: u8,
}

const FAST_BITS: u8 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;

#[derive(Debug, Clone)]
pub(crate) struct HuffmanTable {
    counts: [u16; 16],
    symbols: Arc<[u16]>,
    /// Direct lookup for codes up to 9 bits, indexed by the next 9 stream
    /// bits in LSB-first order. Longer codes fall back to the canonical walk.
    fast: Arc<[FastEntry]>,
    pub(crate) max_bits: u8,
    pub(crate) symbol_count: usize,
    pub(crate) incomplete: bool,
}

impl HuffmanTable {
    pub(crate) fn empty() -> Self {
        Self {
            counts: [0; 16],
            symbols: Arc::from([]),
            fast: Arc::from([]),
            max_bits: 0,
            symbol_count: 0,
            incomplete: false,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.symbol_count == 0
    }

    /// Build a canonical table. Completeness is policy checked by the caller
    /// because DEFLATE permits one special incomplete distance tree.
    pub(crate) fn from_lengths(lengths: &[u8]) -> Result<Self, HuffmanError> {
        if lengths.len() > u16::MAX as usize {
            return Err(HuffmanError::TooManySymbols);
        }
        let mut counts = [0u16; 16];
        for &length in lengths {
            if length > 15 {
                return Err(HuffmanError::LengthTooLarge(length));
            }
            counts[usize::from(length)] += 1;
        }
        let symbol_count = lengths.len() - usize::from(counts[0]);
        if symbol_count == 0 {
            return Ok(Self::empty());
        }

        let mut left: i32 = 1;
        for count in counts.iter().skip(1) {
            left <<= 1;
            left -= i32::from(*count);
            if left < 0 {
                return Err(HuffmanError::Oversubscribed);
            }
        }
        let incomplete = left > 0;
        let max_bits = (1..=15)
            .rev()
            .find(|&length| counts[length] != 0)
            .unwrap_or(0) as u8;

        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for length in 1..=15 {
            offsets[length] = total;
            total += usize::from(counts[length]);
        }
        let mut next = offsets;
        let mut symbols = vec![0u16; symbol_count];
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                let index = next[usize::from(length)];
                symbols[index] = symbol as u16;
                next[usize::from(length)] += 1;
            }
        }
        let mut fast = vec![FastEntry { symbol: 0, bits: 0 }; FAST_SIZE];
        let mut code = 0u32;
        let mut symbol_pos = 0usize;
        for length in 1..=max_bits {
            let count = usize::from(counts[usize::from(length)]);
            if length <= FAST_BITS {
                for offset in 0..count {
                    let canonical = code + offset as u32;
                    let reversed = canonical.reverse_bits() >> (32 - u32::from(length));
                    let base = reversed as usize;
                    let step = 1usize << length;
                    let entry = FastEntry {
                        symbol: symbols[symbol_pos + offset],
                        bits: length,
                    };
                    let mut index = base;
                    while index < FAST_SIZE {
                        fast[index] = entry;
                        index += step;
                    }
                }
            }
            symbol_pos += count;
            code = (code + count as u32) << 1;
        }
        Ok(Self {
            counts,
            symbols: Arc::from(symbols),
            fast: Arc::from(fast),
            max_bits,
            symbol_count,
            incomplete,
        })
    }

    /// Decode one symbol without advancing the cursor. `Ok(None)` means the
    /// currently buffered input cannot yet decide the symbol.
    pub(crate) fn decode_symbol(
        &self,
        cursor: &Cursor,
        data: &[u8],
    ) -> Result<Option<(u16, u8)>, CodecError> {
        if self.is_empty() {
            return Err(CodecError::InvalidHuffmanCode);
        }
        if !self.fast.is_empty() && cursor.available_bits(data) >= usize::from(FAST_BITS) {
            let index = cursor.peek_bits(data, FAST_BITS).unwrap_or(0) as usize;
            let entry = self.fast[index];
            if entry.bits != 0 {
                return Ok(Some((entry.symbol, entry.bits)));
            }
        }
        let mut code = 0u32;
        let mut first = 0u32;
        let mut index = 0usize;
        for length in 1..=self.max_bits {
            let Some(bit) = cursor.peek_bit(data, usize::from(length - 1)) else {
                return Ok(None);
            };
            code |= bit;
            let count = u32::from(self.counts[usize::from(length)]);
            if code < first + count {
                let symbol_index = index + (code - first) as usize;
                return Ok(Some((self.symbols[symbol_index], length)));
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(CodecError::InvalidHuffmanCode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversubscribed_incomplete_and_too_long_trees() {
        assert_eq!(
            HuffmanTable::from_lengths(&[1, 1, 1]).unwrap_err(),
            HuffmanError::Oversubscribed
        );
        let incomplete = HuffmanTable::from_lengths(&[2, 2, 2]).unwrap();
        assert!(incomplete.incomplete);
        assert_eq!(incomplete.max_bits, 2);
        assert_eq!(
            HuffmanTable::from_lengths(&[16]).unwrap_err(),
            HuffmanError::LengthTooLarge(16)
        );
        let empty = HuffmanTable::from_lengths(&[0, 0]).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn canonical_codes_are_decoded_lsb_first() {
        // Lengths: symbol 0 -> 1 bit, symbols 1 and 2 -> 2 bits.
        // Canonical codes: 0 -> 0, 1 -> 10, 2 -> 11 (MSB-first).
        // Huffman codes are transmitted most-significant bit first even though
        // ordinary fields are packed LSB-first.
        // Wire: 0 | 10 | 11 -> byte bits 0,1,0,1,1 -> 0b0001_1010.
        let table = HuffmanTable::from_lengths(&[1, 2, 2]).unwrap();
        let data = [0b0001_1010u8];
        let mut cursor = Cursor::default();
        for expected in [(0u16, 1u8), (1, 2), (2, 2)] {
            let (symbol, length) = table.decode_symbol(&cursor, &data).unwrap().unwrap();
            assert_eq!((symbol, length), expected);
            cursor.consume_bits(usize::from(length));
        }
    }

    #[test]
    fn missing_bits_do_not_advance_and_invalid_code_errors() {
        let incomplete = HuffmanTable::from_lengths(&[2, 2, 2]).unwrap();
        assert!(incomplete.incomplete);
        let cursor = Cursor::default();
        assert_eq!(incomplete.decode_symbol(&cursor, &[]).unwrap(), None);
        // Unused pattern 11 has no symbol and is rejected after max_bits.
        let data = [0b0000_0011u8];
        assert_eq!(
            incomplete.decode_symbol(&cursor, &data),
            Err(CodecError::InvalidHuffmanCode)
        );
    }
}
