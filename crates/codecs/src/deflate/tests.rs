//! Unit tests for dynamic headers and DEFLATE decoder helpers.

use super::*;

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    current: u8,
    used: u8,
}

impl BitWriter {
    fn push_bits(&mut self, value: u32, count: u8) {
        for index in 0..count {
            let bit = ((value >> index) & 1) as u8;
            self.current |= bit << self.used;
            self.used += 1;
            if self.used == 8 {
                self.bytes.push(self.current);
                self.current = 0;
                self.used = 0;
            }
        }
    }

    fn push_code(&mut self, code: u32, length: u8) {
        for index in (0..length).rev() {
            self.push_bits((code >> index) & 1, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.used != 0 {
            self.bytes.push(self.current);
        }
        self.bytes
    }
}

// Code-length alphabet indexed by symbol: symbol 0 -> 1 bit,
// symbol 1 -> 10, symbol 18 -> 11. HCLEN=18 covers order position 17,
// which is symbol 1.
const STANDARD_CODE_LENGTHS: [u8; 19] = [1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn dynamic_header(
    writer: &mut BitWriter,
    hlit: usize,
    hdist: usize,
    hclen: usize,
    code_lengths: &[u8; 19],
    final_block: bool,
) {
    writer.push_bits(u32::from(final_block), 1);
    writer.push_bits(2, 2); // BTYPE = 10 (dynamic), packed LSB-first
    writer.push_bits((hlit - 257) as u32, 5);
    writer.push_bits((hdist - 1) as u32, 5);
    writer.push_bits((hclen - 4) as u32, 4);
    for &symbol in CODE_LENGTH_ORDER.iter().take(hclen) {
        writer.push_bits(u32::from(code_lengths[symbol]), 3);
    }
}

fn emit_zero_run(writer: &mut BitWriter, count: usize) {
    let mut left = count;
    while left > 0 {
        let run = left.min(138);
        debug_assert!(run >= 11);
        writer.push_code(0b11, 2); // code-length symbol 18
        writer.push_bits((run - 11) as u32, 7);
        left -= run;
    }
}

#[test]
fn dynamic_literal_only_stream_needs_no_distance_codes() {
    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
    emit_zero_run(&mut writer, 65); // lengths[0..65] = 0
    writer.push_code(0b10, 2); // lengths[65] = 1 ('A')
    emit_zero_run(&mut writer, 190); // lengths[66..256] = 0
    writer.push_code(0b10, 2); // lengths[256] = 1 (EOB)
    writer.push_code(0, 1); // the only distance length is 0
    writer.push_code(0, 1); // literal 'A' canonical code 0
    writer.push_code(1, 1); // end-of-block canonical code 1
    let bytes = writer.finish();
    assert_eq!(decompress(&bytes, 1).unwrap(), b"A");
    assert!(matches!(
        decompress(&bytes, 0),
        Err(CodecError::OutputLimitExceeded { .. })
    ));
}

#[test]
fn dynamic_header_rejects_missing_end_of_block() {
    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
    emit_zero_run(&mut writer, 65);
    writer.push_code(0b10, 2); // only symbol 65 has length 1
    emit_zero_run(&mut writer, 191);
    writer.push_code(0, 1); // distance length 0
    let bytes = writer.finish();
    assert!(matches!(
        decompress(&bytes, 16),
        Err(CodecError::Huffman(HuffmanError::MissingEndOfBlock))
    ));
}

#[test]
fn dynamic_header_rejects_oversubscribed_literal_tree() {
    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
    emit_zero_run(&mut writer, 65);
    writer.push_code(0b10, 2);
    writer.push_code(0b10, 2); // three total codes of length 1
    emit_zero_run(&mut writer, 189);
    writer.push_code(0b10, 2);
    writer.push_code(0, 1);
    let bytes = writer.finish();
    assert!(matches!(
        decompress(&bytes, 16),
        Err(CodecError::Huffman(HuffmanError::Oversubscribed))
    ));
}

#[test]
fn dynamic_header_rejects_first_repeat_16_and_excessive_repeat() {
    // Code-length alphabet: symbol 16 -> 0, symbol 0 -> 10, symbol 18 -> 11.
    let mut code_lengths = [0u8; 19];
    code_lengths[16] = 1;
    code_lengths[0] = 2;
    code_lengths[18] = 2;
    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 257, 1, 4, &code_lengths, true);
    writer.push_code(0, 1); // symbol 16 before any previous length
    writer.push_bits(0, 2);
    let bytes = writer.finish();
    assert!(matches!(
        decompress(&bytes, 16),
        Err(CodecError::Huffman(HuffmanError::InvalidRepeat))
    ));

    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 257, 1, 18, &STANDARD_CODE_LENGTHS, true);
    writer.push_code(0b11, 2);
    writer.push_bits(127, 7); // 138 zeros
    writer.push_code(0b11, 2);
    writer.push_bits(127, 7); // another 138 would exceed 258 lengths
    let bytes = writer.finish();
    assert!(matches!(
        decompress(&bytes, 16),
        Err(CodecError::Huffman(HuffmanError::InvalidRepeat))
    ));
}

#[test]
fn dynamic_header_rejects_incomplete_code_length_tree() {
    let mut code_lengths = [0u8; 19];
    code_lengths[16] = 1; // one 1-bit code leaves the other branch unused
    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 257, 1, 4, &code_lengths, true);
    let bytes = writer.finish();
    assert!(matches!(
        decompress(&bytes, 16),
        Err(CodecError::Huffman(HuffmanError::Incomplete))
    ));
}

#[test]
fn dynamic_header_rejects_excessive_hlit_and_hdist() {
    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 287, 1, 4, &STANDARD_CODE_LENGTHS, true);
    let bytes = writer.finish();
    assert!(matches!(
        decompress(&bytes, 16),
        Err(CodecError::Huffman(HuffmanError::TooManySymbols))
    ));

    let mut writer = BitWriter::default();
    dynamic_header(&mut writer, 257, 31, 4, &STANDARD_CODE_LENGTHS, true);
    let bytes = writer.finish();
    assert!(matches!(
        decompress(&bytes, 16),
        Err(CodecError::Huffman(HuffmanError::TooManySymbols))
    ));
}
