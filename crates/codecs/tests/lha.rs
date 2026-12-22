//! Synthetic bitstream tests for the LHA decoders.
//!
//! The writer below builds valid `-lh5-`/`-lh6-`/`-lh7-` bitstreams from the
//! documented static-Huffman layout. Real archives produced by LHa for Unix
//! are decoded end-to-end in `crates/formats/tests/lha.rs`.

use arcty_codecs::lha::{
    decode, decode_lh1, decode_lh4, decode_lh5, decode_lh6, decode_lh7, decode_lz5, decode_lzs,
    decode_stored, LhaCodec, LhaDecodeError,
};

const LH5_OFFSET_BITS: u32 = 4;
const LH6_OFFSET_BITS: u32 = 5;
const LH7_OFFSET_BITS: u32 = 5;

/// MSB-first bit writer matching the LHA bit order.
struct BitWriter {
    bytes: Vec<u8>,
    current: u8,
    used: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            current: 0,
            used: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: u32) {
        assert!(count <= 32);
        for shift in (0..count).rev() {
            let bit = ((value >> shift) & 1) as u8;
            self.current = (self.current << 1) | bit;
            self.used += 1;
            if self.used == 8 {
                self.bytes.push(self.current);
                self.current = 0;
                self.used = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.used != 0 {
            self.current <<= 8 - self.used;
            self.bytes.push(self.current);
        }
        self.bytes
    }
}

/// Temporary-table code width used by the synthetic writer: sixteen
/// symbols (0..=15), each with a four-bit code, so symbols 3..=15 encode
/// literal/length code lengths 1..=13.
const TEMP_CODE_BITS: u32 = 4;

/// Canonical temporary-table code for a symbol index. With `temp_skip == 2`
/// symbols 3 and 4 have zero length and are omitted from the code.
fn temp_code(symbol: u32, temp_skip: u8) -> u32 {
    match temp_skip {
        0 => symbol,
        2 => match symbol {
            0..=2 => symbol,
            5..=15 => symbol - 2,
            other => panic!("temporary symbol {other} is skipped"),
        },
        other => panic!("unsupported temp_skip {other}"),
    }
}

/// Emit zero-length symbols in the literal/length table using the three
/// skip codes of the temporary table (symbols 0, 1 and 2).
fn emit_zero_run(writer: &mut BitWriter, mut count: usize, temp_skip: u8) {
    while count >= 20 {
        let chunk = count.min(531);
        writer.write_bits(temp_code(2, temp_skip), TEMP_CODE_BITS); // skip 20 + n
        writer.write_bits((chunk - 20) as u32, 9);
        count -= chunk;
    }
    while count >= 3 {
        let chunk = count.min(18);
        writer.write_bits(temp_code(1, temp_skip), TEMP_CODE_BITS); // skip 3 + n
        writer.write_bits((chunk - 3) as u32, 4);
        count -= chunk;
    }
    while count > 0 {
        writer.write_bits(temp_code(0, temp_skip), TEMP_CODE_BITS); // skip one
        count -= 1;
    }
}

/// Build one block of commands. All `symbols` get the same code length
/// `code_bits`, so `symbols.len()` must be `1 << code_bits`. A command is
/// `(main_symbol, extra_bits, extra_value)`; `extra_bits` is zero for a
/// literal and `offset_symbol - 1` for a match. `temp_skip` is the two-bit
/// value written after the first three temporary-table lengths: 0 selects
/// four temporary symbols, 2 inserts two zero-length symbols.
fn encode_stream(
    offset_bits: u32,
    offset_symbol: u16,
    code_bits: u32,
    symbols: &[u16],
    commands: &[(u16, u32, u32)],
    temp_skip: u8,
) -> Vec<u8> {
    assert!((1..=8).contains(&code_bits));
    assert_eq!(symbols.len(), 1usize << code_bits);
    let mut sorted = symbols.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), symbols.len());
    let max_symbol = *sorted.last().unwrap();
    assert!(max_symbol <= 509);
    let code_length = code_bits + 2; // temporary symbol value = length + 2

    let mut writer = BitWriter::new();
    // Block length in commands.
    writer.write_bits(commands.len() as u32, 16);
    assert!(
        code_length <= 15,
        "temporary alphabet only reaches length 13"
    );
    if temp_skip == 2 {
        assert!(
            code_length >= 5,
            "symbols 3 and 4 are skipped in this variant"
        );
    }
    // Temporary table: sixteen symbols, each with code length four. The
    // two-bit skip field follows the first three lengths.
    writer.write_bits(16, 5);
    for _ in 0..3 {
        writer.write_bits(4, 3);
    }
    writer.write_bits(u32::from(temp_skip), 2);
    let remaining = if temp_skip == 0 { 13 } else { 11 };
    for _ in 0..remaining {
        writer.write_bits(4, 3);
    }
    // Literal/length table, encoded with the temporary table.
    let declared = max_symbol + 1;
    writer.write_bits(declared as u32, 9);
    let mut position = 0usize;
    for &symbol in &sorted {
        emit_zero_run(&mut writer, symbol as usize - position, temp_skip);
        writer.write_bits(temp_code(code_length, temp_skip), TEMP_CODE_BITS);
        position = symbol as usize + 1;
    }
    assert_eq!(position, declared as usize);
    // Offset table: a single code consuming no bits.
    writer.write_bits(0, offset_bits);
    writer.write_bits(u32::from(offset_symbol), offset_bits);
    // Commands.
    for &(symbol, extra_bits, extra_value) in commands {
        let index = sorted.iter().position(|&s| s == symbol).unwrap() as u32;
        writer.write_bits(index, code_bits);
        writer.write_bits(extra_value, extra_bits);
    }
    writer.finish()
}

fn literal_commands(bytes: &[u8]) -> Vec<(u16, u32, u32)> {
    bytes.iter().map(|&b| (u16::from(b), 0, 0)).collect()
}

/// Encode literals with a complete eight-bit literal table.
fn literal_stream(offset_bits: u32, bytes: &[u8]) -> Vec<u8> {
    let symbols: Vec<u16> = (0..=255).collect();
    encode_stream(offset_bits, 0, 8, &symbols, &literal_commands(bytes), 0)
}

#[test]
fn codec_ids_and_dictionary_sizes() {
    assert_eq!(LhaCodec::from_method_id(b"-lh0-"), Some(LhaCodec::Stored));
    assert_eq!(LhaCodec::from_method_id(b"-lh1-"), Some(LhaCodec::Lh1));
    assert_eq!(LhaCodec::from_method_id(b"-lh2-"), Some(LhaCodec::Lh2));
    assert_eq!(LhaCodec::from_method_id(b"-lh3-"), Some(LhaCodec::Lh3));
    assert_eq!(LhaCodec::from_method_id(b"-lh4-"), Some(LhaCodec::Lh4));
    assert_eq!(LhaCodec::from_method_id(b"-lh5-"), Some(LhaCodec::Lh5));
    assert_eq!(LhaCodec::from_method_id(b"-lh6-"), Some(LhaCodec::Lh6));
    assert_eq!(LhaCodec::from_method_id(b"-lh7-"), Some(LhaCodec::Lh7));
    assert_eq!(LhaCodec::from_method_id(b"-lz5-"), Some(LhaCodec::Lz5));
    assert_eq!(LhaCodec::from_method_id(b"-lzs-"), Some(LhaCodec::Lzs));
    assert_eq!(LhaCodec::from_method_id(b"-lhd-"), None);
    assert_eq!(LhaCodec::from_method_id(b"-lh8-"), None);
    for codec in [
        LhaCodec::Stored,
        LhaCodec::Lh1,
        LhaCodec::Lh2,
        LhaCodec::Lh3,
        LhaCodec::Lh4,
        LhaCodec::Lh5,
        LhaCodec::Lh6,
        LhaCodec::Lh7,
        LhaCodec::Lz5,
        LhaCodec::Lzs,
    ] {
        assert_eq!(LhaCodec::from_method_id(codec.method_id()), Some(codec));
    }
    assert_eq!(LhaCodec::Stored.dictionary_size(), 0);
    assert_eq!(LhaCodec::Lh1.dictionary_size(), 4 * 1024);
    assert_eq!(LhaCodec::Lh2.dictionary_size(), 8 * 1024);
    assert_eq!(LhaCodec::Lh3.dictionary_size(), 8 * 1024);
    assert_eq!(LhaCodec::Lh4.dictionary_size(), 8 * 1024);
    assert_eq!(LhaCodec::Lh5.dictionary_size(), 8 * 1024);
    assert_eq!(LhaCodec::Lh6.dictionary_size(), 32 * 1024);
    assert_eq!(LhaCodec::Lh7.dictionary_size(), 64 * 1024);
    assert_eq!(LhaCodec::Lz5.dictionary_size(), 4 * 1024);
    assert_eq!(LhaCodec::Lzs.dictionary_size(), 2 * 1024);
}

#[test]
fn lh1_enforces_output_limits_and_reports_truncation() {
    assert_eq!(decode_lh1(&[], 0, 0).unwrap(), b"");
    assert_eq!(
        decode_lh1(&[], 1, 0).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 0,
            declared: 1
        }
    );
    assert_eq!(
        decode_lh1(&[], 1, 10).unwrap_err(),
        LhaDecodeError::UnexpectedEof
    );
    assert_eq!(decode(LhaCodec::Lh1, &[], 0, 0).unwrap(), Vec::<u8>::new());
}

#[test]
fn stored_method_copies_exact_range_and_enforces_limits() {
    assert_eq!(decode_stored(b"abc", 3, 3).unwrap(), b"abc");
    assert_eq!(decode_stored(b"", 0, 0).unwrap(), b"");
    assert_eq!(
        decode_stored(b"abc", 4, 100).unwrap_err(),
        LhaDecodeError::SizeMismatch {
            expected: 4,
            actual: 3
        }
    );
    assert_eq!(
        decode_stored(b"abc", 3, 2).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 2,
            declared: 3
        }
    );
    // The declared size is checked against the limit even when it is huge.
    assert_eq!(
        decode_stored(&[], u64::MAX, 1).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 1,
            declared: u64::MAX
        }
    );
    assert_eq!(decode(LhaCodec::Stored, b"xyz", 3, 10).unwrap(), b"xyz");
}

#[test]
fn lh5_decodes_all_literal_byte_values_and_empty_output() {
    let data: Vec<u8> = (0..=255).collect();
    let stream = literal_stream(LH5_OFFSET_BITS, &data);
    assert_eq!(decode_lh5(&stream, data.len() as u64, 1024).unwrap(), data);
    assert_eq!(
        decode(LhaCodec::Lh5, &stream, data.len() as u64, data.len() as u64).unwrap(),
        data
    );
    // The same literal table also works for lh6 and lh7; only offset widths
    // differ, and no match command is present.
    for (codec, offset_bits) in [
        (LhaCodec::Lh6, LH6_OFFSET_BITS),
        (LhaCodec::Lh7, LH7_OFFSET_BITS),
    ] {
        let stream = literal_stream(offset_bits, &data);
        assert_eq!(
            decode(codec, &stream, data.len() as u64, 1024).unwrap(),
            data
        );
    }
    // Zero declared output needs no input and emits nothing.
    assert_eq!(decode_lh5(&[], 0, 0).unwrap(), b"");
    assert_eq!(decode_lh5(&[0xFF], 0, 0).unwrap(), b"");
}

#[test]
fn lh5_overlapping_match_copies_and_all_skip_codes() {
    // Symbols sorted: 65(A), 66(B), 67(C), 68(D), 256(len 3), 257(len 4),
    // 258(len 5), 259(len 6), each with a 3-bit code.
    let symbols = [65u16, 66, 67, 68, 256, 257, 258, 259];
    let commands = [
        (65, 0, 0),
        (66, 0, 0),
        (67, 0, 0),
        (68, 0, 0),
        // offset symbol 2 => offset = 2 + one bit (1) = 3 => distance 4.
        (256, 1, 1),
        // offset symbol 2 => offset = 2 + one bit (0) = 2 => distance 3.
        // The length-6 copy overlaps the bytes it is producing.
        (259, 1, 0),
    ];
    let stream = encode_stream(LH5_OFFSET_BITS, 2, 3, &symbols, &commands, 0);
    let output = decode_lh5(&stream, 13, 1024).unwrap();
    assert_eq!(output, b"ABCDABCABCABC");

    // Zeros 0..20 use a 20-code skip followed by a single-code skip.
    // Zeros 23..255 use the nine-bit extended skip.
    let symbols = [21u16, 22, 256, 257];
    let commands = [(21, 0, 0), (22, 0, 0), (256, 0, 0)];
    let stream = encode_stream(LH5_OFFSET_BITS, 1, 2, &symbols, &commands, 0);
    let output = decode_lh5(&stream, 5, 1024).unwrap();
    assert_eq!(output, [21u8, 22, 21, 22, 21]);
}

#[test]
fn lh5_longest_match_code_and_temporary_skip_field() {
    // Symbol 509 is match length 509 - 256 + 3 = 256.
    let symbols = [b'A' as u16, 509];
    let commands = [(b'A' as u16, 0, 0), (509, 0, 0)];
    let stream = encode_stream(LH5_OFFSET_BITS, 0, 1, &symbols, &commands, 0);
    let output = decode_lh5(&stream, 257, 1024).unwrap();
    assert_eq!(output.len(), 257);
    assert!(output.iter().all(|&byte| byte == b'A'));
    // The same output with the two-bit temporary skip field set to two.
    // Its skipped symbols are 3 and 4, so this table uses three-bit codes.
    let symbols: [u16; 8] = [
        b'A' as u16,
        b'B' as u16,
        b'C' as u16,
        b'D' as u16,
        256,
        257,
        258,
        509,
    ];
    let stream = encode_stream(LH5_OFFSET_BITS, 0, 3, &symbols, &commands, 2);
    let output = decode_lh5(&stream, 257, 1024).unwrap();
    assert_eq!(output.len(), 257);
    assert!(output.iter().all(|&byte| byte == b'A'));
}

#[test]
fn lh5_match_that_would_overshoot_declared_size_is_rejected() {
    let symbols = [b'A' as u16, 256];
    let commands = [(b'A' as u16, 0, 0), (256, 0, 0)];
    let stream = encode_stream(LH5_OFFSET_BITS, 0, 1, &symbols, &commands, 0);
    // Exact size: one literal plus a three-byte match.
    assert_eq!(decode_lh5(&stream, 4, 100).unwrap(), b"AAAA");
    assert_eq!(
        decode_lh5(&stream, 3, 100).unwrap_err(),
        LhaDecodeError::OutputOverrun {
            produced: 1,
            requested: 3,
            declared: 3
        }
    );
    // The stream may contain more commands than the declared output needs.
    assert_eq!(decode_lh5(&stream, 1, 100).unwrap(), b"A");
}

#[test]
fn lh5_lh6_lh7_maximum_distance_reads_space_filled_prehistory() {
    // Literal 'A' then a three-byte match at the largest distance supported
    // by each dictionary. The source is the space-filled initial history.
    let symbols = [b'A' as u16, 256];
    // lh5: offset symbol 13, twelve extra bits all ones -> offset 8191.
    let commands = [(b'A' as u16, 0, 0), (256, 12, 4095)];
    let stream = encode_stream(LH5_OFFSET_BITS, 13, 1, &symbols, &commands, 0);
    assert_eq!(decode_lh5(&stream, 4, 100).unwrap(), b"A   ");
    // lh6: offset symbol 15, fourteen extra bits all ones -> offset 32767.
    let commands = [(b'A' as u16, 0, 0), (256, 14, 16383)];
    let stream = encode_stream(LH6_OFFSET_BITS, 15, 1, &symbols, &commands, 0);
    assert_eq!(decode_lh6(&stream, 4, 100).unwrap(), b"A   ");
    // lh7: offset symbol 16, fifteen extra bits all ones -> offset 65535.
    let commands = [(b'A' as u16, 0, 0), (256, 15, 32767)];
    let stream = encode_stream(LH7_OFFSET_BITS, 16, 1, &symbols, &commands, 0);
    assert_eq!(decode_lh7(&stream, 4, 100).unwrap(), b"A   ");
}

#[test]
fn truncated_and_malformed_streams_fail_explicitly() {
    // No block header at all.
    assert_eq!(
        decode_lh5(&[], 1, 10).unwrap_err(),
        LhaDecodeError::UnexpectedEof
    );
    // Truncated literal stream: drop the final byte carrying command bits.
    let stream = literal_stream(LH5_OFFSET_BITS, b"hello");
    assert_eq!(
        decode_lh5(&stream[..stream.len() - 1], 5, 100).unwrap_err(),
        LhaDecodeError::UnexpectedEof
    );
    // Zero-length block cannot make progress.
    assert_eq!(
        decode_lh5(&[0, 0], 1, 10).unwrap_err(),
        LhaDecodeError::ZeroLengthBlock
    );
    // Temporary table with a single symbol outside the temporary alphabet.
    let mut writer = BitWriter::new();
    writer.write_bits(1, 16);
    writer.write_bits(0, 5);
    writer.write_bits(31, 5);
    assert_eq!(
        decode_lh5(&writer.finish(), 1, 10).unwrap_err(),
        LhaDecodeError::InvalidSymbol {
            table: "temporary",
            symbol: 31
        }
    );
    // Oversubscribed temporary table: three codes of length one.
    let mut writer = BitWriter::new();
    writer.write_bits(1, 16);
    writer.write_bits(3, 5);
    writer.write_bits(1, 3);
    writer.write_bits(1, 3);
    writer.write_bits(1, 3);
    writer.write_bits(0, 2);
    assert_eq!(
        decode_lh5(&writer.finish(), 1, 10).unwrap_err(),
        LhaDecodeError::InvalidTable("temporary")
    );
    // Empty temporary table: one code of length zero.
    let mut writer = BitWriter::new();
    writer.write_bits(1, 16);
    writer.write_bits(1, 5);
    writer.write_bits(0, 3);
    assert_eq!(
        decode_lh5(&writer.finish(), 1, 10).unwrap_err(),
        LhaDecodeError::InvalidTable("temporary")
    );
    // Incomplete temporary table with one code of length one: the code
    // pattern 1 is unassigned and rejected while reading the next table.
    let mut writer = BitWriter::new();
    writer.write_bits(1, 16);
    writer.write_bits(1, 5);
    writer.write_bits(1, 3);
    writer.write_bits(1, 9); // literal/length code count = 1
    writer.write_bits(1, 1); // unassigned temporary pattern
    assert_eq!(
        decode_lh5(&writer.finish(), 1, 10).unwrap_err(),
        LhaDecodeError::InvalidCode("temporary")
    );
    // Single literal/length symbol 510 is outside the 0..=509 alphabet.
    let mut writer = BitWriter::new();
    writer.write_bits(1, 16);
    writer.write_bits(0, 5);
    writer.write_bits(10, 5); // temporary single symbol => length 8
    writer.write_bits(0, 9); // literal/length count zero => single symbol
    writer.write_bits(510, 9);
    assert_eq!(
        decode_lh5(&writer.finish(), 1, 10).unwrap_err(),
        LhaDecodeError::InvalidSymbol {
            table: "literal/length",
            symbol: 510
        }
    );
    // Oversubscribed literal/length table: three codes of length one.
    let mut writer = BitWriter::new();
    writer.write_bits(1, 16);
    writer.write_bits(0, 5);
    writer.write_bits(3, 5); // temporary single symbol => length 1
    writer.write_bits(3, 9); // three literal/length codes
    assert_eq!(
        decode_lh5(&writer.finish(), 1, 10).unwrap_err(),
        LhaDecodeError::InvalidTable("literal/length")
    );
    // Single offset symbol 14 is outside lh5's fourteen-symbol alphabet.
    let symbols = [b'A' as u16, 256];
    let commands = [(b'A' as u16, 0, 0), (256, 0, 0)];
    let stream = encode_stream(LH5_OFFSET_BITS, 14, 1, &symbols, &commands, 0);
    assert_eq!(
        decode_lh5(&stream, 4, 100).unwrap_err(),
        LhaDecodeError::InvalidSymbol {
            table: "offset",
            symbol: 14
        }
    );
}

#[test]
fn output_limit_is_checked_before_reading_and_exact_limit_is_accepted() {
    assert_eq!(
        decode_lh5(&[], 100, 50).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 50,
            declared: 100
        }
    );
    assert_eq!(
        decode_lh6(&[], u64::MAX, 10).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 10,
            declared: u64::MAX
        }
    );
    assert_eq!(
        decode_lh7(&[], u64::MAX, 10).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 10,
            declared: u64::MAX
        }
    );
    let stream = literal_stream(LH5_OFFSET_BITS, b"hello");
    assert_eq!(decode_lh5(&stream, 5, 5).unwrap(), b"hello");
    assert_eq!(
        decode_lh5(&stream, 5, 4).unwrap_err(),
        LhaDecodeError::OutputLimitExceeded {
            limit: 4,
            declared: 5
        }
    );
}

#[test]
fn trailing_bytes_after_the_last_needed_command_are_ignored() {
    let mut trailing = literal_stream(LH5_OFFSET_BITS, b"hello");
    let original = trailing.clone();
    trailing.extend_from_slice(&[0xFF, 0x00, 0xAB]);
    assert_eq!(decode_lh5(&trailing, 5, 100).unwrap(), b"hello");
    // The original stream still decodes identically.
    assert_eq!(decode_lh5(&original, 5, 100).unwrap(), b"hello");
}

#[test]
fn lh4_decodes_with_the_lh5_static_huffman_layout() {
    let data = b"lh4 uses the lh5 layout";
    let stream = literal_stream(LH5_OFFSET_BITS, data);
    assert_eq!(decode_lh4(&stream, data.len() as u64, 1024).unwrap(), data);
    assert_eq!(
        decode(LhaCodec::Lh4, &stream, data.len() as u64, 1024).unwrap(),
        data
    );
    assert!(matches!(
        decode_lh4(&stream, data.len() as u64, 4),
        Err(LhaDecodeError::OutputLimitExceeded { .. })
    ));
}

#[test]
fn lzs_decodes_literals_copy_commands_and_initial_history() {
    // Literal commands: one bit set followed by the byte.
    let mut writer = BitWriter::new();
    for &byte in b"ABC" {
        writer.write_bits(1, 1);
        writer.write_bits(u32::from(byte), 8);
    }
    // Copy five bytes starting at ring position 2031, where "ABC" was
    // written after the initial 17-byte space prehistory.
    writer.write_bits(0, 1);
    writer.write_bits(2031, 11);
    writer.write_bits(3, 4); // length 3 + threshold 2 = 5
    let stream = writer.finish();
    assert_eq!(decode_lzs(&stream, 8, 100).unwrap(), b"ABCABCAB");
    assert_eq!(decode(LhaCodec::Lzs, &stream, 8, 100).unwrap(), b"ABCABCAB");
    assert!(matches!(
        decode_lzs(&stream, 8, 7),
        Err(LhaDecodeError::OutputLimitExceeded { .. })
    ));
    assert!(matches!(
        decode_lzs(&stream, 4, 100),
        Err(LhaDecodeError::OutputOverrun {
            produced: 3,
            requested: 5,
            declared: 4
        })
    ));
    assert_eq!(
        decode_lzs(&stream[..stream.len() - 1], 8, 100),
        Err(LhaDecodeError::UnexpectedEof)
    );

    // A copy at ring position zero reads the space-filled initial history.
    let mut spaces = BitWriter::new();
    spaces.write_bits(0, 1);
    spaces.write_bits(0, 11);
    spaces.write_bits(0, 4); // two spaces
    assert_eq!(decode_lzs(&spaces.finish(), 2, 100).unwrap(), b"  ");
}

#[test]
fn lz5_decodes_run_bitmaps_literals_prefilled_history_and_errors() {
    // Eight literals in one run.
    let mut literals = vec![0xFFu8];
    literals.extend_from_slice(b"ABCDEFGH");
    assert_eq!(decode_lz5(&literals, 8, 100).unwrap(), b"ABCDEFGH");
    assert_eq!(
        decode(LhaCodec::Lz5, &literals, 8, 100).unwrap(),
        b"ABCDEFGH"
    );
    // The decoder stops once the declared size is reached.
    assert_eq!(decode_lz5(&literals, 5, 100).unwrap(), b"ABCDE");
    assert!(matches!(
        decode_lz5(&literals, 8, 7),
        Err(LhaDecodeError::OutputLimitExceeded { .. })
    ));

    // Bit 0 clear: copy from the pre-filled run of seven 'A' bytes at
    // ring position 13 * 65 = 845 (0x34D).
    assert_eq!(decode_lz5(&[0x00, 0x4D, 0x34], 7, 100).unwrap(), b"AAAAAAA");
    // Literal 'x' followed by five 'Z' bytes from position 13 * 90 = 1170.
    assert_eq!(
        decode_lz5(&[0x01, b'x', 0x92, 0x42], 6, 100).unwrap(),
        b"xZZZZZ"
    );
    assert!(matches!(
        decode_lz5(&[0x00, 0x4D, 0x34], 6, 100),
        Err(LhaDecodeError::OutputOverrun {
            produced: 0,
            requested: 7,
            declared: 6
        })
    ));
    assert_eq!(decode_lz5(&[], 1, 100), Err(LhaDecodeError::UnexpectedEof));
    assert_eq!(
        decode_lz5(&[0x00, 0x4D], 7, 100),
        Err(LhaDecodeError::UnexpectedEof)
    );
    assert_eq!(
        decode_lz5(&[0xFF, b'A'], 2, 100),
        Err(LhaDecodeError::UnexpectedEof)
    );
    assert_eq!(decode_lz5(&literals, 0, 0).unwrap(), b"");
}

#[test]
fn corrupt_legacy_lha_streams_never_panic() {
    let lh4 = literal_stream(LH5_OFFSET_BITS, b"lh4 mutation resilience");
    let cases: [(&[u8], u64); 4] = [
        (&[160, 208, 168, 111, 222, 96], 8),
        (&[255, 65, 66, 67, 68, 69, 70, 71, 72], 8),
        (&lh4, 23),
        (&[0, 0x4D, 0x34, 0xFF, 0x01], 16),
    ];
    for (index, (stream, size)) in cases.iter().enumerate() {
        let decode_case = |data: &[u8]| match index {
            0 => {
                let _ = decode_lzs(data, *size, 4096);
            }
            1 => {
                let _ = decode_lz5(data, *size, 4096);
            }
            2 => {
                let _ = decode_lh4(data, *size, 4096);
            }
            _ => {
                let _ = decode_lz5(data, *size, 4096);
            }
        };
        for prefix in 0..stream.len() {
            decode_case(&stream[..prefix]);
        }
        for byte in 0..stream.len() {
            for bit in 0..8u8 {
                let mut mutated = stream.to_vec();
                mutated[byte] ^= 1 << bit;
                decode_case(&mutated);
            }
        }
    }
}
