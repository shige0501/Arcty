use arcty_codecs::deflate::DecodeStatus;
use arcty_codecs::deflate64::{
    decompress_deflate64, Deflate64Decoder, DEFLATE64_MAX_MATCH_LENGTH, DEFLATE64_WINDOW_SIZE,
};
use arcty_codecs::CodecError;

const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// LSB-first bit writer used only by the tests to construct reference streams.
struct BitWriter {
    bytes: Vec<u8>,
    current: u8,
    filled: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            current: 0,
            filled: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: u8) {
        assert!(count <= 32);
        for index in 0..count {
            let bit = ((value >> index) & 1) as u8;
            self.current |= bit << self.filled;
            self.filled += 1;
            if self.filled == 8 {
                self.bytes.push(self.current);
                self.current = 0;
                self.filled = 0;
            }
        }
    }

    /// Emit a Huffman code whose canonical integer is written MSB-first.
    fn write_code(&mut self, code: u32, length: u8) {
        assert!(length > 0 && length <= 16);
        let reversed = code.reverse_bits() >> (32 - length);
        self.write_bits(reversed, length);
    }

    fn align_to_byte(&mut self) {
        if self.filled != 0 {
            self.bytes.push(self.current);
            self.current = 0;
            self.filled = 0;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.align_to_byte();
        self.bytes
    }
}

fn fixed_literal_code(symbol: u16) -> (u32, u8) {
    match symbol {
        0..=143 => (0x30 + u32::from(symbol), 8),
        144..=255 => (0x190 + u32::from(symbol - 144), 9),
        256..=279 => (u32::from(symbol - 256), 7),
        280..=287 => (0xC0 + u32::from(symbol - 280), 8),
        _ => panic!("symbol {symbol} is outside the fixed literal/length alphabet"),
    }
}

fn emit_fixed_symbol(writer: &mut BitWriter, symbol: u16) {
    let (code, length) = fixed_literal_code(symbol);
    writer.write_code(code, length);
}

fn emit_fixed_distance(writer: &mut BitWriter, symbol: u16, extra: u32, extra_bits: u8) {
    assert!(symbol < 32);
    writer.write_code(u32::from(symbol), 5);
    if extra_bits > 0 {
        writer.write_bits(extra, extra_bits);
    }
}

fn emit_fixed_header(writer: &mut BitWriter, final_block: bool) {
    // BFINAL in bit 0, BTYPE=01 (fixed Huffman) in bits 1..2.
    writer.write_bits(u32::from(final_block) | (1 << 1), 3);
}

fn write_stored_block(writer: &mut BitWriter, data: &[u8], final_block: bool) {
    assert!(data.len() <= u16::MAX as usize);
    writer.write_bits(u32::from(final_block), 1);
    writer.write_bits(0, 2);
    writer.align_to_byte();
    let len = data.len() as u16;
    writer.bytes.extend_from_slice(&len.to_le_bytes());
    writer.bytes.extend_from_slice(&(!len).to_le_bytes());
    writer.bytes.extend_from_slice(data);
}

fn decode_streaming(
    input: &[u8],
    output_chunk: usize,
    feed_chunk: usize,
    output_limit: u64,
) -> Result<Vec<u8>, CodecError> {
    let mut decoder = Deflate64Decoder::with_output_limit(output_limit);
    let mut output = vec![0u8; output_chunk];
    let mut result = Vec::new();
    let mut fed = 0usize;
    loop {
        let chunk = if fed < input.len() {
            let end = (fed + feed_chunk).min(input.len());
            let chunk = &input[fed..end];
            fed = end;
            chunk
        } else {
            &[]
        };
        let outcome = decoder.decode(chunk, &mut output)?;
        result.extend_from_slice(&output[..outcome.produced_output]);
        match outcome.status {
            DecodeStatus::Finished => {
                if decoder.stream_bytes_consumed() != input.len() as u64 {
                    return Err(CodecError::TrailingData);
                }
                return Ok(result);
            }
            DecodeStatus::NeedInput => {
                if fed >= input.len() {
                    return Err(CodecError::UnexpectedEof);
                }
            }
            DecodeStatus::NeedOutput => {}
        }
    }
}

#[test]
fn fixed_block_decodes_literals_with_limits_truncation_and_trailing_data() {
    let text = b"hello deflate64";
    let mut writer = BitWriter::new();
    emit_fixed_header(&mut writer, true);
    for &byte in text {
        emit_fixed_symbol(&mut writer, u16::from(byte));
    }
    emit_fixed_symbol(&mut writer, 256);
    let stream = writer.finish();

    assert_eq!(
        decompress_deflate64(&stream, text.len()).unwrap(),
        text.as_slice()
    );
    assert!(matches!(
        decompress_deflate64(&stream, text.len() - 1),
        Err(CodecError::OutputLimitExceeded { .. })
    ));
    let mut trailing = stream.clone();
    trailing.push(0);
    assert_eq!(
        decompress_deflate64(&trailing, 100),
        Err(CodecError::TrailingData)
    );
    for prefix in 0..stream.len() {
        assert_eq!(
            decompress_deflate64(&stream[..prefix], 100),
            Err(CodecError::UnexpectedEof),
            "prefix length {prefix}"
        );
    }
    assert_eq!(
        decode_streaming(&stream, 3, 1, u64::MAX).unwrap(),
        text.as_slice()
    );
}

fn literal_and_length285(
    literal: u8,
    length_extra: u32,
    distance_symbol: u16,
    distance_extra: u32,
    distance_extra_bits: u8,
) -> Vec<u8> {
    let mut writer = BitWriter::new();
    emit_fixed_header(&mut writer, true);
    emit_fixed_symbol(&mut writer, u16::from(literal));
    emit_fixed_symbol(&mut writer, 285);
    writer.write_bits(length_extra, 16);
    emit_fixed_distance(
        &mut writer,
        distance_symbol,
        distance_extra,
        distance_extra_bits,
    );
    emit_fixed_symbol(&mut writer, 256);
    writer.finish()
}

#[test]
fn length_code_285_uses_sixteen_extra_bits_up_to_the_maximum_length() {
    // extra 0 gives length 3 after one literal.
    let short = literal_and_length285(b'A', 0, 0, 0, 0);
    assert_eq!(decompress_deflate64(&short, 4).unwrap(), b"AAAA");

    // extra 297 gives length 300.
    let medium = literal_and_length285(b'B', 297, 0, 0, 0);
    let expected = vec![b'B'; 301];
    assert_eq!(decompress_deflate64(&medium, 301).unwrap(), expected);
    assert_eq!(decode_streaming(&medium, 7, 1, u64::MAX).unwrap(), expected);

    // The largest extra value gives the maximum Deflate64 match length.
    let maximum = literal_and_length285(b'C', 65_535, 0, 0, 0);
    let expected = vec![b'C'; DEFLATE64_MAX_MATCH_LENGTH + 1];
    assert_eq!(expected.len(), 65_539);
    assert_eq!(
        decompress_deflate64(&maximum, expected.len()).unwrap(),
        expected
    );
    assert!(matches!(
        decompress_deflate64(&maximum, 1000),
        Err(CodecError::OutputLimitExceeded {
            limit: 1000,
            produced: 1,
            requested,
        }) if requested == DEFLATE64_MAX_MATCH_LENGTH as u64
    ));
    // Small output and input chunks force pending matches across many calls.
    assert_eq!(
        decode_streaming(&maximum, 7, 1, u64::MAX).unwrap(),
        expected
    );
    assert_eq!(
        decode_streaming(&maximum, 65_536, 2, u64::MAX).unwrap(),
        expected
    );
}

#[test]
fn distance_code_30_reaches_past_the_deflate_window() {
    let history_len = 40_000usize;
    let history: Vec<u8> = (0..history_len)
        .map(|index| ((index * 7 + 3) % 251) as u8)
        .collect();
    let mut writer = BitWriter::new();
    write_stored_block(&mut writer, &history, false);
    emit_fixed_header(&mut writer, true);
    emit_fixed_symbol(&mut writer, 285);
    writer.write_bits(5, 16); // length 3 + 5 = 8
                              // Distance 40,000 = code 30 base 32,769 + 7,231 with 14 extra bits.
    emit_fixed_distance(&mut writer, 30, history_len as u32 - 32_769, 14);
    emit_fixed_symbol(&mut writer, 256);
    let stream = writer.finish();

    let mut expected = history.clone();
    expected.extend_from_slice(&history[..8]);
    assert_eq!(
        decompress_deflate64(&stream, expected.len()).unwrap(),
        expected
    );
    assert!(matches!(
        decompress_deflate64(&stream, expected.len() - 1),
        Err(CodecError::OutputLimitExceeded { .. })
    ));
    assert_eq!(
        decode_streaming(&stream, 13, 5, u64::MAX).unwrap(),
        expected
    );
}

#[test]
fn distance_code_31_reaches_the_full_64k_window() {
    let mut history: Vec<u8> = (0..DEFLATE64_WINDOW_SIZE)
        .map(|index| ((index * 13 + 7) % 251) as u8)
        .collect();
    history[DEFLATE64_WINDOW_SIZE - 1] = 0xAB;
    let mut writer = BitWriter::new();
    write_stored_block(&mut writer, &history[..65_535], false);
    write_stored_block(&mut writer, &history[65_535..], false);
    emit_fixed_header(&mut writer, true);
    emit_fixed_symbol(&mut writer, 285);
    writer.write_bits(7, 16); // length 3 + 7 = 10
                              // Distance 65,536 = code 31 base 49,153 + 16,383 with 14 extra bits.
    emit_fixed_distance(&mut writer, 31, 16_383, 14);
    emit_fixed_symbol(&mut writer, 256);
    let stream = writer.finish();

    let mut expected = history.clone();
    expected.extend_from_slice(&history[..10]);
    assert_eq!(
        decompress_deflate64(&stream, expected.len()).unwrap(),
        expected
    );
    assert_eq!(
        decode_streaming(&stream, 11, 17, u64::MAX).unwrap(),
        expected
    );

    // The same distance code with only one byte of history is rejected.
    let mut invalid = BitWriter::new();
    emit_fixed_header(&mut invalid, true);
    emit_fixed_symbol(&mut invalid, u16::from(b'A'));
    emit_fixed_symbol(&mut invalid, 285);
    invalid.write_bits(0, 16);
    emit_fixed_distance(&mut invalid, 31, 0, 14);
    emit_fixed_symbol(&mut invalid, 256);
    let invalid = invalid.finish();
    assert_eq!(
        decompress_deflate64(&invalid, 100),
        Err(CodecError::InvalidDistance(49_153))
    );
}

#[test]
fn invalid_symbols_and_distances_are_rejected() {
    // A match at the very start has no history to reference.
    let mut no_history = BitWriter::new();
    emit_fixed_header(&mut no_history, true);
    emit_fixed_symbol(&mut no_history, 285);
    no_history.write_bits(0, 16);
    emit_fixed_distance(&mut no_history, 0, 0, 0);
    emit_fixed_symbol(&mut no_history, 256);
    assert_eq!(
        decompress_deflate64(&no_history.finish(), 100),
        Err(CodecError::InvalidDistance(1))
    );

    // Fixed literal/length symbols 286 and 287 are not legal lengths.
    for symbol in [286u16, 287] {
        let mut invalid = BitWriter::new();
        emit_fixed_header(&mut invalid, true);
        emit_fixed_symbol(&mut invalid, symbol);
        assert_eq!(
            decompress_deflate64(&invalid.finish(), 100),
            Err(CodecError::InvalidSymbol(symbol))
        );
    }

    // Every truncated prefix is rejected; depending on where the cut lands the
    // decoder may already know that the referenced distance is unavailable.
    let stream = literal_and_length285(b'Z', 100, 30, 0, 14);
    for prefix in 0..stream.len() {
        assert!(
            decompress_deflate64(&stream[..prefix], 10_000).is_err(),
            "prefix length {prefix}"
        );
    }
    assert_eq!(
        decompress_deflate64(&stream, 10_000),
        Err(CodecError::InvalidDistance(32_769))
    );
}

fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let max_bits = lengths.iter().copied().max().unwrap_or(0) as usize;
    let mut counts = vec![0u32; max_bits + 1];
    for &length in lengths {
        if length > 0 {
            counts[usize::from(length)] += 1;
        }
    }
    let mut next = vec![0u32; max_bits + 1];
    let mut code = 0u32;
    for bits in 1..=max_bits {
        code = (code + counts[bits - 1]) << 1;
        next[bits] = code;
    }
    let mut result = vec![(0u32, 0u8); lengths.len()];
    for (symbol, &length) in lengths.iter().enumerate() {
        if length > 0 {
            let slot = usize::from(length);
            result[symbol] = (next[slot], length);
            next[slot] += 1;
        }
    }
    result
}

fn dynamic_32_distance_stream() -> Vec<u8> {
    // Literal/length alphabet: 'A' (1 bit), end-of-block (2 bits), code 285
    // (2 bits). Distance alphabet declares all 32 codes and uses codes 0 and
    // 31 with one bit each.
    let mut lit_lengths = vec![0u8; 286];
    lit_lengths[65] = 1;
    lit_lengths[256] = 2;
    lit_lengths[285] = 2;
    let lit_codes = canonical_codes(&lit_lengths);
    let mut dist_lengths = vec![0u8; 32];
    dist_lengths[0] = 1;
    dist_lengths[31] = 1;
    let dist_codes = canonical_codes(&dist_lengths);
    let mut cl_lengths = vec![0u8; 19];
    for symbol in [0usize, 1, 2, 18] {
        cl_lengths[symbol] = 2;
    }
    let cl_codes = canonical_codes(&cl_lengths);

    let mut writer = BitWriter::new();
    // BFINAL=1, BTYPE=10 (dynamic).
    writer.write_bits(1 | (2 << 1), 3);
    writer.write_bits(286 - 257, 5);
    writer.write_bits(32 - 1, 5);
    writer.write_bits(19 - 4, 4);
    for &symbol in &CODE_LENGTH_ORDER {
        writer.write_bits(u32::from(cl_lengths[symbol]), 3);
    }
    let emit_cl = |writer: &mut BitWriter, symbol: usize, extra: Option<(u32, u8)>| {
        let (code, length) = cl_codes[symbol];
        writer.write_code(code, length);
        if let Some((value, bits)) = extra {
            writer.write_bits(value, bits);
        }
    };
    // Literal/length lengths: 65 zeros, 1, 190 zeros, 2, 28 zeros, 2.
    emit_cl(&mut writer, 18, Some((54, 7))); // 11 + 54 = 65 zeros
    emit_cl(&mut writer, 1, None);
    emit_cl(&mut writer, 18, Some((127, 7))); // 138 zeros
    emit_cl(&mut writer, 18, Some((41, 7))); // 52 zeros
    emit_cl(&mut writer, 2, None);
    emit_cl(&mut writer, 18, Some((17, 7))); // 28 zeros
    emit_cl(&mut writer, 2, None);
    // Distance lengths: index 0 is 1, indices 1..=30 are zero, index 31 is 1.
    emit_cl(&mut writer, 1, None);
    emit_cl(&mut writer, 18, Some((19, 7))); // 30 zeros
    emit_cl(&mut writer, 1, None);

    let emit_lit = |writer: &mut BitWriter, symbol: usize| {
        let (code, length) = lit_codes[symbol];
        writer.write_code(code, length);
    };
    // 'A', then length 103 at distance 1.
    emit_lit(&mut writer, 65);
    emit_lit(&mut writer, 285);
    writer.write_bits(100, 16);
    writer.write_code(dist_codes[0].0, dist_codes[0].1);
    // Length 65,538 at distance 1 fills the 64 KiB history.
    emit_lit(&mut writer, 285);
    writer.write_bits(65_535, 16);
    writer.write_code(dist_codes[0].0, dist_codes[0].1);
    // Length 10 at distance 65,536 via distance code 31.
    emit_lit(&mut writer, 285);
    writer.write_bits(7, 16);
    writer.write_code(dist_codes[31].0, dist_codes[31].1);
    writer.write_bits(16_383, 14);
    emit_lit(&mut writer, 256);
    writer.finish()
}

#[test]
fn dynamic_block_with_32_distance_codes_uses_codes_30_and_31() {
    let stream = dynamic_32_distance_stream();
    let expected = vec![b'A'; 1 + 103 + 65_538 + 10];
    assert_eq!(expected.len(), 65_652);
    assert_eq!(
        decompress_deflate64(&stream, expected.len()).unwrap(),
        expected
    );
    assert!(matches!(
        decompress_deflate64(&stream, expected.len() - 1),
        Err(CodecError::OutputLimitExceeded { .. })
    ));
    assert_eq!(
        decode_streaming(&stream, 19, 3, u64::MAX).unwrap(),
        expected
    );
}

#[test]
fn decoder_reset_reuses_history_without_leaking_previous_output() {
    let mut writer = BitWriter::new();
    emit_fixed_header(&mut writer, true);
    for &byte in b"first member" {
        emit_fixed_symbol(&mut writer, u16::from(byte));
    }
    emit_fixed_symbol(&mut writer, 256);
    let first = writer.finish();
    let second = literal_and_length285(b'Q', 19, 0, 0, 0);

    let mut decoder = Deflate64Decoder::new();
    let mut output = [0u8; 64];
    let outcome = decoder.decode(&first, &mut output).unwrap();
    assert_eq!(outcome.status, DecodeStatus::Finished);
    assert_eq!(
        &output[..outcome.produced_output],
        b"first member".as_slice()
    );
    assert!(decoder.is_finished());
    assert_eq!(decoder.total_output(), 12);

    decoder.reset_with_output_limit(23);
    assert!(!decoder.is_finished());
    assert_eq!(decoder.total_output(), 0);
    let outcome = decoder.decode(&second, &mut output).unwrap();
    assert_eq!(outcome.status, DecodeStatus::Finished);
    assert_eq!(outcome.produced_output, 23);
    assert_eq!(&output[..23], vec![b'Q'; 23].as_slice());
}

#[test]
fn corrupt_and_truncated_streams_never_panic() {
    let mut literal = BitWriter::new();
    emit_fixed_header(&mut literal, true);
    for &byte in b"resilience deflate64 stream" {
        emit_fixed_symbol(&mut literal, u16::from(byte));
    }
    emit_fixed_symbol(&mut literal, 256);
    let streams = [
        literal.finish(),
        literal_and_length285(b'R', 300, 0, 0, 0),
        dynamic_32_distance_stream(),
    ];
    for stream in streams {
        for prefix in 0..stream.len() {
            let _ = decompress_deflate64(&stream[..prefix], 200_000);
        }
        for index in 0..stream.len() {
            for bit in 0..8u8 {
                let mut mutated = stream.clone();
                mutated[index] ^= 1 << bit;
                if let Ok(output) = decompress_deflate64(&mutated, 200_000) {
                    assert!(output.len() <= 200_000);
                }
            }
        }
    }
}
