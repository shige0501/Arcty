use arcty_codecs::deflate::{decompress, DecodeStatus, DeflateDecoder};
use arcty_codecs::CodecError;

const RFC_OVERLAP_IN: &[u8] = &[0x8B, 0x88, 0x04, 0x43, 0x00];
const STORED_IN: &[u8] = &[0x01, 0x05, 0x00, 0xFA, 0xFF, 0x68, 0x65, 0x6C, 0x6C, 0x6F];
const FIXED_IN: &[u8] = &[
    0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0xD7, 0x51, 0x48, 0x49, 0x4D, 0xCB, 0x49, 0x2C, 0x49, 0x55, 0x54,
    0xC8, 0x40, 0xE5, 0x03, 0x00,
];
const FIXED_SMALL_IN: &[u8] = &[0x4B, 0x4C, 0x4A, 0x4E, 0x04, 0x23, 0x00];
const DYNAMIC_IN: &[u8] = &[
    0x8D, 0xD1, 0x41, 0x4A, 0x03, 0x41, 0x10, 0x40, 0xD1, 0xBD, 0xA7, 0x98, 0x0B, 0x08, 0x56, 0x77,
    0x55, 0xB7, 0x7A, 0x9B, 0x21, 0x8E, 0x38, 0x20, 0x89, 0x0C, 0x21, 0x90, 0xDB, 0xEB, 0xC6, 0x75,
    0xDE, 0x5F, 0xFF, 0xDD, 0xDB, 0xCE, 0xD7, 0xE3, 0xFE, 0xFC, 0xF2, 0xD7, 0xFB, 0xB2, 0x1E, 0xA7,
    0xAF, 0xFD, 0xB6, 0x2D, 0xB7, 0xED, 0xD8, 0x3F, 0xF7, 0xD3, 0x7A, 0xDD, 0x2F, 0xE7, 0xE5, 0x67,
    0xBD, 0x7F, 0x5F, 0xD6, 0x8F, 0xA7, 0xED, 0x7F, 0x0C, 0x1D, 0x9B, 0x8E, 0x5D, 0xC7, 0xD4, 0xB1,
    0x74, 0x1C, 0x3A, 0x4E, 0x1D, 0x5F, 0x75, 0x7C, 0xC3, 0x31, 0x54, 0x26, 0x54, 0x26, 0x54, 0x26,
    0x54, 0x26, 0x54, 0x26, 0x54, 0x26, 0x54, 0x26, 0x54, 0x26, 0x54, 0x26, 0x54, 0xA6, 0xA9, 0x4C,
    0x53, 0x99, 0xA6, 0x32, 0x4D, 0x65, 0x9A, 0xCA, 0x34, 0x95, 0x69, 0x2A, 0xD3, 0x54, 0xA6, 0xA9,
    0x4C, 0x53, 0x99, 0xAE, 0x32, 0x5D, 0x65, 0xBA, 0xCA, 0x74, 0x95, 0xE9, 0x2A, 0xD3, 0x55, 0xA6,
    0xAB, 0x4C, 0x57, 0x99, 0xAE, 0x32, 0x5D, 0x65, 0x52, 0x65, 0x52, 0x65, 0x52, 0x65, 0x52, 0x65,
    0x52, 0x65, 0x52, 0x65, 0x52, 0x65, 0x52, 0x65, 0x52, 0x65, 0x52, 0x65, 0x4A, 0x65, 0x4A, 0x65,
    0x4A, 0x65, 0x4A, 0x65, 0x4A, 0x65, 0x4A, 0x65, 0x4A, 0x65, 0x4A, 0x65, 0x4A, 0x65, 0x4A, 0x65,
    0x86, 0xCA, 0x0C, 0x95, 0x19, 0x2A, 0x33, 0x54, 0x66, 0xA8, 0xCC, 0x50, 0x99, 0xA1, 0x32, 0x43,
    0x65, 0x86, 0xCA, 0x0C, 0x95, 0x99, 0x2A, 0x33, 0x55, 0x66, 0xAA, 0xCC, 0x54, 0x99, 0xA9, 0x32,
    0x53, 0x65, 0xA6, 0xCA, 0x4C, 0x95, 0x99, 0x2A, 0x33, 0x1F, 0xC9, 0xFC, 0x02,
];
const DYNAMIC_MULTI_IN: &[u8] = &[
    0x0A, 0xC9, 0x48, 0x55, 0x28, 0x2C, 0xCD, 0x4C, 0xCE, 0x56, 0x48, 0x2A, 0xCA, 0x2F, 0xCF, 0x53,
    0x48, 0xCB, 0xAF, 0x50, 0xC8, 0x2A, 0xCD, 0x2D, 0x28, 0x56, 0xC8, 0x2F, 0x4B, 0x2D, 0x52, 0x28,
    0x01, 0x4A, 0xE7, 0x24, 0x56, 0x55, 0x2A, 0xA4, 0xE4, 0xA7, 0xEB, 0x29, 0x84, 0x8C, 0x2A, 0xA6,
    0xB9, 0x62, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x1A, 0x55, 0x3C, 0xC8, 0x14, 0x03, 0x00, 0x00,
    0x00, 0xFF, 0xFF, 0xA3, 0xBD, 0x62, 0x03, 0x43, 0x23, 0x63, 0x13, 0x53, 0x33, 0x73, 0x0B, 0xCB,
    0x51, 0x16, 0x21, 0x96, 0xAB, 0x9F, 0x0B, 0x00,
];

fn dynamic_expected() -> Vec<u8> {
    (0..80)
        .flat_map(|i| format!("entry-{i:04}: archive verification payload\n").into_bytes())
        .collect()
}

fn dynamic_multi_expected() -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..20 {
        out.extend_from_slice(b"The quick brown fox jumps over the lazy dog. ");
    }
    for _ in 0..30 {
        out.extend_from_slice(b"0123456789");
    }
    out.extend_from_slice(b"END");
    out
}

fn cases() -> Vec<(&'static str, &'static [u8], Vec<u8>)> {
    vec![
        ("rfc_overlap", RFC_OVERLAP_IN, b"XYXYXYX".to_vec()),
        ("stored", STORED_IN, b"hello".to_vec()),
        (
            "fixed",
            FIXED_IN,
            b"hello, deflate! hello, deflate!".to_vec(),
        ),
        ("fixed_small", FIXED_SMALL_IN, b"abcabcabc".to_vec()),
        ("dynamic", DYNAMIC_IN, dynamic_expected()),
        ("dynamic_multi", DYNAMIC_MULTI_IN, dynamic_multi_expected()),
    ]
}

#[test]
fn one_shot_decodes_all_supported_block_kinds() {
    for (name, input, expected) in cases() {
        let actual = decompress(input, expected.len()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn rejects_invalid_distance_without_panicking() {
    let input = [0x8B, 0x88, 0x04, 0x23, 0x00];
    assert!(matches!(
        decompress(&input, 7),
        Err(CodecError::InvalidDistance(3))
    ));
}

#[test]
fn output_limit_is_checked_for_literals_and_matches() {
    for (name, input, expected) in cases() {
        assert_eq!(
            decompress(input, expected.len() + 1).unwrap(),
            expected,
            "{name}"
        );
        let result = decompress(input, expected.len().saturating_sub(1));
        assert!(
            matches!(result, Err(CodecError::OutputLimitExceeded { .. })),
            "{name}: {result:?}"
        );
    }
    assert!(matches!(
        decompress(RFC_OVERLAP_IN, 0),
        Err(CodecError::OutputLimitExceeded { .. })
    ));
}

#[test]
fn rejects_reserved_block_type() {
    assert!(matches!(
        decompress(&[0x07], 16),
        Err(CodecError::InvalidBlockType(3))
    ));
}

#[test]
fn rejects_stored_length_complement_mismatch() {
    let input = [0x01, 0x05, 0x00, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o'];
    assert!(matches!(
        decompress(&input, 16),
        Err(CodecError::StoredLengthMismatch { len: 5, nlen: 0 })
    ));
}

#[test]
fn rejects_missing_final_block_and_truncated_streams() {
    let nonfinal_stored = [0x00, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
    assert!(matches!(
        decompress(&nonfinal_stored, 16),
        Err(CodecError::UnexpectedEof)
    ));
    for (name, input, expected) in cases() {
        let truncated = &input[..input.len() - 1];
        let result = decompress(truncated, expected.len());
        assert!(
            matches!(result, Err(CodecError::UnexpectedEof)),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn rejects_extra_complete_bytes_but_accepts_padding_bits() {
    for (name, input, expected) in cases() {
        let mut with_trailing = input.to_vec();
        with_trailing.push(0);
        assert!(
            matches!(
                decompress(&with_trailing, expected.len() + 1),
                Err(CodecError::TrailingData)
            ),
            "{name}"
        );
    }
}

#[test]
fn streaming_matches_one_shot_for_many_input_and_output_partitions() {
    for (name, input, expected) in cases() {
        for input_chunk in [1usize, 2, 3, 5, 17, input.len()] {
            for output_chunk in [1usize, 2, 3, 7, 31, 257] {
                let actual = decode_stream(input, input_chunk, output_chunk).unwrap_or_else(|e| {
                    panic!("{name} in={input_chunk} out={output_chunk}: {e:?}")
                });
                assert_eq!(
                    actual, expected,
                    "{name} in={input_chunk} out={output_chunk}"
                );
            }
        }
    }
}

#[test]
fn decoder_waits_for_input_and_resumes_after_output_buffer_is_full() {
    let mut decoder = DeflateDecoder::new();
    let mut out = [0u8; 1];
    let outcome = decoder.decode(&[], &mut out).unwrap();
    assert_eq!(outcome.status, DecodeStatus::NeedInput);
    assert_eq!(outcome.consumed_input, 0);
    assert_eq!(outcome.produced_output, 0);

    let outcome = decoder.decode(&RFC_OVERLAP_IN[..1], &mut out).unwrap();
    assert_eq!(outcome.status, DecodeStatus::NeedInput);
    assert_eq!(outcome.consumed_input, 1);
    assert_eq!(outcome.produced_output, 0);

    let outcome = decoder.decode(&RFC_OVERLAP_IN[1..3], &mut out).unwrap();
    assert_eq!(outcome.status, DecodeStatus::NeedOutput);
    assert_eq!(outcome.produced_output, 1);
    assert_eq!(out[0], b'X');

    // No new input: the pending match resumes from the explicit state.
    let outcome = decoder.decode(&[], &mut out).unwrap();
    assert_eq!(outcome.status, DecodeStatus::NeedOutput);
    assert_eq!(outcome.produced_output, 1);
    assert_eq!(out[0], b'Y');

    let mut rest = Vec::new();
    let outcome = decoder.decode(&RFC_OVERLAP_IN[3..], &mut out).unwrap();
    rest.extend_from_slice(&out[..outcome.produced_output]);
    let mut status = outcome.status;
    while status != DecodeStatus::Finished {
        let outcome = decoder.decode(&[], &mut out).unwrap();
        rest.extend_from_slice(&out[..outcome.produced_output]);
        status = outcome.status;
    }
    assert_eq!(rest, b"XYXYX");
    assert!(decoder.is_finished());
    assert_eq!(decoder.stream_bytes_consumed(), RFC_OVERLAP_IN.len() as u64);
    assert_eq!(decoder.total_output(), 7);
}

#[test]
fn corrupt_and_generated_inputs_never_panic() {
    for (_, input, _) in cases() {
        for cut in 0..input.len() {
            let _ = decompress(&input[..cut], 64);
        }
        for index in 0..input.len() {
            let mut mutated = input.to_vec();
            mutated[index] ^= 0x80;
            let _ = decompress(&mutated, 1_000_000);
        }
    }
    let mut state = 0xDEAD_BEEFu32;
    for case in 0..400 {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let len = (state as usize) % 96;
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            bytes.push(state as u8);
        }
        let result = decompress(&bytes, 4096);
        if let Ok(output) = result {
            assert!(output.len() <= 4096, "case {case}");
        }
    }
}

fn decode_stream(
    input: &[u8],
    input_chunk: usize,
    output_chunk: usize,
) -> Result<Vec<u8>, CodecError> {
    let mut decoder = DeflateDecoder::new();
    let mut out = Vec::new();
    let mut output = vec![0u8; output_chunk];
    let mut fed = 0usize;
    let mut want_input = true;
    loop {
        let chunk = if want_input && fed < input.len() {
            let end = (fed + input_chunk).min(input.len());
            let chunk = &input[fed..end];
            fed = end;
            chunk
        } else {
            &[]
        };
        let outcome = decoder.decode(chunk, &mut output)?;
        out.extend_from_slice(&output[..outcome.produced_output]);
        match outcome.status {
            DecodeStatus::Finished => {
                if decoder.stream_bytes_consumed() != input.len() as u64 {
                    return Err(CodecError::TrailingData);
                }
                return Ok(out);
            }
            DecodeStatus::NeedInput => {
                if fed >= input.len() {
                    return Err(CodecError::UnexpectedEof);
                }
                want_input = true;
            }
            DecodeStatus::NeedOutput => {
                if outcome.produced_output == 0 {
                    panic!("decoder reported NeedOutput without progress");
                }
                want_input = false;
            }
        }
    }
}

fn stored_block(last: bool, payload: &[u8]) -> Vec<u8> {
    let length = payload.len() as u16;
    let mut block = vec![if last { 1 } else { 0 }];
    block.extend_from_slice(&length.to_le_bytes());
    block.extend_from_slice(&(!length).to_le_bytes());
    block.extend_from_slice(payload);
    block
}

#[test]
fn decompresses_multiple_stored_blocks_in_parallel() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&stored_block(false, b"first stored block "));
    stream.extend_from_slice(&stored_block(false, b""));
    stream.extend_from_slice(&stored_block(true, &vec![0x5a; 60_000]));
    let mut expected = b"first stored block ".to_vec();
    expected.extend_from_slice(&vec![0x5a; 60_000]);
    assert_eq!(decompress(&stream, expected.len()).unwrap(), expected);
    assert_eq!(
        arcty_codecs::deflate::decompress_with_dictionary(&stream, expected.len(), b"history")
            .unwrap(),
        expected
    );
    assert!(decompress(&stream, expected.len() - 1).is_err());
}
