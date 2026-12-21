use arcty_codecs::lz4::{decompress_lz4, xxhash32, Lz4Error};

fn frame_header(flags: u8, content_size: Option<u64>) -> Vec<u8> {
    let mut header = vec![0x40 | flags, 0x40];
    if let Some(size) = content_size {
        header.extend_from_slice(&size.to_le_bytes());
    }
    let checksum = (xxhash32(&header, 0) >> 8) as u8;
    header.push(checksum);
    header
}

fn stored_frame(
    data: &[u8],
    block_checksum: bool,
    content_checksum: bool,
    content_size: bool,
) -> Vec<u8> {
    let mut flags = 0x20;
    if block_checksum {
        flags |= 0x10;
    }
    if content_checksum {
        flags |= 0x04;
    }
    if content_size {
        flags |= 0x08;
    }
    let mut out = 0x184D_2204u32.to_le_bytes().to_vec();
    out.extend_from_slice(&frame_header(
        flags,
        content_size.then_some(data.len() as u64),
    ));
    if !data.is_empty() {
        out.extend_from_slice(&((data.len() as u32) | 0x8000_0000).to_le_bytes());
        out.extend_from_slice(data);
        if block_checksum {
            out.extend_from_slice(&xxhash32(data, 0).to_le_bytes());
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    if content_checksum {
        out.extend_from_slice(&xxhash32(data, 0).to_le_bytes());
    }
    out
}

#[test]
fn decodes_stored_frames_with_all_optional_checks() {
    let frame = stored_frame(b"hello lz4", true, true, true);
    assert_eq!(decompress_lz4(&frame, 1024).unwrap(), b"hello lz4");
    let empty = stored_frame(b"", true, true, true);
    assert!(decompress_lz4(&empty, 0).unwrap().is_empty());
}

#[test]
fn decodes_compressed_block_and_concatenated_skippable_frames() {
    let mut frame = 0x184D_2204u32.to_le_bytes().to_vec();
    frame.extend_from_slice(&frame_header(0x20, None));
    let block = [0x5Bu8, b'h', b'e', b'l', b'l', b'o', 0x05, 0x00];
    frame.extend_from_slice(&(block.len() as u32).to_le_bytes());
    frame.extend_from_slice(&block);
    frame.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        decompress_lz4(&frame, 1024).unwrap(),
        b"hellohellohellohello"
    );

    let mut combined = 0x184D_2A50u32.to_le_bytes().to_vec();
    combined.extend_from_slice(&4u32.to_le_bytes());
    combined.extend_from_slice(b"skip");
    combined.extend_from_slice(&stored_frame(b"one", false, false, false));
    combined.extend_from_slice(&stored_frame(b"two", false, false, false));
    assert_eq!(decompress_lz4(&combined, 1024).unwrap(), b"onetwo");
}

#[test]
fn rejects_checksum_output_limit_dictionary_and_truncation() {
    let mut bad = stored_frame(b"hello", true, true, false);
    let last = bad.len() - 4;
    bad[last] ^= 0xFF;
    assert!(matches!(
        decompress_lz4(&bad, 1024),
        Err(Lz4Error::ChecksumMismatch {
            kind: "content",
            ..
        })
    ));
    let frame = stored_frame(b"hello", false, false, false);
    assert!(matches!(
        decompress_lz4(&frame, 4),
        Err(Lz4Error::OutputLimitExceeded { limit: 4, .. })
    ));
    let mut dict = stored_frame(b"hello", false, false, false);
    dict[4] |= 0x01;
    dict[6] = (xxhash32(&dict[4..6], 0) >> 8) as u8;
    assert!(matches!(
        decompress_lz4(&dict, 1024),
        Err(Lz4Error::UnsupportedDictionary)
    ));
    assert!(matches!(
        decompress_lz4(&frame[..frame.len() - 2], 1024),
        Err(Lz4Error::Truncated)
    ));
}

#[test]
fn streaming_sink_matches_buffered_decoder_and_bounds_output() {
    use arcty_codecs::lz4::decompress_lz4_to_sink;
    let mut frame = 0x184D_2204u32.to_le_bytes().to_vec();
    frame.extend_from_slice(&frame_header(0x20, None));
    let block = [0x5Bu8, b'h', b'e', b'l', b'l', b'o', 0x05, 0x00];
    frame.extend_from_slice(&(block.len() as u32).to_le_bytes());
    frame.extend_from_slice(&block);
    frame.extend_from_slice(&0u32.to_le_bytes());
    let expected = decompress_lz4(&frame, 1024).unwrap();
    let mut collected = Vec::new();
    let written = decompress_lz4_to_sink(&frame, 1024, &mut |chunk| {
        collected.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(collected, expected);
    assert_eq!(written, expected.len() as u64);
    assert!(matches!(
        decompress_lz4_to_sink(&frame, 4, &mut |_| Ok(())),
        Err(Lz4Error::OutputLimitExceeded { limit: 4, .. })
    ));
    let stored = stored_frame(b"stored stream", true, true, true);
    let mut collected = Vec::new();
    decompress_lz4_to_sink(&stored, 1024, &mut |chunk| {
        collected.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(collected, b"stored stream");
}

#[test]
fn decodes_multiple_independent_lz4_blocks_in_order() {
    let frame = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/corpus/lz4/multiblock.lz4"),
    )
    .unwrap();
    let expected = b"multiblock-lz4-payload-".repeat(20000);
    assert_eq!(decompress_lz4(&frame, 1_000_000).unwrap(), expected);
    let mut streamed = Vec::new();
    arcty_codecs::lz4::decompress_lz4_to_sink(&frame, 1_000_000, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, expected);
}

#[test]
fn decodes_legacy_lz4_frame() {
    let bytes: Vec<u8> = "02 21 4c 18 2a 00 00 00 ff 08 68 65 6c 6c 6f 20 6c 7a 34 20 6c 65 67 61 63 79 20 66 72 61 6d 65 0a 17 00 ff ff ff ff ff ff ff ff d5 50 72 61 6d 65 0a".split_whitespace().map(|b| u8::from_str_radix(b,16).unwrap()).collect();
    let expected = b"hello lz4 legacy frame\n".repeat(100);
    assert_eq!(decompress_lz4(&bytes, 10000).unwrap(), expected);
    let mut streamed = Vec::new();
    arcty_codecs::lz4::decompress_lz4_to_sink(&bytes, 10000, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, expected);
}

#[test]
fn malformed_and_truncated_lz4_inputs_never_panic() {
    let frame = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/corpus/lz4/multiblock.lz4"),
    )
    .unwrap();
    let limit = 500_000u64;
    for length in 0..frame.len() {
        if let Ok(out) = decompress_lz4(&frame[..length], limit) {
            assert!(out.len() as u64 <= limit);
        }
    }
    for index in 0..frame.len().min(64) {
        for bit in 0..8u8 {
            let mut mutated = frame.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(out) = decompress_lz4(&mutated, limit) {
                assert!(out.len() as u64 <= limit);
            }
        }
    }
}

#[test]
fn decodes_multiple_legacy_lz4_blocks_in_order() {
    let frame = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/corpus/lz4/multiblock_legacy.lz4"),
    )
    .unwrap();
    let expected = b"legacy-multiblock-payload-0123456789\n".repeat(300000);
    assert_eq!(decompress_lz4(&frame, 20_000_000).unwrap(), expected);
    let mut streamed = Vec::new();
    arcty_codecs::lz4::decompress_lz4_to_sink(&frame, 20_000_000, &mut |chunk| {
        streamed.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(streamed, expected);
}

#[test]
fn malformed_legacy_lz4_blocks_never_panic() {
    let frame = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/corpus/lz4/multiblock_legacy.lz4"),
    )
    .unwrap();
    let limit = 20_000_000u64;
    // Exercise truncation at the header, block boundary, and inside the blocks.
    for length in (0..frame.len()).step_by(97) {
        if let Ok(out) = decompress_lz4(&frame[..length], limit) {
            assert!(out.len() as u64 <= limit);
        }
    }
    for index in 0..frame.len().min(16) {
        for bit in 0..8u8 {
            let mut mutated = frame.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(out) = decompress_lz4(&mutated, limit) {
                assert!(out.len() as u64 <= limit);
            }
        }
    }
}

#[test]
fn reader_streaming_matches_slice_for_multiblock_and_legacy_frames() {
    use arcty_codecs::lz4::decompress_lz4_reader_to_sink;
    use std::io::Read;
    struct Chunked<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl Read for Chunked<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(7).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    for name in ["multiblock.lz4", "multiblock_legacy.lz4"] {
        let frame = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/corpus/lz4")
                .join(name),
        )
        .unwrap();
        let expected = decompress_lz4(&frame, 20_000_000).unwrap();
        let mut output = Vec::new();
        decompress_lz4_reader_to_sink(
            Chunked {
                data: &frame,
                pos: 0,
            },
            20_000_000,
            &mut |chunk| {
                output.extend_from_slice(chunk);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(output, expected, "{name}");
    }
}
