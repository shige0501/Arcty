use arcty_codecs::lzma::{decompress_lzma_unknown_size, LzmaLimits};

fn decode(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

#[test]
fn decodes_legacy_lzma_with_unknown_size_and_bounds_output() {
    let bytes = decode("5d 00 00 80 00 ff ff ff ff ff ff ff ff 00 34 19 49 ee 8d e9 14 8a 6a a5 d6 b6 a5 f3 27 58 28 b8 bb c7 75 2a 68 2e 63 ff ff ef 39 80 00");
    let properties = &bytes[..5];
    let body = &bytes[13..];
    let out = decompress_lzma_unknown_size(body, properties, LzmaLimits::default()).unwrap();
    assert_eq!(out, b"hello lzma world\n".repeat(20));
    let limited = LzmaLimits {
        max_output_size: 10,
        ..LzmaLimits::default()
    };
    assert!(decompress_lzma_unknown_size(body, properties, limited).is_err());
}

#[test]
fn reader_streaming_matches_slice_for_known_and_unknown_size() {
    use arcty_codecs::lzma::{
        decompress_lzma, decompress_lzma_reader, decompress_lzma_unknown_size,
        decompress_lzma_unknown_size_reader, LzmaLimits,
    };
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
            let n = buf.len().min(3).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    let bytes = decode("5d 00 00 80 00 ff ff ff ff ff ff ff ff 00 34 19 49 ee 8d e9 14 8a 6a a5 d6 b6 a5 f3 27 58 28 b8 bb c7 75 2a 68 2e 63 ff ff ef 39 80 00");
    let props = &bytes[..5];
    let body = &bytes[13..];
    let limits = LzmaLimits::default();
    let expected = decompress_lzma_unknown_size(body, props, limits).unwrap();
    assert_eq!(expected, b"hello lzma world\n".repeat(20));
    let got_unknown =
        decompress_lzma_unknown_size_reader(Chunked { data: body, pos: 0 }, props, limits).unwrap();
    assert_eq!(got_unknown, expected);
    let size = expected.len() as u64;
    let known = decompress_lzma(body, props, size, limits).unwrap();
    let got_known =
        decompress_lzma_reader(Chunked { data: body, pos: 0 }, props, size, limits).unwrap();
    assert_eq!(got_known, known);
    assert_eq!(got_known, expected);
}

#[test]
fn malformed_reader_lzma_inputs_never_panic() {
    use arcty_codecs::lzma::{
        decompress_lzma_reader, decompress_lzma_unknown_size_reader, LzmaLimits,
    };
    let bytes = decode("5d 00 00 80 00 ff ff ff ff ff ff ff ff 00 34 19 49 ee 8d e9 14 8a 6a a5 d6 b6 a5 f3 27 58 28 b8 bb c7 75 2a 68 2e 63 ff ff ef 39 80 00");
    let props = &bytes[..5];
    let body = &bytes[13..];
    let limits = LzmaLimits::default();
    for length in 0..body.len() {
        let _ = decompress_lzma_unknown_size_reader(&body[..length], props, limits);
        let _ = decompress_lzma_reader(&body[..length], props, 360, limits);
    }
    for index in 0..body.len().min(16) {
        for bit in 0..8u8 {
            let mut mutated = body.to_vec();
            mutated[index] ^= 1 << bit;
            let _ = decompress_lzma_unknown_size_reader(&mutated[..], props, limits);
            let _ = decompress_lzma_reader(&mutated[..], props, 360, limits);
        }
    }
}

#[test]
fn sink_streaming_matches_buffered_decoding_and_propagates_failures() {
    use arcty_codecs::lzma::{
        decompress_lzma_reader_to_sink, decompress_lzma_unknown_size,
        decompress_lzma_unknown_size_reader_to_sink, LzmaLimits,
    };
    let bytes = decode("5d 00 00 80 00 ff ff ff ff ff ff ff ff 00 34 19 49 ee 8d e9 14 8a 6a a5 d6 b6 a5 f3 27 58 28 b8 bb c7 75 2a 68 2e 63 ff ff ef 39 80 00");
    let props = &bytes[..5];
    let body = &bytes[13..];
    let limits = LzmaLimits::default();
    let expected = b"hello lzma world\n".repeat(20);
    let mut chunks = 0usize;
    let mut output = Vec::new();
    let produced =
        decompress_lzma_reader_to_sink(body, props, expected.len() as u64, limits, &mut |chunk| {
            chunks += 1;
            output.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
    assert_eq!(produced, expected.len() as u64);
    assert_eq!(output, expected);
    assert!(chunks >= 1);

    let mut unknown = Vec::new();
    let produced = decompress_lzma_unknown_size_reader_to_sink(body, props, limits, &mut |chunk| {
        unknown.extend_from_slice(chunk);
        Ok(())
    })
    .unwrap();
    assert_eq!(produced, expected.len() as u64);
    assert_eq!(unknown, expected);

    let limited = LzmaLimits {
        max_output_size: 10,
        ..LzmaLimits::default()
    };
    let limited_result =
        decompress_lzma_unknown_size_reader_to_sink(body, props, limited, &mut |_| Ok(()));
    assert!(
        limited_result.is_err(),
        "unexpected limited result: {limited_result:?}"
    );
    assert!(decompress_lzma_unknown_size(body, props, limited).is_err());
    assert!(decompress_lzma_reader_to_sink(
        body,
        props,
        expected.len() as u64,
        limits,
        &mut |_| Err("sink full".to_owned())
    )
    .is_err());
}
