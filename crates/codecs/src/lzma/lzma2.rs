//! LZMA2 chunk framing and state reset handling.

use super::*;

/// Decodes an LZMA2 stream with a single dictionary property byte.
pub fn decompress_lzma2(
    input: &[u8],
    property: u8,
    unpacked_size: u64,
    limits: LzmaLimits,
) -> Result<Vec<u8>, CodecError> {
    let dictionary_size = lzma2_dictionary_size(property)?;
    check_limits(dictionary_size, unpacked_size, limits)?;
    let length = usize::try_from(unpacked_size).map_err(|_| CodecError::OutputLimitExceeded {
        limit: limits.max_output_size,
        produced: 0,
        requested: unpacked_size,
    })?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(length)
        .map_err(|_| CodecError::OutputLimitExceeded {
            limit: limits.max_output_size,
            produced: 0,
            requested: unpacked_size,
        })?;
    decode_lzma2_into(input, property, unpacked_size, limits, &mut output)?;
    Ok(output)
}

/// Decode an LZMA2 stream from a slice directly into a bounded sink, keeping
/// only a history ring of at most the dictionary size in memory.
pub fn decompress_lzma2_to_sink(
    input: &[u8],
    property: u8,
    unpacked_size: u64,
    limits: LzmaLimits,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, CodecError> {
    let dictionary_size = lzma2_dictionary_size(property)?;
    check_limits(dictionary_size, unpacked_size, limits)?;
    let window = usize::try_from(u64::from(dictionary_size).min(unpacked_size))
        .unwrap_or(usize::MAX)
        .max(1);
    let mut output = StreamingOutput::new(window, sink);
    decode_lzma2_into(input, property, unpacked_size, limits, &mut output)?;
    output.flush()?;
    Ok(output.total as u64)
}

fn decode_lzma2_into<O: LzmaOutput>(
    input: &[u8],
    property: u8,
    unpacked_size: u64,
    limits: LzmaLimits,
    output: &mut O,
) -> Result<(), CodecError> {
    let dictionary_size = lzma2_dictionary_size(property)?;
    check_limits(dictionary_size, unpacked_size, limits)?;
    let length = usize::try_from(unpacked_size).map_err(|_| CodecError::OutputLimitExceeded {
        limit: limits.max_output_size,
        produced: 0,
        requested: unpacked_size,
    })?;
    let mut state: Option<LzmaState> = None;
    let mut dict_base = 0usize;
    let mut position = 0usize;
    let mut need_init_level: u8 = 0xE0;

    loop {
        let control = *input.get(position).ok_or(CodecError::UnexpectedEof)?;
        position += 1;
        if control == 0 {
            if position != input.len() {
                return Err(CodecError::TrailingData);
            }
            break;
        }
        if control < 0x80 {
            if control > 2 {
                return Err(CodecError::InvalidLzmaStream("invalid LZMA2 control byte"));
            }
            if control == 1 {
                dict_base = output.output_len();
                output.reset_history();
                need_init_level = 0xC0;
            } else if need_init_level == 0xE0 {
                return Err(CodecError::InvalidLzmaStream(
                    "LZMA2 stream starts with an uncompressed chunk without dictionary reset",
                ));
            }
            let header = input
                .get(position..position + 2)
                .ok_or(CodecError::UnexpectedEof)?;
            let chunk_length = usize::from(u16::from_be_bytes([header[0], header[1]])) + 1;
            position += 2;
            let chunk = input
                .get(position..position + chunk_length)
                .ok_or(CodecError::UnexpectedEof)?;
            position += chunk_length;
            if output.output_len() + chunk_length > length {
                return Err(CodecError::InvalidLzmaStream(
                    "LZMA2 output exceeds the declared unpacked size",
                ));
            }
            output.append_bytes(chunk)?;
            continue;
        }

        // Compressed LZMA chunk.
        if control < need_init_level {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 chunk does not reset the state required by the previous chunk",
            ));
        }
        need_init_level = 0;
        let header = input
            .get(position..position + 4)
            .ok_or(CodecError::UnexpectedEof)?;
        let unpack_size = ((u32::from(control & 0x1F) << 16)
            | (u32::from(header[0]) << 8)
            | u32::from(header[1]))
            + 1;
        let pack_size = ((u32::from(header[2]) << 8) | u32::from(header[3])) as usize + 1;
        position += 4;
        let reset_properties = control >= 0xC0;
        let reset_state = control >= 0xA0;
        let reset_dictionary = control >= 0xE0;
        if reset_properties {
            let prop_byte = *input.get(position).ok_or(CodecError::UnexpectedEof)?;
            position += 1;
            let (lc, lp, pb) = parse_lc_lp_pb(prop_byte).map_err(|_| {
                CodecError::InvalidLzmaProperties("invalid LZMA2 LZMA property byte")
            })?;
            if reset_dictionary || state.is_none() {
                state = Some(LzmaState::new(LzmaProperties {
                    lc,
                    lp,
                    pb,
                    dictionary_size,
                }));
            } else if let Some(existing) = state.as_mut() {
                existing.set_properties(lc, lp, pb);
            }
        }
        let Some(active) = state.as_mut() else {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 compressed chunk appears before properties were set",
            ));
        };
        if reset_dictionary {
            dict_base = output.output_len();
            output.reset_history();
            active.dictionary_size = dictionary_size;
        }
        if reset_state {
            active.reset_state();
        }
        let chunk = input
            .get(position..position + pack_size)
            .ok_or(CodecError::UnexpectedEof)?;
        position += pack_size;
        let unpack_usize = usize::try_from(unpack_size)
            .map_err(|_| CodecError::InvalidLzmaStream("LZMA2 chunk unpacked size does not fit"))?;
        if output.output_len() + unpack_usize > length {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 output exceeds the declared unpacked size",
            ));
        }
        let mut range = RangeDecoder::new(chunk)?;
        active.decode_chunk(&mut range, output, unpack_usize, dict_base, false)?;
        range.normalize()?;
        if range.position != chunk.len() || range.code != 0 {
            return Err(CodecError::InvalidLzmaStream(
                "LZMA2 chunk did not consume its packed size exactly",
            ));
        }
    }

    if output.output_len() != length {
        return Err(CodecError::InvalidLzmaStream(
            "LZMA2 stream ended before the declared unpacked size",
        ));
    }
    Ok(())
}
