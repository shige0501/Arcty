//! 7z folder decoding pipeline and output verification.

use super::parser::*;
use super::*;

pub(super) fn decode_folder(
    input: &dyn ArchiveInput,
    folder: &Folder,
    limits: &SevenZLimits,
    output_budget: u64,
) -> Result<Vec<u8>, FormatError> {
    let final_size = folder.final_unpack_size;
    if final_size > output_budget {
        return Err(limit_error("output", output_budget, None));
    }
    if folder.pack_size > limits.max_packed_stream_size {
        return Err(limit_error(
            "7z packed stream size",
            limits.max_packed_stream_size,
            Some(folder.pack_offset),
        ));
    }
    let pack_length = usize::try_from(folder.pack_size).map_err(|_| {
        invalid(
            "7z packed stream size does not fit the address space",
            Some(folder.pack_offset),
        )
    })?;
    let mut packed = vec![0u8; pack_length];
    input
        .read_exact_at(folder.pack_offset, &mut packed)
        .map_err(io_error)?;
    if let Some(expected) = folder.pack_crc32 {
        let actual = crc32(&packed);
        if actual != expected {
            return Err(FormatError::new(
                FormatErrorKind::ChecksumMismatch { expected, actual },
                Some(folder.pack_offset),
                None,
            ));
        }
    }

    let mut remaining_budget = output_budget;
    let mut current = packed;
    for step in &folder.steps {
        let expected = step.unpack_size;
        if expected > remaining_budget {
            return Err(limit_error("output", output_budget, None));
        }
        let lzma_limits = LzmaLimits {
            max_dictionary_size: limits.max_dictionary_size,
            max_output_size: remaining_budget,
        };
        let output = match step.method {
            SevenZMethod::Copy => {
                if current.len() as u64 != expected {
                    return Err(invalid_data(
                        "Copy stream length does not match its declared unpacked size",
                        None,
                    ));
                }
                current
            }
            SevenZMethod::Lzma => {
                lzma::decompress_lzma(&current, &step.props, expected, lzma_limits)
                    .map_err(|error| map_codec_error(error, None))?
            }
            SevenZMethod::BcjX86
            | SevenZMethod::BcjArm
            | SevenZMethod::BcjArmThumb
            | SevenZMethod::BcjPowerPc
            | SevenZMethod::BcjSparc
            | SevenZMethod::BcjIa64 => {
                let now_pos = if step.props.len() == 4 {
                    u32::from_le_bytes(step.props.as_slice().try_into().unwrap())
                } else {
                    0
                };
                let mut data = current;
                match step.method {
                    SevenZMethod::BcjX86 => arcty_codecs::xz::x86_bcj_decode(&mut data, now_pos),
                    SevenZMethod::BcjArm => arcty_codecs::xz::arm_bcj_decode(&mut data, now_pos),
                    SevenZMethod::BcjArmThumb => {
                        arcty_codecs::xz::armthumb_bcj_decode(&mut data, now_pos)
                    }
                    SevenZMethod::BcjPowerPc => {
                        arcty_codecs::xz::powerpc_bcj_decode(&mut data, now_pos)
                    }
                    SevenZMethod::BcjSparc => {
                        arcty_codecs::xz::sparc_bcj_decode(&mut data, now_pos)
                    }
                    SevenZMethod::BcjIa64 => arcty_codecs::xz::ia64_bcj_decode(&mut data, now_pos),
                    _ => unreachable!(),
                }
                data
            }
            SevenZMethod::Bzip2 => arcty_codecs::bzip2::decompress_bzip2(&current, expected)
                .map_err(|error| {
                    FormatError::new(
                        FormatErrorKind::InvalidData(format!("invalid 7z bzip2 stream: {error}")),
                        None,
                        None,
                    )
                })?,
            SevenZMethod::Deflate => {
                #[cfg(feature = "deflate")]
                {
                    let limit = usize::try_from(expected).unwrap_or(usize::MAX);
                    arcty_codecs::deflate::decompress(&current, limit)
                        .map_err(|error| map_codec_error(error, None))?
                }
                #[cfg(not(feature = "deflate"))]
                {
                    return Err(FormatError::new(
                        FormatErrorKind::UnsupportedFeature(
                            "7z Deflate coder requires the deflate feature",
                        ),
                        None,
                        None,
                    ));
                }
            }
            SevenZMethod::Zstd => {
                let result = match &limits.zstd_dictionary {
                    Some(dict) => arcty_codecs::zstd::decompress_zstd_with_dictionary(
                        &current, expected, dict,
                    ),
                    None => arcty_codecs::zstd::decompress_zstd(&current, expected),
                };
                result.map_err(|error| {
                    FormatError::new(
                        FormatErrorKind::InvalidData(format!("invalid 7z zstd stream: {error}")),
                        None,
                        None,
                    )
                })?
            }
            SevenZMethod::Delta => {
                let distance = usize::from(step.props[0]) + 1;
                let mut data = current;
                for index in distance..data.len() {
                    data[index] = data[index].wrapping_add(data[index - distance]);
                }
                data
            }
            SevenZMethod::Lzma2 => {
                let property = *step
                    .props
                    .first()
                    .ok_or_else(|| invalid("missing 7z LZMA2 coder property", None))?;
                lzma::decompress_lzma2(&current, property, expected, lzma_limits)
                    .map_err(|error| map_codec_error(error, None))?
            }
        };
        if output.len() as u64 != expected {
            return Err(invalid_data(
                "decoded size does not match the declared unpacked size",
                None,
            ));
        }
        remaining_budget -= expected;
        current = output;
    }

    if current.len() as u64 != final_size {
        return Err(invalid_data(
            "folder output size does not match its declared unpacked size",
            None,
        ));
    }
    if let Some(expected) = folder.crc32 {
        let actual = crc32(&current);
        if actual != expected {
            return Err(FormatError::new(
                FormatErrorKind::ChecksumMismatch { expected, actual },
                None,
                None,
            ));
        }
    }
    Ok(current)
}
