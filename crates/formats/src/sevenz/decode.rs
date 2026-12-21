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
    // Charge every intermediate coder output against the budget, mirroring
    // the linear chain accounting used before BCJ2 support.
    let mut declared_total = 0u64;
    for coder in &folder.coders {
        declared_total = declared_total
            .checked_add(coder.unpack_size)
            .filter(|&total| total <= output_budget)
            .ok_or_else(|| limit_error("output", output_budget, None))?;
    }

    let mut packs = Vec::with_capacity(folder.packs.len());
    for pack in &folder.packs {
        if pack.size > limits.max_packed_stream_size {
            return Err(limit_error(
                "7z packed stream size",
                limits.max_packed_stream_size,
                Some(pack.offset),
            ));
        }
        let pack_length = usize::try_from(pack.size).map_err(|_| {
            invalid(
                "7z packed stream size does not fit the address space",
                Some(pack.offset),
            )
        })?;
        let mut packed = vec![0u8; pack_length];
        input
            .read_exact_at(pack.offset, &mut packed)
            .map_err(io_error)?;
        if let Some(expected) = pack.crc32 {
            let actual = crc32(&packed);
            if actual != expected {
                return Err(FormatError::new(
                    FormatErrorKind::ChecksumMismatch { expected, actual },
                    Some(pack.offset),
                    None,
                ));
            }
        }
        packs.push(packed);
    }

    let total_inputs = folder.input_sources.len();
    let mut packed_index_for_input = vec![None; total_inputs];
    for (pack_index, &global_input) in folder.packed_inputs.iter().enumerate() {
        let slot = packed_index_for_input
            .get_mut(global_input)
            .ok_or_else(|| invalid("7z packed stream index is out of range", None))?;
        *slot = Some(pack_index);
    }

    let output = decode_coder(
        folder.final_coder,
        folder,
        &packs,
        &packed_index_for_input,
        limits,
        output_budget,
    )?;
    if output.len() as u64 != final_size {
        return Err(invalid_data(
            "folder output size does not match its declared unpacked size",
            None,
        ));
    }
    if let Some(expected) = folder.crc32 {
        let actual = crc32(&output);
        if actual != expected {
            return Err(FormatError::new(
                FormatErrorKind::ChecksumMismatch { expected, actual },
                None,
                None,
            ));
        }
    }
    Ok(output)
}

fn input_data(
    input_index: usize,
    folder: &Folder,
    packs: &[Vec<u8>],
    packed_index_for_input: &[Option<usize>],
    limits: &SevenZLimits,
    output_budget: u64,
) -> Result<Vec<u8>, FormatError> {
    if let Some(source_output) = folder.input_sources.get(input_index).copied().flatten() {
        return decode_coder(
            source_output,
            folder,
            packs,
            packed_index_for_input,
            limits,
            output_budget,
        );
    }
    let pack_index = packed_index_for_input
        .get(input_index)
        .copied()
        .flatten()
        .ok_or_else(|| invalid("7z folder input has no producer", None))?;
    packs
        .get(pack_index)
        .cloned()
        .ok_or_else(|| invalid("7z packed stream index is out of range", None))
}

fn decode_coder(
    coder_index: usize,
    folder: &Folder,
    packs: &[Vec<u8>],
    packed_index_for_input: &[Option<usize>],
    limits: &SevenZLimits,
    output_budget: u64,
) -> Result<Vec<u8>, FormatError> {
    let coder = folder
        .coders
        .get(coder_index)
        .ok_or_else(|| invalid("7z coder output index is out of range", None))?;
    let expected = coder.unpack_size;
    if coder.method == SevenZMethod::Bcj2 {
        if coder.input_count != 4 {
            return Err(invalid("7z BCJ2 coder does not have four inputs", None));
        }
        let mut streams = Vec::with_capacity(4);
        for input_index in coder.input_base..coder.input_base + coder.input_count {
            streams.push(input_data(
                input_index,
                folder,
                packs,
                packed_index_for_input,
                limits,
                output_budget,
            )?);
        }
        let output =
            arcty_codecs::bcj2_decode(&streams[0], &streams[1], &streams[2], &streams[3], expected)
                .map_err(|error| {
                    FormatError::new(
                        FormatErrorKind::InvalidData(format!("invalid 7z BCJ2 stream: {error}")),
                        None,
                        None,
                    )
                })?;
        return Ok(output);
    }
    if coder.input_count != 1 {
        return Err(invalid(
            "7z simple coder does not have exactly one input",
            None,
        ));
    }
    let current = input_data(
        coder.input_base,
        folder,
        packs,
        packed_index_for_input,
        limits,
        output_budget,
    )?;
    let lzma_limits = LzmaLimits {
        max_dictionary_size: limits.max_dictionary_size,
        max_output_size: output_budget,
    };
    let output = match coder.method {
        SevenZMethod::Copy => {
            if current.len() as u64 != expected {
                return Err(invalid_data(
                    "Copy stream length does not match its declared unpacked size",
                    None,
                ));
            }
            current
        }
        SevenZMethod::Lzma => lzma::decompress_lzma(&current, &coder.props, expected, lzma_limits)
            .map_err(|error| map_codec_error(error, None))?,
        SevenZMethod::BcjX86
        | SevenZMethod::BcjArm
        | SevenZMethod::BcjArmThumb
        | SevenZMethod::BcjPowerPc
        | SevenZMethod::BcjSparc
        | SevenZMethod::BcjIa64 => {
            let now_pos = if coder.props.len() == 4 {
                u32::from_le_bytes(coder.props.as_slice().try_into().unwrap())
            } else {
                0
            };
            let mut data = current;
            match coder.method {
                SevenZMethod::BcjX86 => arcty_codecs::xz::x86_bcj_decode(&mut data, now_pos),
                SevenZMethod::BcjArm => arcty_codecs::xz::arm_bcj_decode(&mut data, now_pos),
                SevenZMethod::BcjArmThumb => {
                    arcty_codecs::xz::armthumb_bcj_decode(&mut data, now_pos)
                }
                SevenZMethod::BcjPowerPc => {
                    arcty_codecs::xz::powerpc_bcj_decode(&mut data, now_pos)
                }
                SevenZMethod::BcjSparc => arcty_codecs::xz::sparc_bcj_decode(&mut data, now_pos),
                SevenZMethod::BcjIa64 => arcty_codecs::xz::ia64_bcj_decode(&mut data, now_pos),
                _ => unreachable!(),
            }
            data
        }
        SevenZMethod::Bzip2 => {
            arcty_codecs::bzip2::decompress_bzip2(&current, expected).map_err(|error| {
                FormatError::new(
                    FormatErrorKind::InvalidData(format!("invalid 7z bzip2 stream: {error}")),
                    None,
                    None,
                )
            })?
        }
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
                Some(dict) => {
                    arcty_codecs::zstd::decompress_zstd_with_dictionary(&current, expected, dict)
                }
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
        SevenZMethod::Aes => {
            let password = limits
                .password
                .as_deref()
                .ok_or_else(|| FormatError::new(FormatErrorKind::Encrypted, None, None))?;
            decrypt_7z_aes(&current, &coder.props, password, expected)?
        }
        SevenZMethod::Ppmd => {
            let order = u32::from(coder.props[0]);
            let memory_size = u32::from_le_bytes([
                coder.props[1],
                coder.props[2],
                coder.props[3],
                coder.props[4],
            ]);
            let mut decoder = ppmd_rust::Ppmd7Decoder::new(&current[..], order, memory_size)
                .map_err(|error| {
                    FormatError::new(
                        FormatErrorKind::InvalidData(format!("invalid 7z PPMd stream: {error}")),
                        None,
                        None,
                    )
                })?;
            let length = usize::try_from(expected).map_err(|_| {
                FormatError::new(
                    FormatErrorKind::InvalidData("7z PPMd output size does not fit".to_owned()),
                    None,
                    None,
                )
            })?;
            let mut output = vec![0u8; length];
            std::io::Read::read_exact(&mut decoder, &mut output).map_err(|error| {
                FormatError::new(
                    FormatErrorKind::InvalidData(format!("invalid 7z PPMd stream: {error}")),
                    None,
                    None,
                )
            })?;
            if !decoder.is_finished_ok() {
                return Err(invalid_data(
                    "7z PPMd range coder did not finish cleanly",
                    None,
                ));
            }
            output
        }
        SevenZMethod::Delta => {
            let distance = usize::from(coder.props[0]) + 1;
            let mut data = current;
            for index in distance..data.len() {
                data[index] = data[index].wrapping_add(data[index - distance]);
            }
            data
        }
        SevenZMethod::Lzma2 => {
            let property = *coder
                .props
                .first()
                .ok_or_else(|| invalid("missing 7z LZMA2 coder property", None))?;
            lzma::decompress_lzma2(&current, property, expected, lzma_limits)
                .map_err(|error| map_codec_error(error, None))?
        }
        SevenZMethod::Bcj2 => unreachable!("BCJ2 is handled before simple coders"),
    };
    if output.len() as u64 != expected {
        return Err(invalid_data(
            "decoded size does not match the declared unpacked size",
            None,
        ));
    }
    Ok(output)
}

fn derive_7z_aes_key(cycles: u8, salt: &[u8], password: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut sha = sha2::Sha256::new();
    let mut extra = [0u8; 8];
    for _ in 0..(1u64 << cycles) {
        sha.update(salt);
        sha.update(password);
        sha.update(extra);
        for item in &mut extra {
            *item = item.wrapping_add(1);
            if *item != 0 {
                break;
            }
        }
    }
    sha.finalize().into()
}

#[allow(clippy::manual_is_multiple_of)]
fn decrypt_7z_aes(
    current: &[u8],
    properties: &[u8],
    password: &[u8],
    expected: u64,
) -> Result<Vec<u8>, FormatError> {
    use aes::cipher::block_padding::NoPadding;
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    if properties.len() < 2 {
        return Err(invalid("7z AES properties are too short", None));
    }
    let b0 = properties[0];
    let b1 = properties[1];
    let cycles = b0 & 63;
    let iv_size = usize::from(((b0 >> 6) & 1) + (b1 & 15));
    let salt_size = usize::from(((b0 >> 7) & 1) + (b1 >> 4));
    if 2 + salt_size + iv_size > properties.len() {
        return Err(invalid("7z AES salt/IV sizes exceed properties", None));
    }
    if cycles > 24 {
        return Err(invalid("7z AES key-derivation cycles are too large", None));
    }
    let salt = &properties[2..2 + salt_size];
    let mut iv = [0u8; 16];
    iv[..iv_size].copy_from_slice(&properties[2 + salt_size..2 + salt_size + iv_size]);
    let key = if cycles == 0x3F {
        let mut key = [0u8; 32];
        key[..salt_size].copy_from_slice(salt);
        let count = password.len().min(32 - salt_size);
        key[salt_size..salt_size + count].copy_from_slice(&password[..count]);
        key
    } else {
        derive_7z_aes_key(cycles, salt, password)
    };
    let mut data = current.to_vec();
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(invalid(
            "7z AES ciphertext is not a non-empty block multiple",
            None,
        ));
    }
    let cipher = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)
        .map_err(|_| invalid("invalid 7z AES key/IV", None))?;
    let decrypted = cipher
        .decrypt_padded_mut::<NoPadding>(&mut data)
        .map_err(|_| invalid("invalid 7z AES ciphertext", None))?;
    let length =
        usize::try_from(expected).map_err(|_| invalid("7z AES output size does not fit", None))?;
    if length > decrypted.len() {
        return Err(invalid("7z AES output is shorter than declared", None));
    }
    Ok(decrypted[..length].to_vec())
}
