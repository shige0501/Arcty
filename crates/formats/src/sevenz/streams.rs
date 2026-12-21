//! 7z StreamsInfo parsing: folders, coders, bind pairs and substreams.

use super::parser::*;
use super::*;

pub(super) fn parse_folder(
    cur: &mut Cursor<'_>,
    limits: &SevenZLimits,
) -> Result<FolderDef, FormatError> {
    let num_coders = cur.read_number()?;
    if num_coders == 0 {
        return Err(cur.error("7z folder has no coders"));
    }
    if num_coders > limits.max_coders_per_folder as u64 {
        return Err(limit_error(
            "7z coders per folder",
            limits.max_coders_per_folder as u64,
            cur.offset(),
        ));
    }
    let num_coders = usize::try_from(num_coders)
        .map_err(|_| cur.error("7z coder count does not fit the address space"))?;
    let mut coders = Vec::with_capacity(num_coders);
    let mut total_in = 0usize;
    let mut total_out = 0usize;

    for _ in 0..num_coders {
        let flags = cur.read_u8()?;
        if flags & 0xC0 != 0 {
            if flags & 0x80 != 0 {
                return Err(FormatError::new(
                    FormatErrorKind::UnsupportedFeature(
                        "7z alternative coder methods are not supported",
                    ),
                    cur.offset(),
                    None,
                ));
            }
            return Err(cur.error("reserved 7z coder flag bits are set"));
        }
        let id_size = usize::from(flags & 0x0F);
        if id_size == 0 || id_size > 15 {
            return Err(cur.error("invalid 7z coder id size"));
        }
        let id = cur.read_exact(id_size)?;
        let method = match id {
            [0x00] => SevenZMethod::Copy,
            [0x03, 0x01, 0x01] => SevenZMethod::Lzma,
            [0x21] => SevenZMethod::Lzma2,
            [0x03, 0x03, 0x01, 0x03] => SevenZMethod::BcjX86,
            [0x03, 0x03, 0x01, 0x1b] => SevenZMethod::Bcj2,
            [0x03, 0x03, 0x05, 0x01] => SevenZMethod::BcjArm,
            [0x03, 0x03, 0x07, 0x01] => SevenZMethod::BcjArmThumb,
            [0x03, 0x03, 0x02, 0x05] => SevenZMethod::BcjPowerPc,
            [0x03, 0x03, 0x08, 0x05] => SevenZMethod::BcjSparc,
            [0x03, 0x03, 0x04, 0x01] => SevenZMethod::BcjIa64,
            [0x03] => SevenZMethod::Delta,
            [0x03, 0x04, 0x01] => SevenZMethod::Ppmd,
            [0x04, 0x02, 0x02] => SevenZMethod::Bzip2,
            [0x04, 0x01, 0x08] => SevenZMethod::Deflate,
            [0x04, 0xF7, 0x11, 0x01] => SevenZMethod::Zstd,
            [0x06, 0xF1, 0x07, 0x01] => {
                if limits.password.is_some() {
                    SevenZMethod::Aes
                } else {
                    return Err(FormatError::new(
                        FormatErrorKind::Encrypted,
                        cur.offset(),
                        None,
                    ));
                }
            }
            other => {
                return Err(FormatError::new(
                    FormatErrorKind::UnsupportedMethod(other.to_vec()),
                    cur.offset(),
                    None,
                ));
            }
        };

        let (inputs, outputs) = if flags & 0x10 != 0 {
            let inputs = cur.read_number()?;
            let outputs = cur.read_number()?;
            if inputs == 0 || outputs == 0 || inputs > 64 || outputs > 64 {
                return Err(cur.error("unsupported 7z coder stream counts"));
            }
            (inputs as usize, outputs as usize)
        } else {
            (1usize, 1usize)
        };
        let valid_streams = match method {
            SevenZMethod::Bcj2 => inputs == 4 && outputs == 1,
            _ => inputs == 1 && outputs == 1,
        };
        if !valid_streams {
            return Err(FormatError::new(
                FormatErrorKind::UnsupportedFeature(
                    "7z coder stream counts do not match its supported layout",
                ),
                cur.offset(),
                None,
            ));
        }

        let props = if flags & 0x20 != 0 {
            let size = cur.read_number()?;
            if size > limits.max_coder_properties_size {
                return Err(limit_error(
                    "7z coder properties size",
                    limits.max_coder_properties_size,
                    cur.offset(),
                ));
            }
            let size = usize::try_from(size)
                .map_err(|_| cur.error("7z coder property size does not fit"))?;
            cur.read_exact(size)?.to_vec()
        } else {
            Vec::new()
        };
        validate_coder_props(method, &props, limits, cur.offset())?;

        let input_base = total_in;
        total_in = total_in
            .checked_add(inputs)
            .ok_or_else(|| cur.error("7z coder input count overflows"))?;
        total_out = total_out
            .checked_add(outputs)
            .ok_or_else(|| cur.error("7z coder output count overflows"))?;
        if total_in > 64 || total_out > 64 {
            return Err(cur.error("too many coder streams in 7z folder"));
        }
        coders.push(CoderDef {
            method,
            props,
            input_base,
            input_count: inputs,
        });
    }

    // Every supported coder has exactly one output stream, so global output
    // indices coincide with coder indices. Input indices are tracked per
    // coder in `CoderDef::input_base`.
    let num_bind_pairs = total_out
        .checked_sub(1)
        .ok_or_else(|| cur.error("7z folder has no output stream"))?;
    let mut bound_in = vec![false; total_in];
    let mut bound_out = vec![false; total_out];
    let mut input_sources: Vec<Option<usize>> = vec![None; total_in];
    for _ in 0..num_bind_pairs {
        let in_index = cur.read_number()?;
        let out_index = cur.read_number()?;
        if in_index >= total_in as u64 || out_index >= total_out as u64 {
            return Err(cur.error("7z bind pair index is out of range"));
        }
        let in_index = in_index as usize;
        let out_index = out_index as usize;
        if bound_in[in_index] || bound_out[out_index] {
            return Err(cur.error("duplicate 7z bind pair index"));
        }
        bound_in[in_index] = true;
        bound_out[out_index] = true;
        input_sources[in_index] = Some(out_index);
    }

    let num_packed = total_in
        .checked_sub(num_bind_pairs)
        .ok_or_else(|| cur.error("invalid 7z packed stream count"))?;
    if num_packed == 0 || num_packed > total_in {
        return Err(cur.error("invalid 7z packed stream count"));
    }
    let mut packed_inputs = Vec::with_capacity(num_packed);
    if num_packed > 1 {
        let mut seen = vec![false; total_in];
        for _ in 0..num_packed {
            let index = cur.read_number()?;
            if index >= total_in as u64 {
                return Err(cur.error("7z packed stream index is out of range"));
            }
            let index = index as usize;
            if seen[index] || bound_in[index] {
                return Err(cur.error("invalid or duplicate 7z packed stream index"));
            }
            seen[index] = true;
            packed_inputs.push(index);
        }
        for (index, &is_bound) in bound_in.iter().enumerate() {
            if !is_bound && !seen[index] {
                return Err(cur.error("missing 7z packed stream index"));
            }
        }
    } else {
        let mut found = None;
        for (index, &is_bound) in bound_in.iter().enumerate() {
            if !is_bound {
                if found.is_some() {
                    return Err(cur.error("ambiguous 7z packed stream input"));
                }
                found = Some(index);
            }
        }
        packed_inputs.push(found.ok_or_else(|| cur.error("missing 7z packed stream input"))?);
    }

    let mut unbound_outputs = Vec::new();
    for (index, &is_bound) in bound_out.iter().enumerate() {
        if !is_bound {
            unbound_outputs.push(index);
        }
    }
    if unbound_outputs.len() != 1 {
        return Err(cur.error("7z folder must have exactly one unbound output"));
    }
    let final_out_index = unbound_outputs[0];

    // Validate that the coder graph rooted at the final output is acyclic and
    // connected. This covers simple linear chains as well as the multi-input
    // BCJ2 layout (one LZMA2/coder output bound to BCJ2's main input, with the
    // remaining three inputs supplied by packed side streams).
    let mut state = vec![0u8; num_coders];
    visit_coder_graph(final_out_index, &coders, &input_sources, &mut state, cur)?;
    if state.iter().any(|&value| value != 2) {
        return Err(cur.error("7z folder coder graph is not connected"));
    }

    Ok(FolderDef {
        coders,
        unpack_sizes: Vec::new(),
        final_out_index,
        packed_inputs,
        input_sources,
        final_unpack_size: 0,
    })
}

fn visit_coder_graph(
    coder_index: usize,
    coders: &[CoderDef],
    input_sources: &[Option<usize>],
    state: &mut [u8],
    cur: &Cursor<'_>,
) -> Result<(), FormatError> {
    match state[coder_index] {
        1 => return Err(cur.error("7z folder coder graph contains a cycle")),
        2 => return Ok(()),
        _ => {}
    }
    state[coder_index] = 1;
    let coder = &coders[coder_index];
    for input in coder.input_base..coder.input_base + coder.input_count {
        if let Some(source_output) = input_sources[input] {
            visit_coder_graph(source_output, coders, input_sources, state, cur)?;
        }
    }
    state[coder_index] = 2;
    Ok(())
}

pub(super) fn parse_unpack_info(
    cur: &mut Cursor<'_>,
    limits: &SevenZLimits,
    max_folder_unpack: u64,
) -> Result<(Vec<FolderDef>, Vec<Option<u32>>), FormatError> {
    let id = cur.read_u8()?;
    if id != NID_FOLDER {
        return Err(cur.error("missing 7z folder list"));
    }
    let num_folders = cur.read_number()?;
    if num_folders > limits.max_folders as u64 {
        return Err(limit_error(
            "7z folders",
            limits.max_folders as u64,
            cur.offset(),
        ));
    }
    let num_folders = usize::try_from(num_folders)
        .map_err(|_| cur.error("7z folder count does not fit the address space"))?;
    let external = cur.read_u8()?;
    if external != 0 {
        return Err(FormatError::new(
            FormatErrorKind::UnsupportedFeature("external 7z folder definitions are not supported"),
            cur.offset(),
            None,
        ));
    }
    let mut folders = Vec::with_capacity(num_folders);
    for _ in 0..num_folders {
        folders.push(parse_folder(cur, limits)?);
    }

    let id = cur.read_u8()?;
    if id != NID_CODERS_UNPACK_SIZE {
        return Err(cur.error("missing 7z coder unpack sizes"));
    }
    for folder in &mut folders {
        let mut unpack_sizes = Vec::with_capacity(folder.coders.len());
        for _ in 0..folder.coders.len() {
            let size = cur.read_number()?;
            if size > max_folder_unpack {
                return Err(limit_error(
                    "7z unpacked size",
                    max_folder_unpack,
                    cur.offset(),
                ));
            }
            unpack_sizes.push(size);
        }
        let final_size = unpack_sizes
            .get(folder.final_out_index)
            .copied()
            .ok_or_else(|| cur.error("7z folder final output index is invalid"))?;
        folder.unpack_sizes = unpack_sizes;
        folder.final_unpack_size = final_size;
    }

    let mut next = cur.read_u8()?;
    let mut folder_crcs = vec![None; num_folders];
    if next == NID_CRC {
        folder_crcs = read_digests(cur, num_folders)?;
        next = cur.read_u8()?;
    }
    if next != NID_END {
        return Err(cur.error("unexpected property in 7z unpack info"));
    }
    Ok((folders, folder_crcs))
}

pub(super) fn parse_streams_info(
    cur: &mut Cursor<'_>,
    limits: &SevenZLimits,
    data_limit: u64,
    max_folder_unpack: u64,
) -> Result<StreamsInfo, FormatError> {
    let mut pack_pos: Option<u64> = None;
    let mut pack_sizes: Vec<u64> = Vec::new();
    let mut pack_crcs: Vec<Option<u32>> = Vec::new();
    let mut folder_defs: Vec<FolderDef> = Vec::new();
    let mut folder_crcs: Vec<Option<u32>> = Vec::new();

    let mut id = cur.read_u8()?;
    if id == NID_PACK_INFO {
        let position = cur.read_number()?;
        let num_pack_streams = cur.read_number()?;
        if num_pack_streams > limits.max_pack_streams as u64 {
            return Err(limit_error(
                "7z packed streams",
                limits.max_pack_streams as u64,
                cur.offset(),
            ));
        }
        let count = usize::try_from(num_pack_streams)
            .map_err(|_| cur.error("7z packed stream count does not fit"))?;
        if count > cur.remaining() {
            return Err(cur.error("7z packed stream count exceeds the header size"));
        }
        let mut sizes: Option<Vec<u64>> = None;
        let mut crcs: Option<Vec<Option<u32>>> = None;
        loop {
            let property = cur.read_u8()?;
            match property {
                NID_END => break,
                NID_SIZE => {
                    if sizes.is_some() {
                        return Err(cur.error("duplicate 7z packed stream sizes"));
                    }
                    if crcs.is_some() {
                        return Err(cur.error("7z packed stream sizes follow digests"));
                    }
                    let mut values = Vec::with_capacity(count);
                    for _ in 0..count {
                        values.push(cur.read_number()?);
                    }
                    sizes = Some(values);
                }
                NID_CRC => {
                    if crcs.is_some() {
                        return Err(cur.error("duplicate 7z packed stream digests"));
                    }
                    if sizes.is_none() {
                        return Err(cur.error("7z packed stream digests precede sizes"));
                    }
                    crcs = Some(read_digests(cur, count)?);
                }
                _ => return Err(cur.error("unexpected property in 7z pack info")),
            }
        }
        let sizes = sizes.ok_or_else(|| cur.error("missing 7z packed stream sizes"))?;
        let crcs = crcs.unwrap_or_else(|| vec![None; count]);
        pack_pos = Some(position);
        pack_sizes = sizes;
        pack_crcs = crcs;
        id = cur.read_u8()?;
    }

    if id == NID_UNPACK_INFO {
        if pack_pos.is_none() {
            return Err(cur.error("7z unpack info appears without pack info"));
        }
        let (folders, crcs) = parse_unpack_info(cur, limits, max_folder_unpack)?;
        folder_defs = folders;
        folder_crcs = crcs;
        id = cur.read_u8()?;
    }

    let num_folders = folder_defs.len();
    if num_folders > 0 && pack_pos.is_none() {
        return Err(cur.error("7z folders appear without pack info"));
    }

    let mut num_substreams: Vec<u64> = vec![1; num_folders];
    let mut sizes: Option<Vec<u64>> = None;
    let mut sub_crcs: Option<Vec<Option<u32>>> = None;

    if id == NID_SUB_STREAMS_INFO {
        let mut next = cur.read_u8()?;
        if next == NID_NUM_UNPACK_STREAM {
            let mut total: u64 = 0;
            let mut values = Vec::with_capacity(num_folders);
            for _ in 0..num_folders {
                let value = cur.read_number()?;
                total = total
                    .checked_add(value)
                    .ok_or_else(|| cur.error("7z substream count overflows"))?;
                if total > limits.max_entries as u64 {
                    return Err(limit_error(
                        "7z substreams",
                        limits.max_entries as u64,
                        cur.offset(),
                    ));
                }
                values.push(value);
            }
            num_substreams = values;
            next = cur.read_u8()?;
        }

        let mut all_sizes = Vec::new();
        let mut total_count: u64 = 0;
        if next == NID_SIZE {
            for (folder_index, folder) in folder_defs.iter().enumerate() {
                let count = num_substreams[folder_index];
                if count == 0 {
                    continue;
                }
                let mut sum: u64 = 0;
                for _ in 1..count {
                    let size = cur.read_number()?;
                    sum = sum
                        .checked_add(size)
                        .ok_or_else(|| cur.error("7z substream sizes overflow"))?;
                    if sum > folder.final_unpack_size {
                        return Err(cur.error("7z substream sizes exceed the folder unpack size"));
                    }
                    all_sizes.push(size);
                }
                let last = folder
                    .final_unpack_size
                    .checked_sub(sum)
                    .ok_or_else(|| cur.error("7z substream sizes exceed the folder unpack size"))?;
                all_sizes.push(last);
                total_count = total_count
                    .checked_add(count)
                    .ok_or_else(|| cur.error("7z substream count overflows"))?;
                if total_count > limits.max_entries as u64 {
                    return Err(limit_error(
                        "7z substreams",
                        limits.max_entries as u64,
                        cur.offset(),
                    ));
                }
            }
            next = cur.read_u8()?;
        } else {
            for (folder_index, folder) in folder_defs.iter().enumerate() {
                let count = num_substreams[folder_index];
                if count > 1 {
                    return Err(cur.error(
                        "missing 7z substream sizes for a folder with multiple substreams",
                    ));
                }
                if count == 1 {
                    all_sizes.push(folder.final_unpack_size);
                }
            }
            if all_sizes.len() > limits.max_entries {
                return Err(limit_error(
                    "7z substreams",
                    limits.max_entries as u64,
                    cur.offset(),
                ));
            }
        }
        sizes = Some(all_sizes);

        if next == NID_CRC {
            let mut num_digests = 0usize;
            for (folder_index, &count) in num_substreams.iter().enumerate() {
                let inherited =
                    count == 1 && folder_crcs.get(folder_index).copied().flatten().is_some();
                if !inherited {
                    num_digests = num_digests
                        .checked_add(usize::try_from(count).unwrap_or(usize::MAX))
                        .ok_or_else(|| cur.error("7z substream digest count overflows"))?;
                }
            }
            sub_crcs = Some(read_digests(cur, num_digests)?);
            next = cur.read_u8()?;
        }
        if next != NID_END {
            return Err(cur.error("unexpected property in 7z substreams info"));
        }
        id = cur.read_u8()?;
    }

    if id != NID_END {
        return Err(cur.error("unexpected property in 7z streams info"));
    }

    let sizes = sizes.unwrap_or_else(|| {
        folder_defs
            .iter()
            .map(|folder| folder.final_unpack_size)
            .collect()
    });
    if sizes.len() > limits.max_entries {
        return Err(limit_error(
            "7z substreams",
            limits.max_entries as u64,
            cur.offset(),
        ));
    }

    let mut crcs: Vec<Option<u32>> = vec![None; sizes.len()];
    {
        let mut index = 0usize;
        for (folder_index, &count) in num_substreams.iter().enumerate() {
            if count == 1 {
                if let Some(crc) = folder_crcs.get(folder_index).copied().flatten() {
                    crcs[index] = Some(crc);
                }
            }
            index += count as usize;
        }
    }
    if let Some(raw_digests) = sub_crcs {
        let mut digest_index = 0usize;
        let mut index = 0usize;
        for (folder_index, &count) in num_substreams.iter().enumerate() {
            let inherited =
                count == 1 && folder_crcs.get(folder_index).copied().flatten().is_some();
            if inherited {
                index += 1;
                continue;
            }
            for _ in 0..count {
                crcs[index] = raw_digests.get(digest_index).copied().flatten();
                digest_index += 1;
                index += 1;
            }
        }
        if digest_index != raw_digests.len() {
            return Err(cur.error("7z substream digest count mismatch"));
        }
    }

    // Compute absolute packed stream offsets relative to the end of the
    // signature header and require them to stay before the next header.
    let mut pack_offsets = Vec::with_capacity(pack_sizes.len());
    if let Some(position) = pack_pos {
        let mut absolute = BASE_OFFSET
            .checked_add(position)
            .ok_or_else(|| cur.error("7z pack position overflows"))?;
        if absolute > data_limit {
            return Err(invalid(
                "7z packed data area starts beyond the next header",
                None,
            ));
        }
        for &size in &pack_sizes {
            let end = absolute
                .checked_add(size)
                .ok_or_else(|| cur.error("7z packed stream range overflows"))?;
            if end > data_limit {
                return Err(invalid(
                    "7z packed stream extends beyond the packed data area",
                    None,
                ));
            }
            pack_offsets.push(absolute);
            absolute = end;
        }
    }

    let mut pack_cursor = 0usize;
    let mut folders = Vec::with_capacity(num_folders);
    for (folder_index, definition) in folder_defs.iter().enumerate() {
        let needed = definition.packed_inputs.len();
        if needed == 0 || pack_cursor + needed > pack_sizes.len() {
            return Err(cur.error("7z folder references a missing packed stream"));
        }
        let mut packs = Vec::with_capacity(needed);
        for offset_index in 0..needed {
            let pack_index = pack_cursor + offset_index;
            let pack_size = pack_sizes[pack_index];
            if pack_size > limits.max_packed_stream_size {
                return Err(limit_error(
                    "7z packed stream size",
                    limits.max_packed_stream_size,
                    cur.offset(),
                ));
            }
            let pack_offset = *pack_offsets
                .get(pack_index)
                .ok_or_else(|| cur.error("7z folder references a missing packed stream"))?;
            packs.push(PackedStream {
                offset: pack_offset,
                size: pack_size,
                crc32: pack_crcs.get(pack_index).copied().flatten(),
            });
        }
        let coders = definition
            .coders
            .iter()
            .enumerate()
            .map(|(coder_index, coder)| FolderCoder {
                method: coder.method,
                props: coder.props.clone(),
                input_base: coder.input_base,
                input_count: coder.input_count,
                unpack_size: definition.unpack_sizes[coder_index],
            })
            .collect::<Vec<_>>();
        let method = coders
            .get(definition.final_out_index)
            .map(|coder| coder.method)
            .ok_or_else(|| cur.error("7z folder has no coders"))?;
        folders.push(Folder {
            coders,
            input_sources: definition.input_sources.clone(),
            packed_inputs: definition.packed_inputs.clone(),
            packs,
            final_coder: definition.final_out_index,
            final_unpack_size: definition.final_unpack_size,
            crc32: folder_crcs.get(folder_index).copied().flatten(),
            method,
        });
        pack_cursor += needed;
    }
    if pack_cursor != pack_sizes.len() {
        return Err(cur.error("7z packed stream count does not match folders"));
    }

    let mut substreams = Vec::with_capacity(sizes.len());
    let mut size_index = 0usize;
    for (folder_index, definition) in folder_defs.iter().enumerate() {
        let count = num_substreams[folder_index] as usize;
        let mut offset = 0u64;
        for _ in 0..count {
            let size = sizes[size_index];
            substreams.push(Substream {
                folder_index,
                offset,
                size,
                crc32: crcs[size_index],
            });
            offset = offset
                .checked_add(size)
                .ok_or_else(|| cur.error("7z substream offset overflows"))?;
            size_index += 1;
        }
        if count > 0 && offset != definition.final_unpack_size {
            return Err(cur.error("7z substream sizes do not sum to the folder unpack size"));
        }
    }

    Ok(StreamsInfo {
        folders,
        substreams,
    })
}
