//! Microsoft Cabinet (`.cab`) adapter for uncompressed and independent MSZIP
//! folders. Folder contents are decoded into a disk spool and exposed as lazy
//! per-file ranges.

use std::path::Path;

use arcty_codecs::crc32::crc32;
use arcty_formats::{
    ArchiveEntry, ArchiveIndex, ArchiveInput, ByteRange, CompressionMethod, DescriptorKind,
    EntryId, EntryKind, IndexLimits, UnicodePathState,
};

use super::{format_data, name_encoding};
use crate::archive::ArchiveFormat;
use crate::error::{ArchiveError, ErrorStage};
use crate::spool;

#[allow(clippy::chunks_exact_to_as_chunks)]
fn cabinet_checksum(data: &[u8], seed: u32) -> u32 {
    let mut checksum = seed;
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        checksum ^= u32::from_le_bytes(chunk.try_into().unwrap());
    }
    let tail = chunks.remainder();
    if tail.len() == 3 {
        checksum ^= (u32::from(tail[0]) << 16) | (u32::from(tail[1]) << 8) | u32::from(tail[2]);
    } else if tail.len() == 2 {
        checksum ^= (u32::from(tail[0]) << 8) | u32::from(tail[1]);
    } else if tail.len() == 1 {
        checksum ^= u32::from(tail[0]);
    }
    checksum
}

pub(crate) fn looks_like_cab(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MSCF")
}

fn u16_at(data: &[u8], pos: usize) -> Option<u16> {
    data.get(pos..pos + 2)
        .map(|bytes| u16::from_le_bytes(bytes.try_into().unwrap()))
}

fn u32_at(data: &[u8], pos: usize) -> Option<u32> {
    data.get(pos..pos + 4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
}

pub(crate) fn open_cab_spooled(
    input: &dyn ArchiveInput,
    _path_hint: Option<&Path>,
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    let bytes = super::read_all_bounded(input, limits, stage)?;
    if bytes.len() < 36 || !looks_like_cab(&bytes) {
        return Err(format_data(
            stage,
            "CAB header is truncated or has bad magic".to_owned(),
        ));
    }
    let cabinet_size = u32_at(&bytes, 8).unwrap() as usize;
    if cabinet_size > bytes.len() || cabinet_size < 36 {
        return Err(format_data(stage, "CAB cabinet size is invalid".to_owned()));
    }
    let coff_files = u32_at(&bytes, 16).unwrap() as usize;
    let flags = u16_at(&bytes, 30).unwrap();
    if flags & 0x0003 != 0 {
        return Err(format_data(
            stage,
            "multi-cabinet CAB archives are not supported".to_owned(),
        ));
    }
    let folders_count = u16_at(&bytes, 26).unwrap() as usize;
    let files_count = u16_at(&bytes, 28).unwrap() as usize;
    if folders_count == 0 || folders_count > limits.max_entries {
        return Err(format_data(
            stage,
            "CAB folder count is invalid or exceeds the limit".to_owned(),
        ));
    }
    let (header_size, cf_folder_reserve, cf_data_reserve) = if flags & 0x0004 != 0 {
        if bytes.len() < 40 {
            return Err(format_data(
                stage,
                "CAB reserve header is truncated".to_owned(),
            ));
        }
        let reserve_header = u16_at(&bytes, 36).unwrap() as usize;
        (40 + reserve_header, bytes[38] as usize, bytes[39] as usize)
    } else {
        (36, 0, 0)
    };
    let mut folder_descriptors = Vec::with_capacity(folders_count);
    for index in 0..folders_count {
        let entry_pos = header_size + index * (8 + cf_folder_reserve);
        let coff_cab_start = u32_at(&bytes, entry_pos)
            .ok_or_else(|| format_data(stage, "CAB folder entry is truncated".to_owned()))?
            as usize;
        let c_cf_data = u16_at(&bytes, entry_pos + 4)
            .ok_or_else(|| format_data(stage, "CAB folder entry is truncated".to_owned()))?
            as usize;
        let compression = u16_at(&bytes, entry_pos + 6)
            .ok_or_else(|| format_data(stage, "CAB folder entry is truncated".to_owned()))?;
        let method = compression & 0x000F;
        if method == 2 {
            quantum_window_bits(compression, stage)?;
        }
        if method > 3 {
            return Err(format_data(
                stage,
                format!("unsupported CAB compression method {method}"),
            ));
        }
        if method == 3 {
            lzx_window_size((compression >> 8) & 0x1F, stage)?;
        }
        folder_descriptors.push((coff_cab_start, c_cf_data, compression));
    }
    let folders: Vec<Vec<u8>> = if folder_descriptors.len() > 1 {
        let workers = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(folder_descriptors.len());
        if workers > 1 {
            type Slot = std::sync::Mutex<Option<Result<Vec<u8>, ArchiveError>>>;
            let results: Vec<Slot> = (0..folder_descriptors.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let next = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if index >= folder_descriptors.len() {
                            break;
                        }
                        let (coff_cab_start, c_cf_data, compression) = folder_descriptors[index];
                        let result = decode_cab_folder(
                            &bytes,
                            coff_cab_start,
                            c_cf_data,
                            compression,
                            cf_data_reserve,
                            stage,
                        );
                        *results[index].lock().unwrap() = Some(result);
                    });
                }
            });
            let mut decoded = Vec::with_capacity(folder_descriptors.len());
            for slot in results {
                let result = slot
                    .into_inner()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .ok_or_else(|| {
                        format_data(stage, "CAB folder worker produced no result".to_owned())
                    })??;
                decoded.push(result);
            }
            decoded
        } else {
            let mut decoded = Vec::with_capacity(folder_descriptors.len());
            for &(coff_cab_start, c_cf_data, compression) in &folder_descriptors {
                decoded.push(decode_cab_folder(
                    &bytes,
                    coff_cab_start,
                    c_cf_data,
                    compression,
                    cf_data_reserve,
                    stage,
                )?);
            }
            decoded
        }
    } else {
        let &(coff_cab_start, c_cf_data, compression) = folder_descriptors
            .first()
            .ok_or_else(|| format_data(stage, "CAB folder count is invalid".to_owned()))?;
        vec![decode_cab_folder(
            &bytes,
            coff_cab_start,
            c_cf_data,
            compression,
            cf_data_reserve,
            stage,
        )?]
    };
    if files_count > limits.max_entries {
        return Err(format_data(
            stage,
            "CAB file count exceeds the limit".to_owned(),
        ));
    }
    let (mut spool_file, spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create CAB spool: {error}")))?;
    use std::io::Write;
    let mut entries = Vec::with_capacity(files_count);
    let mut spool_pos = 0u64;
    let mut pos = coff_files;
    for index in 0..files_count {
        let cb_file = u32_at(&bytes, pos)
            .ok_or_else(|| format_data(stage, "CAB file entry is truncated".to_owned()))?
            as usize;
        let uoff = u32_at(&bytes, pos + 4).unwrap() as usize;
        let folder_index = u16_at(&bytes, pos + 8).unwrap() as usize;
        let attribs = u16_at(&bytes, pos + 14).unwrap();
        let kind = if attribs & 0x0010 != 0 {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        pos += 16;
        let name_start = pos;
        let name_end = bytes[name_start..]
            .iter()
            .position(|&byte| byte == 0)
            .map(|offset| name_start + offset)
            .ok_or_else(|| format_data(stage, "CAB file name is not NUL terminated".to_owned()))?;
        let raw_name: Vec<u8> = bytes[name_start..name_end]
            .iter()
            .map(|&byte| if byte == b'\\' { b'/' } else { byte })
            .collect();
        pos = name_end + 1;
        let folder = folders.get(folder_index).ok_or_else(|| {
            format_data(stage, "CAB file references an unknown folder".to_owned())
        })?;
        let end = uoff
            .checked_add(cb_file)
            .filter(|&end| end <= folder.len())
            .ok_or_else(|| format_data(stage, "CAB file range is outside its folder".to_owned()))?;
        let file_data = &folder[uoff..end];
        spool_file.write_all(file_data).map_err(|error| {
            ArchiveError::io(stage, format!("could not write CAB spool: {error}"))
        })?;
        let data_range = ByteRange::new(spool_pos, cb_file as u64)
            .ok_or_else(|| format_data(stage, "CAB spool range overflows".to_owned()))?;
        entries.push(ArchiveEntry {
            id: EntryId(index as u32),
            raw_name: raw_name.clone(),
            name_encoding: name_encoding(&raw_name),
            unicode_path: UnicodePathState::Absent,
            method: CompressionMethod::Store,
            flags: 0,
            crc32: crc32(file_data),
            compressed_size: cb_file as u64,
            uncompressed_size: cb_file as u64,
            local_header_offset: 0,
            data_range,
            descriptor_kind: DescriptorKind::None,
            kind,
            external_attributes: 0,
            version_made_by: 0,
            decoded: false,
            has_integrity: true,
            zip64: false,
        });
        spool_pos += cb_file as u64;
    }
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal CAB spool: {error}"),
            ));
        }
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Cab,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(entries),
            warnings: Vec::new(),
        },
    ))
}

fn quantum_window_bits(compression: u16, stage: ErrorStage) -> Result<u32, ArchiveError> {
    let bits = u32::from((compression >> 8) & 0x1F);
    if !(10..=21).contains(&bits) {
        return Err(format_data(
            stage,
            format!("unsupported CAB Quantum window bits {bits}"),
        ));
    }
    Ok(bits)
}

fn decode_quantum_block(
    decoder: &mut compcol::quantum::Decoder,
    block: &[u8],
    output_size: usize,
    stage: ErrorStage,
) -> Result<Vec<u8>, ArchiveError> {
    use compcol::Decoder as _;
    let mut output = vec![0u8; output_size];
    let mut written = 0usize;
    let mut consumed = 0usize;
    let passes = output_size.saturating_add(block.len()).saturating_add(8);
    for _ in 0..passes {
        if written == output_size {
            return Ok(output);
        }
        let input = block.get(consumed..).unwrap_or(&[]);
        let target = output.get_mut(written..).unwrap_or(&mut []);
        let (progress, _status) = decoder
            .decode(input, target)
            .map_err(|_| format_data(stage, "invalid CAB Quantum block".to_owned()))?;
        consumed = consumed.saturating_add(progress.consumed);
        written = written.saturating_add(progress.written);
        if progress.consumed == 0 && progress.written == 0 {
            break;
        }
    }
    if written == output_size {
        Ok(output)
    } else {
        Err(format_data(
            stage,
            "CAB Quantum block decoded to an unexpected size".to_owned(),
        ))
    }
}

fn lzx_window_size(bits: u16, stage: ErrorStage) -> Result<lzxd::WindowSize, ArchiveError> {
    Ok(match bits {
        15 => lzxd::WindowSize::KB32,
        16 => lzxd::WindowSize::KB64,
        17 => lzxd::WindowSize::KB128,
        18 => lzxd::WindowSize::KB256,
        19 => lzxd::WindowSize::KB512,
        20 => lzxd::WindowSize::MB1,
        21 => lzxd::WindowSize::MB2,
        22 => lzxd::WindowSize::MB4,
        23 => lzxd::WindowSize::MB8,
        24 => lzxd::WindowSize::MB16,
        25 => lzxd::WindowSize::MB32,
        other => {
            return Err(format_data(
                stage,
                format!("unsupported CAB LZX window size bits {other}"),
            ))
        }
    })
}

fn decode_cab_folder(
    bytes: &[u8],
    coff_cab_start: usize,
    c_cf_data: usize,
    compression: u16,
    cf_data_reserve: usize,
    stage: ErrorStage,
) -> Result<Vec<u8>, ArchiveError> {
    let mut pos = coff_cab_start;
    let mut folder = Vec::new();
    let method = compression & 0x000F;
    let mut lzx = if method == 3 {
        Some(lzxd::Lzxd::new(lzx_window_size(
            (compression >> 8) & 0x1F,
            stage,
        )?))
    } else {
        None
    };
    let mut quantum = if method == 2 {
        Some(
            compcol::quantum::Decoder::with_window_bits(quantum_window_bits(compression, stage)?)
                .map_err(|_| format_data(stage, "invalid CAB Quantum window".to_owned()))?,
        )
    } else {
        None
    };
    #[cfg(feature = "deflate")]
    let mut previous_block: Vec<u8> = Vec::new();
    for _ in 0..c_cf_data {
        let checksum = u32_at(bytes, pos)
            .ok_or_else(|| format_data(stage, "CAB data block header is truncated".to_owned()))?;
        let cb_data = u16_at(bytes, pos + 4).unwrap() as usize;
        let cb_uncomp = u16_at(bytes, pos + 6).unwrap() as usize;
        let data_start = pos + 8 + cf_data_reserve;
        let data_end = data_start
            .checked_add(cb_data)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| format_data(stage, "CAB data block is truncated".to_owned()))?;
        let block = &bytes[data_start..data_end];
        if checksum != 0 {
            let header = [
                cb_data as u8,
                (cb_data >> 8) as u8,
                cb_uncomp as u8,
                (cb_uncomp >> 8) as u8,
            ];
            let actual = cabinet_checksum(block, cabinet_checksum(&header, 0));
            if actual != checksum {
                return Err(format_data(
                    stage,
                    format!("CAB CFDATA checksum mismatch: expected {checksum:08x}, actual {actual:08x}"),
                ));
            }
        }
        if method == 0 {
            if cb_data != cb_uncomp {
                return Err(format_data(
                    stage,
                    "uncompressed CAB block sizes disagree".to_owned(),
                ));
            }
            folder.extend_from_slice(block);
        } else if method == 1 {
            #[cfg(feature = "deflate")]
            {
                if block.len() < 2 || &block[..2] != b"CK" {
                    return Err(format_data(
                        stage,
                        "MSZIP block is missing the CK signature".to_owned(),
                    ));
                }
                let decoded = arcty_codecs::deflate::decompress_with_dictionary(
                    &block[2..],
                    cb_uncomp,
                    &previous_block,
                )
                .map_err(|error| format_data(stage, format!("invalid MSZIP block: {error}")))?;
                if decoded.len() != cb_uncomp {
                    return Err(format_data(
                        stage,
                        "MSZIP block decoded to an unexpected size".to_owned(),
                    ));
                }
                folder.extend_from_slice(&decoded);
                previous_block = decoded;
            }
            #[cfg(not(feature = "deflate"))]
            {
                let _ = (cb_uncomp, block);
                return Err(format_data(
                    stage,
                    "MSZIP CAB folders require the deflate feature".to_owned(),
                ));
            }
        } else if method == 2 {
            let decoder = quantum.as_mut().ok_or_else(|| {
                format_data(stage, "CAB Quantum decoder is not initialized".to_owned())
            })?;
            let decoded = decode_quantum_block(decoder, block, cb_uncomp, stage)?;
            folder.extend_from_slice(&decoded);
        } else {
            let decoder = lzx.as_mut().ok_or_else(|| {
                format_data(stage, "CAB LZX decoder is not initialized".to_owned())
            })?;
            let decoded = decoder
                .decompress_next(block, cb_uncomp)
                .map_err(|error| format_data(stage, format!("invalid CAB LZX block: {error}")))?;
            if decoded.len() != cb_uncomp {
                return Err(format_data(
                    stage,
                    "LZX block decoded to an unexpected size".to_owned(),
                ));
            }
            folder.extend_from_slice(decoded);
        }
        pos = data_end;
    }
    Ok(folder)
}

struct MultiCabinet<'a> {
    bytes: &'a [u8],
    folders: Vec<(usize, usize, u16)>,
    files: Vec<MultiCabFile>,
    cf_data_reserve: usize,
    merge_prev: bool,
    merge_next: bool,
}

struct MultiCabFile {
    cb_file: usize,
    uoff: usize,
    folder_index: usize,
    attribs: u16,
    raw_name: Vec<u8>,
}

fn skip_c_string(bytes: &[u8], start: usize, stage: ErrorStage) -> Result<usize, ArchiveError> {
    bytes
        .get(start..)
        .ok_or_else(|| format_data(stage, "CAB cabinet name offset is out of range".to_owned()))?
        .iter()
        .position(|&byte| byte == 0)
        .map(|offset| start + offset + 1)
        .ok_or_else(|| format_data(stage, "CAB cabinet name is not NUL terminated".to_owned()))
}

fn parse_multi_cabinet<'a>(
    bytes: &'a [u8],
    index: usize,
    total: usize,
    stage: ErrorStage,
) -> Result<MultiCabinet<'a>, ArchiveError> {
    if bytes.len() < 36 || !looks_like_cab(bytes) {
        return Err(format_data(
            stage,
            "CAB header is truncated or has bad magic".to_owned(),
        ));
    }
    let cabinet_size = u32_at(bytes, 8).unwrap() as usize;
    if cabinet_size > bytes.len() || cabinet_size < 36 {
        return Err(format_data(stage, "CAB cabinet size is invalid".to_owned()));
    }
    let coff_files = u32_at(bytes, 16).unwrap() as usize;
    let flags = u16_at(bytes, 30).unwrap();
    let folders_count = u16_at(bytes, 26).unwrap() as usize;
    let files_count = u16_at(bytes, 28).unwrap() as usize;
    let cabinet_index = u16_at(bytes, 34).unwrap() as usize;
    if cabinet_index != index {
        return Err(format_data(
            stage,
            format!("CAB part index {cabinet_index} does not match its position {index}"),
        ));
    }
    if index == 0 {
        if flags & 0x0002 == 0 {
            return Err(format_data(
                stage,
                "first CAB part does not declare a next cabinet".to_owned(),
            ));
        }
    } else if flags & 0x0001 == 0 {
        return Err(format_data(
            stage,
            "continued CAB part does not declare a previous cabinet".to_owned(),
        ));
    }
    if index + 1 == total {
        if flags & 0x0001 == 0 {
            return Err(format_data(
                stage,
                "final CAB part does not declare a previous cabinet".to_owned(),
            ));
        }
    } else if flags & 0x0002 == 0 {
        return Err(format_data(
            stage,
            "intermediate CAB part does not declare a next cabinet".to_owned(),
        ));
    }
    let (header_size, cf_folder_reserve, cf_data_reserve) = if flags & 0x0004 != 0 {
        if bytes.len() < 40 {
            return Err(format_data(
                stage,
                "CAB reserve header is truncated".to_owned(),
            ));
        }
        let reserve_header = u16_at(bytes, 36).unwrap() as usize;
        (40 + reserve_header, bytes[38] as usize, bytes[39] as usize)
    } else {
        (36, 0, 0)
    };
    let mut pos = header_size;
    if flags & 0x0001 != 0 {
        pos = skip_c_string(bytes, pos, stage)?;
        pos = skip_c_string(bytes, pos, stage)?;
    }
    if flags & 0x0002 != 0 {
        pos = skip_c_string(bytes, pos, stage)?;
        pos = skip_c_string(bytes, pos, stage)?;
    }
    if folders_count == 0 {
        return Err(format_data(stage, "CAB folder count is invalid".to_owned()));
    }
    let mut folders = Vec::with_capacity(folders_count);
    for folder_index in 0..folders_count {
        let entry_pos = pos + folder_index * (8 + cf_folder_reserve);
        if entry_pos + 8 + cf_folder_reserve > bytes.len() {
            return Err(format_data(
                stage,
                "CAB folder entry is truncated".to_owned(),
            ));
        }
        let coff_cab_start = u32_at(bytes, entry_pos)
            .ok_or_else(|| format_data(stage, "CAB folder entry is truncated".to_owned()))?
            as usize;
        let c_cf_data = u16_at(bytes, entry_pos + 4)
            .ok_or_else(|| format_data(stage, "CAB folder entry is truncated".to_owned()))?
            as usize;
        let compression = u16_at(bytes, entry_pos + 6)
            .ok_or_else(|| format_data(stage, "CAB folder entry is truncated".to_owned()))?;
        let method = compression & 0x000F;
        if method > 3 {
            return Err(format_data(
                stage,
                format!("unsupported CAB compression method {method}"),
            ));
        }
        if method == 2 {
            quantum_window_bits(compression, stage)?;
        }
        if method == 3 {
            lzx_window_size((compression >> 8) & 0x1F, stage)?;
        }
        folders.push((coff_cab_start, c_cf_data, compression));
    }
    let mut files = Vec::with_capacity(files_count);
    let mut file_pos = coff_files;
    for _ in 0..files_count {
        if file_pos + 16 > bytes.len() {
            return Err(format_data(stage, "CAB file entry is truncated".to_owned()));
        }
        let cb_file = u32_at(bytes, file_pos).unwrap() as usize;
        let uoff = u32_at(bytes, file_pos + 4).unwrap() as usize;
        let folder_index = u16_at(bytes, file_pos + 8).unwrap() as usize;
        let attribs = u16_at(bytes, file_pos + 14).unwrap();
        file_pos += 16;
        let name_start = file_pos;
        let name_end = bytes[name_start..]
            .iter()
            .position(|&byte| byte == 0)
            .map(|offset| name_start + offset)
            .ok_or_else(|| format_data(stage, "CAB file name is not NUL terminated".to_owned()))?;
        let raw_name: Vec<u8> = bytes[name_start..name_end]
            .iter()
            .map(|&byte| if byte == b'\\' { b'/' } else { byte })
            .collect();
        file_pos = name_end + 1;
        files.push(MultiCabFile {
            cb_file,
            uoff,
            folder_index,
            attribs,
            raw_name,
        });
    }
    let merge_prev = files
        .iter()
        .any(|file| matches!(file.folder_index, 0xFFFD | 0xFFFF));
    let merge_next = files
        .iter()
        .any(|file| matches!(file.folder_index, 0xFFFE | 0xFFFF));
    Ok(MultiCabinet {
        bytes,
        folders,
        files,
        cf_data_reserve,
        merge_prev,
        merge_next,
    })
}

struct LogicalCabFolder {
    compression: u16,
    segments: Vec<(usize, usize)>,
}

fn build_logical_folders(
    cabinets: &[MultiCabinet<'_>],
    stage: ErrorStage,
) -> Result<(Vec<LogicalCabFolder>, Vec<Vec<usize>>), ArchiveError> {
    let mut logical: Vec<LogicalCabFolder> = Vec::new();
    let mut mappings: Vec<Vec<usize>> = Vec::with_capacity(cabinets.len());
    let mut previous_merge_next = false;
    for (cabinet_index, cabinet) in cabinets.iter().enumerate() {
        if cabinet.folders.is_empty() {
            return Err(format_data(stage, "CAB folder count is invalid".to_owned()));
        }
        let mut map = Vec::with_capacity(cabinet.folders.len());
        for (folder_index, &(_, _, compression)) in cabinet.folders.iter().enumerate() {
            let first = folder_index == 0;
            if first && cabinet_index > 0 {
                if previous_merge_next != cabinet.merge_prev {
                    return Err(format_data(
                        stage,
                        "CAB folder continuation markers disagree between adjacent cabinets"
                            .to_owned(),
                    ));
                }
                if cabinet.merge_prev {
                    let logical_index = logical.len() - 1;
                    if logical[logical_index].compression != compression {
                        return Err(format_data(
                            stage,
                            "CAB parts disagree on continued folder compression settings"
                                .to_owned(),
                        ));
                    }
                    logical[logical_index]
                        .segments
                        .push((cabinet_index, folder_index));
                    map.push(logical_index);
                    continue;
                }
            }
            if first && cabinet_index == 0 && cabinet.merge_prev {
                return Err(format_data(
                    stage,
                    "first CAB part declares continuation from a missing previous cabinet"
                        .to_owned(),
                ));
            }
            logical.push(LogicalCabFolder {
                compression,
                segments: vec![(cabinet_index, folder_index)],
            });
            map.push(logical.len() - 1);
        }
        previous_merge_next = cabinet.merge_next;
        mappings.push(map);
    }
    if previous_merge_next {
        return Err(format_data(
            stage,
            "final CAB part declares continuation to a missing next cabinet".to_owned(),
        ));
    }
    Ok((logical, mappings))
}

#[allow(clippy::too_many_arguments)]
fn decode_multi_cab_block(
    method: u16,
    block: &[u8],
    cb_uncomp: usize,
    lzx: &mut Option<lzxd::Lzxd>,
    quantum: &mut Option<compcol::quantum::Decoder>,
    previous_block: &mut Vec<u8>,
    stage: ErrorStage,
) -> Result<Vec<u8>, ArchiveError> {
    if method == 0 {
        if block.len() != cb_uncomp {
            return Err(format_data(
                stage,
                "uncompressed CAB block sizes disagree".to_owned(),
            ));
        }
        return Ok(block.to_vec());
    }
    if method == 1 {
        #[cfg(feature = "deflate")]
        {
            if block.len() < 2 || &block[..2] != b"CK" {
                return Err(format_data(
                    stage,
                    "MSZIP block is missing the CK signature".to_owned(),
                ));
            }
            let decoded = arcty_codecs::deflate::decompress_with_dictionary(
                &block[2..],
                cb_uncomp,
                previous_block,
            )
            .map_err(|error| format_data(stage, format!("invalid MSZIP block: {error}")))?;
            if decoded.len() != cb_uncomp {
                return Err(format_data(
                    stage,
                    "MSZIP block decoded to an unexpected size".to_owned(),
                ));
            }
            *previous_block = decoded.clone();
            return Ok(decoded);
        }
        #[cfg(not(feature = "deflate"))]
        {
            let _ = (block, cb_uncomp, previous_block);
            return Err(format_data(
                stage,
                "MSZIP CAB folders require the deflate feature".to_owned(),
            ));
        }
    }
    if method == 2 {
        let decoder = quantum.as_mut().ok_or_else(|| {
            format_data(stage, "CAB Quantum decoder is not initialized".to_owned())
        })?;
        return decode_quantum_block(decoder, block, cb_uncomp, stage);
    }
    let decoder = lzx
        .as_mut()
        .ok_or_else(|| format_data(stage, "CAB LZX decoder is not initialized".to_owned()))?;
    let decoded = decoder
        .decompress_next(block, cb_uncomp)
        .map_err(|error| format_data(stage, format!("invalid CAB LZX block: {error}")))?;
    if decoded.len() != cb_uncomp {
        return Err(format_data(
            stage,
            "LZX block decoded to an unexpected size".to_owned(),
        ));
    }
    Ok(decoded.to_vec())
}

fn decode_multi_cab_folder(
    cabinets: &[MultiCabinet<'_>],
    folder: &LogicalCabFolder,
    stage: ErrorStage,
) -> Result<Vec<u8>, ArchiveError> {
    let compression = folder.compression;
    let method = compression & 0x000F;
    let mut lzx = if method == 3 {
        Some(lzxd::Lzxd::new(lzx_window_size(
            (compression >> 8) & 0x1F,
            stage,
        )?))
    } else {
        None
    };
    let mut quantum = if method == 2 {
        Some(
            compcol::quantum::Decoder::with_window_bits(quantum_window_bits(compression, stage)?)
                .map_err(|_| format_data(stage, "invalid CAB Quantum window".to_owned()))?,
        )
    } else {
        None
    };
    let mut previous_block: Vec<u8> = Vec::new();
    let mut output = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    for &(cabinet_index, folder_index) in &folder.segments {
        let cabinet = &cabinets[cabinet_index];
        let (coff_cab_start, c_cf_data, _) = cabinet.folders[folder_index];
        let mut pos = coff_cab_start;
        for _ in 0..c_cf_data {
            if pos + 8 > cabinet.bytes.len() {
                return Err(format_data(
                    stage,
                    "CAB data block header is truncated".to_owned(),
                ));
            }
            let checksum = u32_at(cabinet.bytes, pos).unwrap();
            let cb_data = u16_at(cabinet.bytes, pos + 4).unwrap() as usize;
            let cb_uncomp = u16_at(cabinet.bytes, pos + 6).unwrap() as usize;
            let data_start = pos + 8 + cabinet.cf_data_reserve;
            let data_end = data_start
                .checked_add(cb_data)
                .filter(|&end| end <= cabinet.bytes.len())
                .ok_or_else(|| format_data(stage, "CAB data block is truncated".to_owned()))?;
            let block = &cabinet.bytes[data_start..data_end];
            if checksum != 0 {
                let header = [
                    cb_data as u8,
                    (cb_data >> 8) as u8,
                    cb_uncomp as u8,
                    (cb_uncomp >> 8) as u8,
                ];
                let actual = cabinet_checksum(block, cabinet_checksum(&header, 0));
                if actual != checksum {
                    return Err(format_data(
                        stage,
                        format!("CAB CFDATA checksum mismatch: expected {checksum:08x}, actual {actual:08x}"),
                    ));
                }
            }
            if cb_uncomp == 0 {
                pending.extend_from_slice(block);
                pos = data_end;
                continue;
            }
            let decoded = if pending.is_empty() {
                decode_multi_cab_block(
                    method,
                    block,
                    cb_uncomp,
                    &mut lzx,
                    &mut quantum,
                    &mut previous_block,
                    stage,
                )?
            } else {
                pending.extend_from_slice(block);
                let result = decode_multi_cab_block(
                    method,
                    &pending,
                    cb_uncomp,
                    &mut lzx,
                    &mut quantum,
                    &mut previous_block,
                    stage,
                );
                pending.clear();
                result?
            };
            output.extend_from_slice(&decoded);
            pos = data_end;
        }
    }
    if !pending.is_empty() {
        return Err(format_data(
            stage,
            "CAB split CFDATA block continues past the final cabinet".to_owned(),
        ));
    }
    Ok(output)
}

pub(crate) fn open_cab_multi_spooled(
    cabinets_bytes: &[Vec<u8>],
    limits: &IndexLimits,
    stage: ErrorStage,
) -> Result<crate::archive::Archive, ArchiveError> {
    if cabinets_bytes.len() < 2 {
        return Err(format_data(
            stage,
            "multi-cabinet extraction requires at least two CAB parts".to_owned(),
        ));
    }
    let mut cabinets = Vec::with_capacity(cabinets_bytes.len());
    for (index, bytes) in cabinets_bytes.iter().enumerate() {
        cabinets.push(parse_multi_cabinet(
            bytes,
            index,
            cabinets_bytes.len(),
            stage,
        )?);
    }
    let (logical_folders, mappings) = build_logical_folders(&cabinets, stage)?;
    let mut folders = Vec::with_capacity(logical_folders.len());
    for folder in &logical_folders {
        folders.push(decode_multi_cab_folder(&cabinets, folder, stage)?);
    }
    let total_files: usize = cabinets.iter().map(|cabinet| cabinet.files.len()).sum();
    if total_files > limits.max_entries {
        return Err(format_data(
            stage,
            "CAB file count exceeds the limit".to_owned(),
        ));
    }
    let (mut spool_file, spool_path) = spool::create_spool()
        .map_err(|error| format_data(stage, format!("could not create CAB spool: {error}")))?;
    use std::io::Write;
    let mut entries = Vec::new();
    let mut spool_pos = 0u64;
    for (cabinet_index, cabinet) in cabinets.iter().enumerate() {
        for file in &cabinet.files {
            // Files in a merged first folder of a later cabinet duplicate the
            // entries listed by the previous cabinet; libmspack removes them.
            if cabinet_index > 0
                && cabinet.merge_prev
                && (file.folder_index == 0 || matches!(file.folder_index, 0xFFFD | 0xFFFF))
            {
                continue;
            }
            if file.folder_index == 0xFFFD || file.folder_index == 0xFFFF {
                continue;
            }
            let mapped_folder = if file.folder_index == 0xFFFE {
                *mappings[cabinet_index].last().ok_or_else(|| {
                    format_data(stage, "CAB file references an unknown folder".to_owned())
                })?
            } else {
                *mappings[cabinet_index]
                    .get(file.folder_index)
                    .ok_or_else(|| {
                        format_data(stage, "CAB file references an unknown folder".to_owned())
                    })?
            };
            let folder = folders.get(mapped_folder).ok_or_else(|| {
                format_data(stage, "CAB file references an unknown folder".to_owned())
            })?;
            let end = file
                .uoff
                .checked_add(file.cb_file)
                .filter(|&end| end <= folder.len())
                .ok_or_else(|| {
                    format_data(stage, "CAB file range is outside its folder".to_owned())
                })?;
            let file_data = &folder[file.uoff..end];
            spool_file.write_all(file_data).map_err(|error| {
                ArchiveError::io(stage, format!("could not write CAB spool: {error}"))
            })?;
            let data_range = ByteRange::new(spool_pos, file.cb_file as u64)
                .ok_or_else(|| format_data(stage, "CAB spool range overflows".to_owned()))?;
            let kind = if file.attribs & 0x0010 != 0 {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            entries.push(ArchiveEntry {
                id: EntryId(entries.len() as u32),
                raw_name: file.raw_name.clone(),
                name_encoding: name_encoding(&file.raw_name),
                unicode_path: UnicodePathState::Absent,
                method: CompressionMethod::Store,
                flags: 0,
                crc32: crc32(file_data),
                compressed_size: file.cb_file as u64,
                uncompressed_size: file.cb_file as u64,
                local_header_offset: 0,
                data_range,
                descriptor_kind: DescriptorKind::None,
                kind,
                external_attributes: 0,
                version_made_by: 0,
                decoded: false,
                has_integrity: true,
                zip64: false,
            });
            spool_pos += file.cb_file as u64;
        }
    }
    let spool_input = match spool::finish_spool(spool_file, spool_path.clone()) {
        Ok(input) => input,
        Err(error) => {
            spool::remove_spool_path(&spool_path);
            return Err(format_data(
                stage,
                format!("could not seal CAB spool: {error}"),
            ));
        }
    };
    Ok(crate::archive::Archive::from_parts(
        ArchiveFormat::Cab,
        crate::normalized::NormalizedParts {
            input: spool_input,
            index: ArchiveIndex::from_normalized_entries(entries),
            warnings: Vec::new(),
        },
    ))
}
