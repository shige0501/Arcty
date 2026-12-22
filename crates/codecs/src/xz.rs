//! XZ stream container reader (LZMA2 filter only).
//!
//! Supports single-stream `.xz` files with one or more LZMA2 blocks, the
//! None/CRC32/CRC64 integrity checks, and the stream header/footer/index
//! structure. BCJ/Delta filters, SHA-256 checks, concatenated streams and
//! legacy `.lzma` files are rejected explicitly.

use std::fmt;

use crate::crc32::{crc32, Crc32};
use crate::error::CodecError;
use crate::lzma::{decompress_lzma2, decompress_lzma2_to_sink, LzmaLimits};

const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const FOOTER_MAGIC: [u8; 2] = *b"YZ";
const FILTER_LZMA2: u64 = 0x21;
const FILTER_DELTA: u64 = 0x03;
const FILTER_ARM: u64 = 0x07;
const FILTER_X86: u64 = 0x04;
const FILTER_POWERPC: u64 = 0x05;
const FILTER_IA64: u64 = 0x06;
const FILTER_ARMTHUMB: u64 = 0x08;
const FILTER_ARM64: u64 = 0x0A;
const FILTER_RISCV: u64 = 0x0B;
const FILTER_SPARC: u64 = 0x09;
const CRC64_POLY: u64 = 0xC96C_5795_D787_0F42;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XzError {
    Truncated,
    InvalidHeader(&'static str),
    UnsupportedCheck(u8),
    UnsupportedFilter(u64),
    InvalidData(&'static str),
    ChecksumMismatch {
        kind: &'static str,
        expected: u64,
        actual: u64,
    },
    OutputLimitExceeded {
        limit: u64,
        produced: u64,
    },
    Lzma(CodecError),
    Sink(String),
    Io(String),
}

impl fmt::Display for XzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("XZ stream is truncated"),
            Self::InvalidHeader(reason) => write!(f, "invalid XZ header: {reason}"),
            Self::UnsupportedCheck(check) => write!(f, "unsupported XZ check type {check:#04x}"),
            Self::UnsupportedFilter(id) => write!(f, "unsupported XZ filter id {id:#x}"),
            Self::InvalidData(reason) => write!(f, "invalid XZ data: {reason}"),
            Self::ChecksumMismatch {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "XZ {kind} checksum mismatch: expected {expected:#x}, actual {actual:#x}"
            ),
            Self::OutputLimitExceeded { limit, produced } => write!(
                f,
                "XZ output limit {limit} exceeded (already produced {produced})"
            ),
            Self::Lzma(error) => write!(f, "invalid XZ LZMA2 stream: {error}"),
            Self::Sink(message) => write!(f, "XZ output sink failed: {message}"),
            Self::Io(message) => write!(f, "XZ input read failed: {message}"),
        }
    }
}

impl std::error::Error for XzError {}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, XzError> {
    let end = pos.checked_add(4).ok_or(XzError::Truncated)?;
    let slice = data.get(*pos..end).ok_or(XzError::Truncated)?;
    *pos = end;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64, XzError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for index in 0..9 {
        let byte = *data.get(*pos).ok_or(XzError::Truncated)?;
        *pos += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return Err(XzError::InvalidData("non-minimal XZ vint"));
            }
            return Ok(value);
        }
        shift += 7;
    }
    Err(XzError::InvalidData("XZ vint is too long"))
}

fn crc64(bytes: &[u8]) -> u64 {
    let mut crc = u64::MAX;
    for &byte in bytes {
        crc ^= u64::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC64_POLY
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for (index, word) in block.chunks_exact(4).enumerate() {
            w[index] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.h;
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len != 0 {
            let needed = 64 - self.buffer_len;
            let take = needed.min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            self.compress(block);
            data = rest;
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut padding = [0u8; 128];
        padding[0] = 0x80;
        let padding_len = if self.buffer_len < 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };
        padding[padding_len..padding_len + 8].copy_from_slice(&bit_len.to_be_bytes());
        let mut trailer = [0u8; 128];
        let remaining = self.buffer_len;
        if remaining != 0 {
            trailer[..remaining].copy_from_slice(&self.buffer[..remaining]);
        }
        trailer[remaining..remaining + padding_len + 8]
            .copy_from_slice(&padding[..padding_len + 8]);
        let total = remaining + padding_len + 8;
        let mut offset = 0usize;
        while offset < total {
            let block: [u8; 64] = trailer[offset..offset + 64].try_into().unwrap();
            self.compress(&block);
            offset += 64;
        }
        let mut out = [0u8; 32];
        for (index, word) in self.h.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = Sha256::new();
    state.update(data);
    state.finalize()
}

/// Decode ARM BL (0xEB) branch targets. XZ simple filters apply the same
/// arithmetic to every aligned 4-byte word whose top byte is 0xEB.
pub fn arm_bcj_decode(data: &mut [u8], now_pos: u32) {
    let mut index = 0usize;
    while index + 4 <= data.len() {
        if data[index + 3] == 0xEB {
            let src = (u32::from(data[index + 2]) << 16
                | u32::from(data[index + 1]) << 8
                | u32::from(data[index]))
                << 2;
            let offset = now_pos.wrapping_add(index as u32).wrapping_add(8);
            let dest = (src.wrapping_sub(offset)) >> 2;
            data[index + 2] = (dest >> 16) as u8;
            data[index + 1] = (dest >> 8) as u8;
            data[index] = dest as u8;
        }
        index += 4;
    }
}

/// Decode ARM64 BL and ADRP relative immediates.
pub fn arm64_bcj_decode(data: &mut [u8], now_pos: u32) {
    let size = data.len() & !3usize;
    let mut index = 0usize;
    while index < size {
        let pc = now_pos.wrapping_add(index as u32);
        let instr = u32::from_le_bytes(data[index..index + 4].try_into().unwrap());
        if (instr >> 26) == 0x25 {
            let src = instr;
            let mut out = 0x9400_0000u32;
            let offset = 0u32.wrapping_sub(pc >> 2);
            out |= src.wrapping_add(offset) & 0x03FF_FFFF;
            data[index..index + 4].copy_from_slice(&out.to_le_bytes());
        } else if (instr & 0x9F00_0000) == 0x9000_0000 {
            let src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001F_FFFC);
            if (src.wrapping_add(0x0002_0000) & 0x001C_0000) != 0 {
                index += 4;
                continue;
            }
            let mut out = instr & 0x9000_001F;
            let offset = 0u32.wrapping_sub(pc >> 12);
            let dest = src.wrapping_add(offset);
            out |= (dest & 3) << 29;
            out |= (dest & 0x0003_FFFC) << 3;
            out |= 0u32.wrapping_sub(dest & 0x0002_0000) & 0x00E0_0000;
            data[index..index + 4].copy_from_slice(&out.to_le_bytes());
        }
        index += 4;
    }
}

/// Decode RISC-V JAL and AUIPC pairs (32-bit instruction stream).
pub fn riscv_bcj_decode(data: &mut [u8], now_pos: u32) {
    let _ = riscv_bcj_process(data, now_pos);
}

/// Process every RISC-V instruction pair whose eight-byte lookahead is
/// available and return the prefix length that is finalized.
fn riscv_bcj_process(data: &mut [u8], now_pos: u32) -> usize {
    if data.len() < 8 {
        return 0;
    }
    let size = data.len() - 8;
    let mut i = 0usize;
    while i <= size {
        let first = u32::from(data[i]);
        if first == 0xEF {
            let b1 = u32::from(data[i + 1]);
            if b1 & 0x0D != 0 {
                i += 2;
                continue;
            }
            let b2 = u32::from(data[i + 2]);
            let b3 = u32::from(data[i + 3]);
            let pc = now_pos.wrapping_add(i as u32);
            let mut addr = ((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1);
            addr = addr.wrapping_sub(pc);
            data[i + 1] = ((b1 & 0x0F) | ((addr >> 8) & 0xF0)) as u8;
            data[i + 2] =
                (((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)) as u8;
            data[i + 3] = (((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)) as u8;
            i += 4;
            continue;
        }
        if first & 0x7F == 0x17 {
            let inst = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let inst2;
            if inst & 0xE80 != 0 {
                inst2 = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap());
                if (((inst << 8) ^ inst2.wrapping_sub(3)) & 0xF8003) != 0 {
                    i += 6;
                    continue;
                }
                let addr = (inst & 0xFFFF_F000).wrapping_add(inst2 >> 20);
                let new_inst = 0x17 | (2 << 7) | (inst2 << 12);
                let new_inst2 = addr;
                data[i..i + 4].copy_from_slice(&new_inst.to_le_bytes());
                data[i + 4..i + 8].copy_from_slice(&new_inst2.to_le_bytes());
            } else {
                let inst2_rs1 = inst >> 27;
                if inst.wrapping_sub(0x3117) << 18 >= (inst2_rs1 & 0x1D) {
                    i += 4;
                    continue;
                }
                let mut addr = u32::from_be_bytes(data[i + 4..i + 8].try_into().unwrap());
                addr = addr.wrapping_sub(now_pos.wrapping_add(i as u32));
                let new_inst2 = (inst >> 12) | (addr << 20);
                let new_inst = 0x17 | (inst2_rs1 << 7) | (addr.wrapping_add(0x800) & 0xFFFF_F000);
                data[i..i + 4].copy_from_slice(&new_inst.to_le_bytes());
                data[i + 4..i + 8].copy_from_slice(&new_inst2.to_le_bytes());
            }
            i += 8;
            continue;
        }
        i += 2;
    }
    i
}

pub fn armthumb_bcj_decode(data: &mut [u8], now_pos: u32) {
    if data.len() < 4 {
        return;
    }
    let size = data.len() - 4;
    let mut index = 0usize;
    while index <= size {
        if (data[index + 1] & 0xF8) == 0xF0 && (data[index + 3] & 0xF8) == 0xF8 {
            let src = ((u32::from(data[index + 1]) & 7) << 19)
                | (u32::from(data[index]) << 11)
                | ((u32::from(data[index + 3]) & 7) << 8)
                | u32::from(data[index + 2]);
            let src = src << 1;
            let offset = now_pos.wrapping_add(index as u32).wrapping_add(4);
            let dest = src.wrapping_sub(offset) >> 1;
            data[index + 1] = 0xF0 | ((dest >> 19) & 7) as u8;
            data[index] = (dest >> 11) as u8;
            data[index + 3] = 0xF8 | ((dest >> 8) & 7) as u8;
            data[index + 2] = dest as u8;
            index += 2;
        }
        index += 2;
    }
}

pub fn ia64_bcj_decode(data: &mut [u8], now_pos: u32) {
    const BRANCH_TABLE: [u32; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4,
        0, 0,
    ];
    let size = data.len() & !15usize;
    let mut i = 0usize;
    while i < size {
        let template = usize::from(data[i] & 0x1F);
        let mask = BRANCH_TABLE[template];
        let mut bit_pos = 5u32;
        for slot in 0..3u32 {
            if (mask >> slot) & 1 != 0 {
                let byte_pos = (bit_pos >> 3) as usize;
                let bit_res = bit_pos & 7;
                let mut instruction = 0u64;
                for j in 0..6 {
                    instruction |= u64::from(data[i + j + byte_pos]) << (8 * j);
                }
                let mut inst_norm = instruction >> bit_res;
                if ((inst_norm >> 37) & 0xF) == 0x5 && ((inst_norm >> 9) & 0x7) == 0 {
                    let mut src = ((inst_norm >> 13) & 0xFFFFF) as u32;
                    src |= (((inst_norm >> 36) & 1) as u32) << 20;
                    let src = src << 4;
                    let offset = now_pos.wrapping_add(i as u32);
                    let dest = src.wrapping_sub(offset) >> 4;
                    inst_norm &= !(0x8FFFFFu64 << 13);
                    inst_norm |= (u64::from(dest) & 0xFFFFF) << 13;
                    inst_norm |= (u64::from(dest) & 0x100000) << (36 - 20);
                    instruction &= (1u64 << bit_res) - 1;
                    instruction |= inst_norm << bit_res;
                    for j in 0..6 {
                        data[i + j + byte_pos] = (instruction >> (8 * j)) as u8;
                    }
                }
            }
            bit_pos += 41;
        }
        i += 16;
    }
}

pub fn x86_bcj_decode(data: &mut [u8], now_pos: u32) {
    let mut prev_mask = 0u32;
    let mut prev_pos = 0usize;
    let _ = x86_bcj_process(data, 0, now_pos, &mut prev_mask, &mut prev_pos);
}

fn x86_bcj_process(
    data: &mut [u8],
    base_offset: usize,
    now_pos: u32,
    prev_mask: &mut u32,
    prev_pos: &mut usize,
) -> usize {
    if data.len() <= 4 {
        return 0;
    }
    let size = data.len() - 4;
    let now_pos = now_pos.wrapping_add(5);
    let mut index: usize = 0;
    let test_msbyte = |byte: u8| byte.wrapping_add(1) & 0xFE == 0;
    while index < size {
        while index < size && (data[index] & 0xFE) != 0xE8 {
            index += 1;
        }
        if index >= size {
            break;
        }
        let global_index = base_offset + index;
        let distance = global_index.saturating_sub(*prev_pos);
        *prev_mask = if distance > 3 {
            0
        } else {
            *prev_mask >> distance
        };
        *prev_pos = global_index;
        let protected = if *prev_mask == 0 {
            true
        } else {
            *prev_mask <= 4
                && *prev_mask != 3
                && !test_msbyte(data[index + 1 + (*prev_mask >> 1) as usize])
        };
        if test_msbyte(data[index + 4]) && protected {
            let src = u32::from_le_bytes(data[index + 1..index + 5].try_into().unwrap());
            let pc = now_pos.wrapping_add(index as u32);
            let mut dest = src.wrapping_add(0u32.wrapping_sub(pc));
            if *prev_mask != 0 {
                let shift = (*prev_mask & 6) << 2;
                if test_msbyte((dest >> shift) as u8) {
                    dest ^= (0x100u32 << shift).wrapping_sub(1);
                    dest = dest.wrapping_add(0u32.wrapping_sub(pc));
                }
            }
            dest &= 0x01FF_FFFF;
            dest |= 0u32.wrapping_sub(dest & 0x0100_0000);
            data[index + 1..index + 5].copy_from_slice(&dest.to_le_bytes());
            index += 4;
        } else {
            *prev_mask |= 1 << 3;
        }
        index += 1;
    }
    index
}

pub fn powerpc_bcj_decode(data: &mut [u8], now_pos: u32) {
    let mut index = 0usize;
    while index + 4 <= data.len() {
        let src = u32::from_be_bytes(data[index..index + 4].try_into().unwrap());
        if (src >> 26) == 0x12 {
            let offset = now_pos.wrapping_add(index as u32);
            let dest = src.wrapping_sub(offset);
            let dest = (dest & 0x03FF_FFFF) | (src & 0xFC00_0003);
            data[index..index + 4].copy_from_slice(&dest.to_be_bytes());
        }
        index += 4;
    }
}

pub fn sparc_bcj_decode(data: &mut [u8], now_pos: u32) {
    let mut index = 0usize;
    while index + 4 <= data.len() {
        let src = u32::from_be_bytes(data[index..index + 4].try_into().unwrap());
        if (src >> 22) == 0x100 {
            // SPARC stores the displacement in words, so the byte position is
            // converted to a word index before subtracting.
            let offset = now_pos.wrapping_add(index as u32) / 4;
            let dest = src.wrapping_sub(offset);
            let dest = (dest & 0x3FFF_FFFF) | (src & 0xC000_0000);
            data[index..index + 4].copy_from_slice(&dest.to_be_bytes());
        }
        index += 4;
    }
}

#[derive(Clone, Copy)]
enum WordFilterKind {
    Arm,
    Arm64,
    PowerPc,
    Sparc,
    Ia64,
}

impl WordFilterKind {
    fn apply(self, data: &mut [u8], now_pos: u32) {
        match self {
            Self::Arm => arm_bcj_decode(data, now_pos),
            Self::Arm64 => arm64_bcj_decode(data, now_pos),
            Self::PowerPc => powerpc_bcj_decode(data, now_pos),
            Self::Sparc => sparc_bcj_decode(data, now_pos),
            Self::Ia64 => ia64_bcj_decode(data, now_pos),
        }
    }

    const fn block_size(self) -> usize {
        match self {
            Self::Ia64 => 16,
            _ => 4,
        }
    }
}

/// Streaming state for the fixed-width branch converters. Complete four-byte
/// words are transformed as they arrive; up to three trailing bytes are kept
/// until the next chunk or the end of the stream.
struct StreamingWordFilter {
    kind: WordFilterKind,
    carry: Vec<u8>,
    base_offset: u32,
}

impl StreamingWordFilter {
    fn new(kind: WordFilterKind, now_pos: u32) -> Self {
        Self {
            kind,
            carry: Vec::new(),
            base_offset: now_pos,
        }
    }

    fn process(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buffer = std::mem::take(&mut self.carry);
        buffer.extend_from_slice(chunk);
        let block_size = self.kind.block_size();
        let complete = buffer.len() / block_size * block_size;
        if complete == 0 {
            self.carry = buffer;
            return Vec::new();
        }
        let mut output = buffer[..complete].to_vec();
        self.kind.apply(&mut output, self.base_offset);
        self.base_offset = self.base_offset.wrapping_add(complete as u32);
        self.carry = buffer[complete..].to_vec();
        output
    }

    fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.carry)
    }
}

/// Streaming state for the two-byte-aligned ARMThumb converter, which needs
/// four bytes of lookahead per instruction pair.
struct StreamingArmThumb {
    carry: Vec<u8>,
    base_offset: u32,
}

impl StreamingArmThumb {
    fn new(now_pos: u32) -> Self {
        Self {
            carry: Vec::new(),
            base_offset: now_pos,
        }
    }

    fn process(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buffer = std::mem::take(&mut self.carry);
        buffer.extend_from_slice(chunk);
        if buffer.len() < 4 {
            self.carry = buffer;
            return Vec::new();
        }
        let emit_len = (buffer.len() - 4) & !1usize;
        if emit_len == 0 {
            self.carry = buffer;
            return Vec::new();
        }
        let mut output = buffer[..emit_len].to_vec();
        armthumb_bcj_decode(&mut output, self.base_offset);
        self.base_offset = self.base_offset.wrapping_add(emit_len as u32);
        self.carry = buffer[emit_len..].to_vec();
        output
    }

    fn finish(&mut self) -> Vec<u8> {
        let mut tail = std::mem::take(&mut self.carry);
        armthumb_bcj_decode(&mut tail, self.base_offset);
        tail
    }
}

/// Streaming state for the RISC-V converter, which inspects instruction
/// pairs with up to eight bytes of lookahead and variable stepping.
struct StreamingRiscV {
    carry: Vec<u8>,
    base_offset: u32,
}

impl StreamingRiscV {
    fn new(now_pos: u32) -> Self {
        Self {
            carry: Vec::new(),
            base_offset: now_pos,
        }
    }

    fn process(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buffer = std::mem::take(&mut self.carry);
        buffer.extend_from_slice(chunk);
        let consumed = riscv_bcj_process(&mut buffer, self.base_offset);
        if consumed == 0 {
            self.carry = buffer;
            return Vec::new();
        }
        self.base_offset = self.base_offset.wrapping_add(consumed as u32);
        self.carry = buffer[consumed..].to_vec();
        buffer[..consumed].to_vec()
    }

    fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.carry)
    }
}

/// Streaming state for the x86 CALL/JUMP converter, which needs five bytes
/// of lookahead and carries marker-mask state between chunks.
struct StreamingX86 {
    carry: Vec<u8>,
    base_offset: u32,
    prev_mask: u32,
    prev_pos: usize,
}

impl StreamingX86 {
    fn new(now_pos: u32) -> Self {
        Self {
            carry: Vec::new(),
            base_offset: now_pos,
            prev_mask: 0,
            prev_pos: now_pos as usize,
        }
    }

    fn process(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buffer = std::mem::take(&mut self.carry);
        buffer.extend_from_slice(chunk);
        let consumed = x86_bcj_process(
            &mut buffer,
            self.base_offset as usize,
            self.base_offset,
            &mut self.prev_mask,
            &mut self.prev_pos,
        );
        if consumed == 0 {
            self.carry = buffer;
            return Vec::new();
        }
        self.base_offset = self.base_offset.wrapping_add(consumed as u32);
        self.carry = buffer[consumed..].to_vec();
        buffer[..consumed].to_vec()
    }

    fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.carry)
    }
}

struct StreamingDelta {
    history: Vec<u8>,
    position: usize,
}

impl StreamingDelta {
    fn new(distance: usize) -> Self {
        Self {
            history: vec![0u8; distance],
            position: 0,
        }
    }

    fn process(&mut self, chunk: &[u8]) -> Vec<u8> {
        let distance = self.history.len();
        let mut transformed = Vec::with_capacity(chunk.len());
        for &byte in chunk {
            let value = byte.wrapping_add(self.history[self.position]);
            self.history[self.position] = value;
            self.position += 1;
            if self.position == distance {
                self.position = 0;
            }
            transformed.push(value);
        }
        transformed
    }
}

enum StreamFilterStep {
    Delta(StreamingDelta),
    Words(StreamingWordFilter),
    ArmThumb(StreamingArmThumb),
    RiscV(StreamingRiscV),
    X86(StreamingX86),
}

impl StreamFilterStep {
    fn process(&mut self, chunk: &[u8]) -> Vec<u8> {
        match self {
            Self::Delta(filter) => filter.process(chunk),
            Self::Words(filter) => filter.process(chunk),
            Self::ArmThumb(filter) => filter.process(chunk),
            Self::RiscV(filter) => filter.process(chunk),
            Self::X86(filter) => filter.process(chunk),
        }
    }

    fn finish(&mut self) -> Vec<u8> {
        match self {
            Self::Delta(_) => Vec::new(),
            Self::Words(filter) => filter.finish(),
            Self::ArmThumb(filter) => filter.finish(),
            Self::RiscV(filter) => filter.finish(),
            Self::X86(filter) => filter.finish(),
        }
    }
}

fn check_size(check_type: u8) -> Result<usize, XzError> {
    match check_type {
        0x00 => Ok(0),
        0x01 => Ok(4),
        0x04 => Ok(8),
        0x0A => Ok(32),
        other => Err(XzError::UnsupportedCheck(other)),
    }
}

fn verify_check(check_type: u8, expected_bytes: &[u8], decoded: &[u8]) -> Result<(), XzError> {
    match check_type {
        0x00 => Ok(()),
        0x01 => {
            let expected = u32::from_le_bytes(expected_bytes.try_into().unwrap()) as u64;
            let actual = u64::from(crc32(decoded));
            if expected != actual {
                Err(XzError::ChecksumMismatch {
                    kind: "CRC32",
                    expected,
                    actual,
                })
            } else {
                Ok(())
            }
        }
        0x04 => {
            let expected = u64::from_le_bytes(expected_bytes.try_into().unwrap());
            let actual = crc64(decoded);
            if expected != actual {
                Err(XzError::ChecksumMismatch {
                    kind: "CRC64",
                    expected,
                    actual,
                })
            } else {
                Ok(())
            }
        }
        0x0A => {
            let actual = sha256(decoded);
            if expected_bytes != actual.as_slice() {
                Err(XzError::InvalidData("SHA-256 check mismatch"))
            } else {
                Ok(())
            }
        }
        other => Err(XzError::UnsupportedCheck(other)),
    }
}

type XzBlockResultSlot = std::sync::Mutex<Option<Result<Vec<u8>, XzError>>>;

/// Random-access compressed input used by the range-based XZ decoder.
pub trait XzInput {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_range(&self, start: usize, len: usize) -> Result<Vec<u8>, XzError>;
}

struct SliceXzInput<'a>(&'a [u8]);

impl XzInput for SliceXzInput<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn read_range(&self, start: usize, len: usize) -> Result<Vec<u8>, XzError> {
        let end = start.checked_add(len).ok_or(XzError::Truncated)?;
        self.0
            .get(start..end)
            .map(|bytes| bytes.to_vec())
            .ok_or(XzError::Truncated)
    }
}

struct XzBlockJob {
    compressed: Vec<u8>,
    property: u8,
    filters: Vec<(u64, Vec<u8>)>,
    check_type: u8,
    check_bytes: Vec<u8>,
    uncompressed: u64,
    max_output: u64,
}

fn decode_xz_block(job: &XzBlockJob) -> Result<Vec<u8>, XzError> {
    let limits = LzmaLimits {
        max_output_size: job.max_output,
        ..LzmaLimits::default()
    };
    let mut decoded = decompress_lzma2(&job.compressed, job.property, job.uncompressed, limits)
        .map_err(XzError::Lzma)?;
    for (filter_id, props) in job.filters[..job.filters.len() - 1].iter().rev() {
        match *filter_id {
            FILTER_DELTA => {
                let distance = usize::from(props[0]) + 1;
                for index in distance..decoded.len() {
                    decoded[index] = decoded[index].wrapping_add(decoded[index - distance]);
                }
            }
            FILTER_ARM | FILTER_ARM64 | FILTER_ARMTHUMB | FILTER_IA64 | FILTER_X86
            | FILTER_POWERPC | FILTER_RISCV | FILTER_SPARC => {
                let now_pos = if props.len() == 4 {
                    u32::from_le_bytes(props.as_slice().try_into().unwrap())
                } else {
                    0
                };
                match *filter_id {
                    FILTER_ARM => arm_bcj_decode(&mut decoded, now_pos),
                    FILTER_ARM64 => arm64_bcj_decode(&mut decoded, now_pos),
                    FILTER_ARMTHUMB => armthumb_bcj_decode(&mut decoded, now_pos),
                    FILTER_IA64 => ia64_bcj_decode(&mut decoded, now_pos),
                    FILTER_X86 => x86_bcj_decode(&mut decoded, now_pos),
                    FILTER_POWERPC => powerpc_bcj_decode(&mut decoded, now_pos),
                    FILTER_RISCV => riscv_bcj_decode(&mut decoded, now_pos),
                    FILTER_SPARC => sparc_bcj_decode(&mut decoded, now_pos),
                    _ => unreachable!(),
                }
            }
            other => return Err(XzError::UnsupportedFilter(other)),
        }
    }
    verify_check(job.check_type, &job.check_bytes, &decoded)?;
    Ok(decoded)
}

fn build_stream_filters(job: &XzBlockJob) -> Option<Vec<StreamFilterStep>> {
    if !matches!(job.check_type, 0x00 | 0x01 | 0x04 | 0x0A)
        || !job
            .filters
            .last()
            .is_some_and(|(id, _)| *id == FILTER_LZMA2)
    {
        return None;
    }
    let mut steps = Vec::new();
    let mut supported = true;
    for (id, props) in job.filters[..job.filters.len() - 1].iter().rev() {
        match *id {
            FILTER_DELTA if props.len() == 1 => {
                steps.push(StreamFilterStep::Delta(StreamingDelta::new(
                    usize::from(props[0]) + 1,
                )));
            }
            FILTER_ARMTHUMB if props.is_empty() || props.len() == 4 => {
                let now_pos = if props.len() == 4 {
                    u32::from_le_bytes(props.as_slice().try_into().unwrap())
                } else {
                    0
                };
                steps.push(StreamFilterStep::ArmThumb(StreamingArmThumb::new(now_pos)));
            }
            FILTER_RISCV if props.is_empty() || props.len() == 4 => {
                let now_pos = if props.len() == 4 {
                    u32::from_le_bytes(props.as_slice().try_into().unwrap())
                } else {
                    0
                };
                steps.push(StreamFilterStep::RiscV(StreamingRiscV::new(now_pos)));
            }
            FILTER_X86 if props.is_empty() || props.len() == 4 => {
                let now_pos = if props.len() == 4 {
                    u32::from_le_bytes(props.as_slice().try_into().unwrap())
                } else {
                    0
                };
                steps.push(StreamFilterStep::X86(StreamingX86::new(now_pos)));
            }
            FILTER_ARM | FILTER_ARM64 | FILTER_POWERPC | FILTER_SPARC | FILTER_IA64
                if props.is_empty() || props.len() == 4 =>
            {
                let kind = match *id {
                    FILTER_ARM => WordFilterKind::Arm,
                    FILTER_ARM64 => WordFilterKind::Arm64,
                    FILTER_POWERPC => WordFilterKind::PowerPc,
                    FILTER_SPARC => WordFilterKind::Sparc,
                    FILTER_IA64 => WordFilterKind::Ia64,
                    _ => unreachable!(),
                };
                let now_pos = if props.len() == 4 {
                    u32::from_le_bytes(props.as_slice().try_into().unwrap())
                } else {
                    0
                };
                steps.push(StreamFilterStep::Words(StreamingWordFilter::new(
                    kind, now_pos,
                )));
            }
            _ => {
                supported = false;
                break;
            }
        }
    }
    supported.then_some(steps)
}

fn decode_xz_block_stream(
    job: &XzBlockJob,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), XzError> {
    let Some(mut filters) = build_stream_filters(job) else {
        return Err(XzError::InvalidData("unsupported XZ streaming filter"));
    };
    let limits = LzmaLimits {
        max_output_size: job.max_output,
        ..LzmaLimits::default()
    };
    let mut crc32_state = Crc32::new();
    let mut crc64_state = u64::MAX;
    let mut sha256_state = Sha256::new();
    let check_type = job.check_type;
    let mut update_checks = |data: &[u8]| match check_type {
        0x01 => crc32_state.update(data),
        0x04 => {
            for &byte in data {
                crc64_state ^= u64::from(byte);
                for _ in 0..8 {
                    crc64_state = if crc64_state & 1 != 0 {
                        (crc64_state >> 1) ^ CRC64_POLY
                    } else {
                        crc64_state >> 1
                    };
                }
            }
        }
        0x0A => sha256_state.update(data),
        _ => {}
    };
    let mut sink_error: Option<String> = None;
    let mut forwarding = |chunk: &[u8]| -> Result<(), String> {
        let filtered_storage;
        let filtered: &[u8] = if filters.is_empty() {
            chunk
        } else {
            let mut current = filters[0].process(chunk);
            for step in &mut filters[1..] {
                current = step.process(&current);
            }
            filtered_storage = current;
            &filtered_storage
        };
        update_checks(filtered);
        match sink(filtered) {
            Ok(()) => Ok(()),
            Err(error) => {
                sink_error = Some(error);
                Err("sink failed".to_owned())
            }
        }
    };
    let result = decompress_lzma2_to_sink(
        &job.compressed,
        job.property,
        job.uncompressed,
        limits,
        &mut forwarding,
    );
    if let Some(error) = sink_error {
        return Err(XzError::Sink(error));
    }
    result.map_err(XzError::Lzma)?;
    let mut pending = Vec::new();
    for index in 0..filters.len() {
        let tail = filters[index].finish();
        if tail.is_empty() {
            continue;
        }
        let mut current = tail;
        for step in &mut filters[index + 1..] {
            current = step.process(&current);
        }
        pending.extend_from_slice(&current);
    }
    if !pending.is_empty() {
        update_checks(&pending);
        if let Err(error) = sink(&pending) {
            return Err(XzError::Sink(error));
        }
    }
    match check_type {
        0x01 => {
            let expected =
                u32::from_le_bytes(job.check_bytes.as_slice().try_into().unwrap()) as u64;
            let actual = u64::from(crc32_state.finalize());
            if expected != actual {
                return Err(XzError::ChecksumMismatch {
                    kind: "CRC32",
                    expected,
                    actual,
                });
            }
        }
        0x04 => {
            let expected = u64::from_le_bytes(job.check_bytes.as_slice().try_into().unwrap());
            let actual = !crc64_state;
            if expected != actual {
                return Err(XzError::ChecksumMismatch {
                    kind: "CRC64",
                    expected,
                    actual,
                });
            }
        }
        0x0A => {
            let actual = sha256_state.finalize();
            if job.check_bytes.as_slice() != actual.as_slice() {
                return Err(XzError::InvalidData("SHA-256 check mismatch"));
            }
        }
        _ => {}
    }
    Ok(())
}

struct XzTempFile {
    path: std::path::PathBuf,
}

impl Drop for XzTempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn decode_xz_blocks_parallel_streams(
    jobs: &[XzBlockJob],
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), XzError> {
    use std::io::{Read, Write};
    static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut temps = Vec::with_capacity(jobs.len());
    for index in 0..jobs.len() {
        let serial = NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "arcty-xz-{}-{}-{}.tmp",
            std::process::id(),
            serial,
            index
        ));
        temps.push(XzTempFile { path });
    }
    let workers = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(jobs.len());
    type Slot = std::sync::Mutex<Option<Result<(), XzError>>>;
    let results: Vec<Slot> = (0..jobs.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if index >= jobs.len() {
                    break;
                }
                let result = (|| -> Result<(), XzError> {
                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&temps[index].path)
                        .map_err(|_| {
                            XzError::InvalidData("could not create XZ temporary spill file")
                        })?;
                    let mut writer = std::io::BufWriter::new(file);
                    let mut write_sink = |chunk: &[u8]| -> Result<(), String> {
                        writer.write_all(chunk).map_err(|error| error.to_string())
                    };
                    decode_xz_block_stream(&jobs[index], &mut write_sink)?;
                    writer
                        .flush()
                        .map_err(|error| XzError::Sink(error.to_string()))
                })();
                *results[index].lock().unwrap() = Some(result);
            });
        }
    });
    let mut collected = Vec::with_capacity(jobs.len());
    for slot in results {
        let result = slot
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .ok_or(XzError::InvalidData("XZ block worker produced no result"))?;
        collected.push(result);
    }
    for result in collected {
        result?;
    }
    let mut buffer = [0u8; 64 * 1024];
    for temp in &temps {
        let mut file = std::fs::File::open(&temp.path)
            .map_err(|_| XzError::InvalidData("could not open XZ temporary spill file"))?;
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(|_| XzError::InvalidData("could not read XZ temporary spill file"))?;
            if read == 0 {
                break;
            }
            sink(&buffer[..read]).map_err(XzError::Sink)?;
        }
    }
    Ok(())
}

/// Decode a single XZ stream into a caller-provided sink. Each LZMA2 block is
/// decoded to one bounded vector, checked, then written to the sink.
fn decompress_xz_single_to_sink(
    input: &dyn XzInput,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, XzError> {
    let input_len = input.len();
    if input_len < 12 + 12 {
        return Err(XzError::Truncated);
    }
    let stream_header = input.read_range(0, 12)?;
    if stream_header[..6] != XZ_MAGIC {
        return Err(XzError::InvalidHeader("magic mismatch"));
    }
    let header_flags = [stream_header[6], stream_header[7]];
    if header_flags[0] != 0 {
        return Err(XzError::InvalidHeader("reserved stream flag is set"));
    }
    let check_type = header_flags[1];
    let check_len = check_size(check_type)?;
    let header_crc = u32::from_le_bytes(stream_header[8..12].try_into().unwrap());
    if crc32(&header_flags) != header_crc {
        return Err(XzError::ChecksumMismatch {
            kind: "stream header",
            expected: u64::from(header_crc),
            actual: u64::from(crc32(&header_flags)),
        });
    }

    let footer_start = input_len - 12;
    let footer = input.read_range(footer_start, 12)?;
    let mut footer_pos = 0usize;
    let footer_crc = read_u32(&footer, &mut footer_pos)?;
    let backward = read_u32(&footer, &mut footer_pos)?;
    let footer_flags = [footer[footer_pos], footer[footer_pos + 1]];
    if footer[footer_pos + 2..footer_pos + 4] != FOOTER_MAGIC {
        return Err(XzError::InvalidHeader("footer magic mismatch"));
    }
    if footer_flags != header_flags {
        return Err(XzError::InvalidHeader("header/footer flags disagree"));
    }
    let footer_crc_input = &footer[4..10];
    if crc32(footer_crc_input) != footer_crc {
        return Err(XzError::ChecksumMismatch {
            kind: "stream footer",
            expected: u64::from(footer_crc),
            actual: u64::from(crc32(footer_crc_input)),
        });
    }
    let index_size = (u64::from(backward) + 1)
        .checked_mul(4)
        .ok_or(XzError::InvalidData("index size overflows"))?;
    let index_size = usize::try_from(index_size).map_err(|_| XzError::Truncated)?;
    if index_size < 8 || index_size > footer_start {
        return Err(XzError::InvalidData("invalid index size"));
    }
    let index_start = footer_start - index_size;
    let index = input.read_range(index_start, index_size)?;
    let mut index_pos = 0usize;
    if index[index_pos] != 0x00 {
        return Err(XzError::InvalidData("missing index indicator"));
    }
    index_pos += 1;
    let records = read_vint(&index, &mut index_pos)?;
    let mut blocks = Vec::new();
    for _ in 0..records {
        let unpadded = read_vint(&index, &mut index_pos)?;
        let uncompressed = read_vint(&index, &mut index_pos)?;
        blocks.push((unpadded, uncompressed));
    }
    while index_pos < index.len() - 4 {
        if index[index_pos] != 0 {
            return Err(XzError::InvalidData("non-zero index padding"));
        }
        index_pos += 1;
    }
    let expected_index_crc = u32::from_le_bytes(index[index.len() - 4..].try_into().unwrap());
    let actual_index_crc = crc32(&index[..index.len() - 4]);
    if expected_index_crc != actual_index_crc {
        return Err(XzError::ChecksumMismatch {
            kind: "index",
            expected: u64::from(expected_index_crc),
            actual: u64::from(actual_index_crc),
        });
    }
    // Compute the first block offset by walking the index records and headers.
    let mut block_start = 12usize;
    let mut produced_total = 0u64;
    let mut jobs: Vec<XzBlockJob> = Vec::with_capacity(blocks.len());
    for &(unpadded, uncompressed) in &blocks {
        if unpadded < 8 {
            return Err(XzError::InvalidData("block unpadded size is too small"));
        }
        if block_start + 2 > index_start {
            return Err(XzError::Truncated);
        }
        let first_byte = input.read_range(block_start, 1)?;
        let header_size = (usize::from(first_byte[0]) + 1) * 4;
        if !(8..=1024).contains(&header_size) || block_start + header_size > index_start {
            return Err(XzError::InvalidData("invalid block header size"));
        }
        let header = input.read_range(block_start, header_size)?;
        let flags = header[1];
        if flags & 0x3C != 0 {
            return Err(XzError::InvalidData("reserved block flag is set"));
        }
        let filter_count = usize::from(flags & 0x03) + 1;
        let mut pos = 2usize;
        let header_compressed = if flags & 0x40 != 0 {
            Some(read_vint(&header, &mut pos)?)
        } else {
            None
        };
        let header_uncompressed = if flags & 0x80 != 0 {
            Some(read_vint(&header, &mut pos)?)
        } else {
            None
        };
        let mut filters: Vec<(u64, Vec<u8>)> = Vec::with_capacity(filter_count);
        for _ in 0..filter_count {
            let filter_id = read_vint(&header, &mut pos)?;
            let props_len = read_vint(&header, &mut pos)?;
            let props_len = usize::try_from(props_len)
                .map_err(|_| XzError::InvalidData("filter properties are too large"))?;
            let end = pos.checked_add(props_len).ok_or(XzError::Truncated)?;
            let props = header.get(pos..end).ok_or(XzError::Truncated)?;
            pos = end;
            filters.push((filter_id, props.to_vec()));
        }
        let Some((last_id, last_props)) = filters.last() else {
            return Err(XzError::InvalidData("block has no filters"));
        };
        if *last_id != FILTER_LZMA2 {
            return Err(XzError::UnsupportedFilter(*last_id));
        }
        if last_props.len() != 1 {
            return Err(XzError::InvalidData(
                "LZMA2 filter must have one property byte",
            ));
        }
        let property = last_props[0];
        for (filter_id, props) in &filters[..filters.len() - 1] {
            match *filter_id {
                FILTER_DELTA if props.len() == 1 => {}
                FILTER_ARM | FILTER_ARM64 | FILTER_ARMTHUMB | FILTER_IA64 | FILTER_X86
                | FILTER_POWERPC | FILTER_RISCV | FILTER_SPARC
                    if props.is_empty() || props.len() == 4 => {}
                other => return Err(XzError::UnsupportedFilter(other)),
            }
        }
        while pos < header.len() - 4 {
            if header[pos] != 0 {
                return Err(XzError::InvalidData("non-zero block header padding"));
            }
            pos += 1;
        }
        let expected_header_crc =
            u32::from_le_bytes(header[header.len() - 4..].try_into().unwrap());
        let actual_header_crc = crc32(&header[..header.len() - 4]);
        if expected_header_crc != actual_header_crc {
            return Err(XzError::ChecksumMismatch {
                kind: "block header",
                expected: u64::from(expected_header_crc),
                actual: u64::from(actual_header_crc),
            });
        }
        let check_len_u64 = check_len as u64;
        let compressed_size = match header_compressed {
            Some(size) => size,
            None => unpadded
                .checked_sub(header_size as u64)
                .and_then(|value| value.checked_sub(check_len_u64))
                .ok_or(XzError::InvalidData("block sizes are inconsistent"))?,
        };
        let expected_unpadded = (header_size as u64)
            .checked_add(compressed_size)
            .and_then(|value| value.checked_add(check_len_u64))
            .ok_or(XzError::InvalidData("block sizes overflow"))?;
        if expected_unpadded != unpadded {
            return Err(XzError::InvalidData(
                "block unpadded size disagrees with header",
            ));
        }
        if let Some(expected) = header_uncompressed {
            if expected != uncompressed {
                return Err(XzError::InvalidData(
                    "block uncompressed size disagrees with index",
                ));
            }
        }
        let data_start = block_start + header_size;
        let compressed_end = data_start
            .checked_add(usize::try_from(compressed_size).map_err(|_| XzError::Truncated)?)
            .ok_or(XzError::Truncated)?;
        if compressed_end > index_start {
            return Err(XzError::Truncated);
        }
        let compressed = input.read_range(
            data_start,
            usize::try_from(compressed_size).map_err(|_| XzError::Truncated)?,
        )?;
        let padding = (4 - ((header_size as u64 + compressed_size) % 4) as usize) % 4;
        let check_start = compressed_end + padding;
        let check_end = check_start + check_len;
        if check_end > index_start {
            return Err(XzError::Truncated);
        }
        if padding > 0 {
            let padding_bytes = input.read_range(compressed_end, padding)?;
            if padding_bytes.iter().any(|&byte| byte != 0) {
                return Err(XzError::InvalidData("non-zero block padding"));
            }
        }
        let next_total = produced_total
            .checked_add(uncompressed)
            .filter(|&end| end <= max_output)
            .ok_or(XzError::OutputLimitExceeded {
                limit: max_output,
                produced: produced_total,
            })?;
        let check_bytes = input.read_range(check_start, check_len)?;
        jobs.push(XzBlockJob {
            compressed,
            property,
            filters,
            check_type,
            check_bytes,
            uncompressed,
            max_output,
        });
        produced_total = next_total;
        block_start = check_end;
    }
    if block_start != index_start {
        return Err(XzError::InvalidData("blocks do not end at the index"));
    }
    // Single-block streams with LZMA2 and any chain of supported Delta/BCJ
    // filters can forward decoded chunks directly to the caller's sink while
    // updating the integrity check incrementally. Multiple blocks keep the
    // parallel/vector block path.
    if jobs.len() == 1 && build_stream_filters(&jobs[0]).is_some() {
        decode_xz_block_stream(&jobs[0], sink)?;
        return Ok(produced_total);
    }
    if jobs.len() > 1 && jobs.iter().all(|job| build_stream_filters(job).is_some()) {
        decode_xz_blocks_parallel_streams(&jobs, sink)?;
        return Ok(produced_total);
    }
    let decoded_blocks = if jobs.len() > 1 {
        let workers = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(jobs.len());
        if workers > 1 {
            let results: Vec<XzBlockResultSlot> = (0..jobs.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let next = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if index >= jobs.len() {
                            break;
                        }
                        let result = decode_xz_block(&jobs[index]);
                        *results[index].lock().unwrap() = Some(result);
                    });
                }
            });
            let mut decoded = Vec::with_capacity(jobs.len());
            for slot in results {
                let result = slot
                    .into_inner()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .ok_or(XzError::InvalidData("XZ block worker produced no result"))?;
                decoded.push(result?);
            }
            decoded
        } else {
            let mut decoded = Vec::with_capacity(jobs.len());
            for job in &jobs {
                decoded.push(decode_xz_block(job)?);
            }
            decoded
        }
    } else {
        let mut decoded = Vec::with_capacity(jobs.len());
        for job in &jobs {
            decoded.push(decode_xz_block(job)?);
        }
        decoded
    };
    for decoded in decoded_blocks {
        sink(&decoded).map_err(XzError::Sink)?;
    }
    Ok(produced_total)
}

/// Decode one or more concatenated XZ streams into a sink.
///
/// Single-stream input takes the direct path. For concatenated input, the
/// suffix starting at the last valid stream header is validated without
/// output, the prefix is decoded recursively, and the suffix is decoded once
/// more into the real sink. A stream magic inside compressed bytes is ignored
/// unless the suffix actually validates as a complete XZ stream.
pub fn decompress_xz_to_sink(
    input: &[u8],
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, XzError> {
    let mut candidates = Vec::new();
    if input.len() > 6 {
        for position in 1..=input.len() - 6 {
            if input[position..position + 6] == XZ_MAGIC {
                candidates.push(position);
            }
        }
    }
    for &start in candidates.iter().rev() {
        let mut discarded = |_: &[u8]| -> Result<(), String> { Ok(()) };
        if decompress_xz_single_to_sink(&SliceXzInput(&input[start..]), u64::MAX, &mut discarded)
            .is_ok()
        {
            let mut produced = decompress_xz_to_sink(&input[..start], max_output, sink)?;
            let remaining = max_output.saturating_sub(produced);
            let mut write = |chunk: &[u8]| sink(chunk);
            produced = produced.saturating_add(decompress_xz_single_to_sink(
                &SliceXzInput(&input[start..]),
                remaining,
                &mut write,
            )?);
            return Ok(produced);
        }
    }
    decompress_xz_single_to_sink(&SliceXzInput(input), max_output, sink)
}

/// Decode one XZ stream using random-access compressed input. The footer,
/// index, block headers, and each block payload are read only as needed.
pub fn decompress_xz_input_to_sink(
    input: &dyn XzInput,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, XzError> {
    decompress_xz_single_to_sink(input, max_output, sink)
}

struct SubXzInput<'a> {
    inner: &'a dyn XzInput,
    offset: usize,
    len: usize,
}

impl XzInput for SubXzInput<'_> {
    fn len(&self) -> usize {
        self.len
    }

    fn read_range(&self, start: usize, len: usize) -> Result<Vec<u8>, XzError> {
        let end = start
            .checked_add(len)
            .filter(|&end| end <= self.len)
            .ok_or(XzError::Truncated)?;
        let _ = end;
        self.inner.read_range(self.offset + start, len)
    }
}

/// Decode one or more concatenated XZ streams using random-access input.
/// Stream boundaries are derived by walking backward from each footer and
/// index, then streams are decoded in forward order.
pub fn decompress_xz_input_streams_to_sink(
    input: &dyn XzInput,
    max_output: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, XzError> {
    let total_len = input.len();
    let mut end = total_len;
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    while end > 0 {
        if end < 24 {
            return Err(XzError::Truncated);
        }
        let footer = input.read_range(end - 12, 12)?;
        let backward = u32::from_le_bytes(footer[4..8].try_into().unwrap());
        let index_size = (usize::try_from(backward).map_err(|_| XzError::Truncated)? + 1)
            .checked_mul(4)
            .ok_or(XzError::InvalidData("index size overflows"))?;
        let footer_start = end - 12;
        if index_size < 8 || index_size > footer_start {
            return Err(XzError::InvalidData("invalid index size"));
        }
        let index_start = footer_start - index_size;
        let index = input.read_range(index_start, index_size)?;
        let mut pos = 0usize;
        if index[pos] != 0 {
            return Err(XzError::InvalidData("missing index indicator"));
        }
        pos += 1;
        let records = read_vint(&index, &mut pos)?;
        let mut padded_blocks = 0usize;
        for _ in 0..records {
            let unpadded = read_vint(&index, &mut pos)?;
            let _uncompressed = read_vint(&index, &mut pos)?;
            let rounded = unpadded
                .checked_add(3)
                .ok_or(XzError::InvalidData("block size overflows"))?
                / 4
                * 4;
            let rounded = usize::try_from(rounded).map_err(|_| XzError::Truncated)?;
            padded_blocks = padded_blocks
                .checked_add(rounded)
                .ok_or(XzError::InvalidData("block sizes overflow"))?;
        }
        let start = index_start
            .checked_sub(padded_blocks)
            .and_then(|value| value.checked_sub(12))
            .ok_or(XzError::Truncated)?;
        if start >= end {
            return Err(XzError::InvalidData("stream boundaries do not advance"));
        }
        ranges.push((start, end));
        end = start;
    }
    ranges.reverse();
    let mut total = 0u64;
    for (start, end) in ranges {
        let remaining = max_output
            .checked_sub(total)
            .ok_or(XzError::OutputLimitExceeded {
                limit: max_output,
                produced: total,
            })?;
        let sub = SubXzInput {
            inner: input,
            offset: start,
            len: end - start,
        };
        let produced = decompress_xz_single_to_sink(&sub, remaining, sink)?;
        total = total
            .checked_add(produced)
            .ok_or(XzError::OutputLimitExceeded {
                limit: max_output,
                produced: total,
            })?;
    }
    Ok(total)
}

/// Decode a single XZ stream into memory (convenience wrapper for tests and
/// callers that already bounded the output size).
pub fn decompress_xz(input: &[u8], max_output: u64) -> Result<Vec<u8>, XzError> {
    let mut output = Vec::new();
    decompress_xz_to_sink(input, max_output, &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(output)
}
