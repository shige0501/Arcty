#![allow(dead_code)]

use arcty_codecs::crc32::crc32;
use arcty_formats::{ArchiveIndex, BytesInput, IndexLimits};

const EOCD_SIG: u32 = 0x0605_4B50;
const CENTRAL_SIG: u32 = 0x0201_4B50;
const LOCAL_SIG: u32 = 0x0403_4B50;

#[derive(Clone)]
pub struct Entry {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    pub method: u16,
    pub flags: u16,
    pub crc: u32,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub central_extra: Vec<u8>,
    pub local_extra: Vec<u8>,
    pub ext_attr: u32,
    pub made_by: u16,
}

impl Entry {
    pub fn store(name: impl Into<Vec<u8>>, data: impl Into<Vec<u8>>) -> Self {
        let name = name.into();
        let data = data.into();
        let len = data.len() as u32;
        let crc = crc32(&data);
        Self {
            name,
            data,
            method: 0,
            flags: 0,
            crc,
            compressed_size: len,
            uncompressed_size: len,
            central_extra: Vec::new(),
            local_extra: Vec::new(),
            ext_attr: 0o100_644 << 16,
            made_by: (3 << 8) | 20,
        }
    }

    pub fn deflated(mut self) -> Self {
        self.method = 8;
        self
    }

    pub fn with_sizes(mut self, compressed: u32, uncompressed: u32) -> Self {
        self.compressed_size = compressed;
        self.uncompressed_size = uncompressed;
        self
    }

    pub fn crc32_override(mut self, crc: u32) -> Self {
        self.crc = crc;
        self
    }

    pub fn directory(mut self) -> Self {
        self.ext_attr = 0o040_755 << 16;
        self
    }

    pub fn symlink(mut self) -> Self {
        self.ext_attr = 0o120_777 << 16;
        self
    }
}

pub fn build_zip(entries: &[Entry]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let local_offset = bytes.len() as u32;
        bytes.extend_from_slice(&LOCAL_SIG.to_le_bytes());
        bytes.extend_from_slice(&20u16.to_le_bytes());
        bytes.extend_from_slice(&entry.flags.to_le_bytes());
        bytes.extend_from_slice(&entry.method.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&entry.crc.to_le_bytes());
        bytes.extend_from_slice(&entry.compressed_size.to_le_bytes());
        bytes.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
        bytes.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(entry.local_extra.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&entry.name);
        bytes.extend_from_slice(&entry.local_extra);
        bytes.extend_from_slice(&entry.data);

        central.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
        central.extend_from_slice(&entry.made_by.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&entry.flags.to_le_bytes());
        central.extend_from_slice(&entry.method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.crc.to_le_bytes());
        central.extend_from_slice(&entry.compressed_size.to_le_bytes());
        central.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
        central.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(entry.central_extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.ext_attr.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(&entry.name);
        central.extend_from_slice(&entry.central_extra);
    }
    let cd_offset = bytes.len() as u32;
    let cd_size = central.len() as u32;
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(&EOCD_SIG.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&cd_size.to_le_bytes());
    bytes.extend_from_slice(&cd_offset.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

pub fn parse_zip(bytes: Vec<u8>) -> ArchiveIndex {
    ArchiveIndex::parse_zip(&BytesInput::new(bytes), &IndexLimits::default())
        .expect("synthetic ZIP must be structurally valid")
}

pub fn unicode_path_extra(raw_name: &[u8], unicode_name: &[u8]) -> Vec<u8> {
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x7075u16.to_le_bytes());
    extra.extend_from_slice(&((1 + 4 + unicode_name.len()) as u16).to_le_bytes());
    extra.push(1);
    extra.extend_from_slice(&crc32(raw_name).to_le_bytes());
    extra.extend_from_slice(unicode_name);
    extra
}
