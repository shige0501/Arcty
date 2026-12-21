//! Pure compression primitives used by Arcty's archive readers.
//!
//! This crate has no file-system, path, clock, or threading dependencies.
//! DEFLATE failures are returned as [`CodecError`]; LHA failures are returned
//! as [`LhaDecodeError`]. Callers own all output destinations.

pub mod bcj2;
pub mod bzip2;
pub mod compress;
pub mod crc16;
pub mod crc32;
#[cfg(feature = "deflate")]
pub mod deflate;
#[cfg(feature = "deflate")]
pub mod deflate64;
pub mod error;
#[cfg(feature = "deflate")]
pub mod gzip;
pub mod lha;
pub mod lz4;
pub mod lz77;
pub mod lzma;
pub mod xz;
pub mod zstd;

pub use bcj2::{bcj2_decode, Bcj2Error};
pub use bzip2::{
    decompress_bzip2, decompress_bzip2_reader_to_sink, decompress_bzip2_to_sink, Bz2Error,
};
pub use compress::{
    decompress_compress, decompress_compress_reader_to_sink, decompress_compress_to_sink,
    CompressError,
};
#[cfg(feature = "deflate")]
pub use deflate64::{decompress_deflate64, Deflate64Decoder};
pub use error::{CodecError, HuffmanError};
#[cfg(feature = "deflate")]
pub use gzip::{
    gunzip, gunzip_reader_to_sink, gunzip_with_info, gunzip_with_sink, GzipError, GzipOutput,
    GzipPhase, GzipSinkInfo,
};
pub use lha::{LhaCodec, LhaDecodeError};
pub use lz4::{
    decompress_lz4, decompress_lz4_reader_to_sink, decompress_lz4_to_sink, xxhash32, Lz4Error,
};
pub use lzma::{
    decompress_lzma, decompress_lzma2, decompress_lzma_reader, decompress_lzma_unknown_size,
    decompress_lzma_unknown_size_reader,
};
pub use xz::{
    decompress_xz, decompress_xz_input_streams_to_sink, decompress_xz_input_to_sink,
    decompress_xz_to_sink, XzError, XzInput,
};
pub use zstd::{
    decompress_zstd, decompress_zstd_reader_to_sink, decompress_zstd_to_sink,
    decompress_zstd_with_dictionary, decompress_zstd_with_dictionary_to_sink, ZstdError,
};
