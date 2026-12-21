//! Pure compression primitives used by Arcty's archive readers.
//!
//! This crate has no file-system, path, clock, or threading dependencies. Every
//! failure is returned as a [`CodecError`]; callers own all output destinations.

pub mod crc32;
#[cfg(feature = "deflate")]
pub mod deflate;
pub mod error;
#[cfg(feature = "deflate")]
pub mod gzip;
pub mod lz77;
pub mod lzma;

pub use error::{CodecError, HuffmanError};
#[cfg(feature = "deflate")]
pub use gzip::{gunzip, gunzip_with_info, GzipError, GzipOutput, GzipPhase};
