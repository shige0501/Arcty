//! Error types for compression codecs.

use std::fmt;

/// Failures produced by the pure codec layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// More input is required to finish the current field or stream.
    UnexpectedEof,
    /// A bit read requested more than 32 bits.
    InvalidBitCount(u8),
    /// DEFLATE reserved block type (3).
    InvalidBlockType(u8),
    /// A stored block's LEN and one's-complement NLEN do not agree.
    StoredLengthMismatch { len: u16, nlen: u16 },
    /// A Huffman tree was rejected while it was being built.
    Huffman(HuffmanError),
    /// No valid Huffman code matched the next bits.
    InvalidHuffmanCode,
    /// A decoded symbol is not legal in the current table.
    InvalidSymbol(u16),
    /// A back-reference points before the available history or beyond the
    /// decoder's history window (32 KiB for DEFLATE, 64 KiB for Deflate64).
    InvalidDistance(u32),
    /// A match length is outside the DEFLATE range (kept for API symmetry).
    InvalidLength(u16),
    /// Producing the next literal, match, or stored block would exceed the
    /// configured output limit. The limit is checked before bytes are emitted.
    OutputLimitExceeded {
        limit: u64,
        produced: u64,
        requested: u64,
    },
    /// The DEFLATE stream ended before the supplied compressed range ended.
    TrailingData,
    /// LZMA/LZMA2 coder properties are malformed or outside the supported range.
    InvalidLzmaProperties(&'static str),
    /// An LZMA/LZMA2 stream is structurally invalid or contradicts its declared size.
    InvalidLzmaStream(&'static str),
    /// The dictionary size declared by a coder exceeds the configured limit.
    DictionaryLimitExceeded { size: u64, limit: u64 },
    /// Reading from a streaming codec input failed.
    Io(String),
}

/// Reasons a canonical Huffman codebook cannot be used for a DEFLATE tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HuffmanError {
    /// A code length exceeds the DEFLATE maximum of 15 bits.
    LengthTooLarge(u8),
    /// The code-length list is too large to represent in a DEFLATE header.
    TooManySymbols,
    /// The Kraft sum exceeds one: some codes would be ambiguous.
    Oversubscribed,
    /// A required tree leaves unused bit patterns.
    Incomplete,
    /// A code-length or literal/length tree has no symbols.
    EmptyTree,
    /// The literal/length tree has no end-of-block symbol.
    MissingEndOfBlock,
    /// Code-length repeat symbol 16 has no previous length or exceeds the table.
    InvalidRepeat,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("compressed stream ended before the final block"),
            Self::InvalidBitCount(count) => write!(f, "cannot read {count} bits at once"),
            Self::InvalidBlockType(kind) => write!(f, "reserved DEFLATE block type {kind}"),
            Self::StoredLengthMismatch { len, nlen } => {
                write!(f, "stored block LEN {len:#06x} does not complement NLEN {nlen:#06x}")
            }
            Self::Huffman(reason) => write!(f, "invalid Huffman tree: {reason}"),
            Self::InvalidHuffmanCode => f.write_str("invalid Huffman code"),
            Self::InvalidSymbol(symbol) => write!(f, "invalid DEFLATE symbol {symbol}"),
            Self::InvalidDistance(distance) => {
                write!(f, "back-reference distance {distance} is outside the history")
            }
            Self::InvalidLength(length) => write!(f, "invalid match length {length}"),
            Self::OutputLimitExceeded {
                limit,
                produced,
                requested,
            } => write!(
                f,
                "output limit {limit} exceeded (already produced {produced}, next request {requested})"
            ),
            Self::TrailingData => f.write_str("extra complete bytes follow the DEFLATE stream"),
            Self::InvalidLzmaProperties(reason) => {
                write!(f, "invalid LZMA properties: {reason}")
            }
            Self::InvalidLzmaStream(reason) => write!(f, "invalid LZMA stream: {reason}"),
            Self::DictionaryLimitExceeded { size, limit } => write!(
                f,
                "LZMA dictionary size {size} exceeds the configured limit {limit}"
            ),
            Self::Io(message) => write!(f, "codec input read failed: {message}"),
        }
    }
}

impl fmt::Display for HuffmanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthTooLarge(length) => write!(f, "code length {length} exceeds 15 bits"),
            Self::TooManySymbols => f.write_str("too many symbols for a DEFLATE tree"),
            Self::Oversubscribed => f.write_str("oversubscribed codebook"),
            Self::Incomplete => f.write_str("incomplete codebook"),
            Self::EmptyTree => f.write_str("empty codebook"),
            Self::MissingEndOfBlock => {
                f.write_str("literal/length tree has no end-of-block symbol")
            }
            Self::InvalidRepeat => f.write_str("invalid code-length repeat"),
        }
    }
}

impl std::error::Error for CodecError {}
impl std::error::Error for HuffmanError {}
