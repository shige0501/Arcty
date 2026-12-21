//! Portable relative output paths and collision keys.
//!
//! Names are decoded by the naming policy first; only then are separators and
//! dangerous components inspected. The same policy is applied on every host so
//! archives that are unsafe on Windows are not silently accepted on Unix.

use std::fmt;

use unicode_normalization::UnicodeNormalization;

/// Limits applied while turning one resolved name into a relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathLimits {
    pub max_depth: usize,
    pub max_path_bytes: usize,
    pub max_component_bytes: usize,
}

impl Default for PathLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_path_bytes: 4096,
            max_component_bytes: 255,
        }
    }
}

/// Why a decoded archive name cannot be used as a portable output path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Empty,
    Absolute,
    ParentReference,
    DriveOrStream,
    ControlCharacter,
    ForbiddenCharacter(char),
    ReservedName,
    TrailingDotOrSpace,
    TrailingSeparator,
    TooDeep { limit: usize },
    TooLong { limit: usize },
    ComponentTooLong { limit: usize },
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("output path is empty"),
            Self::Absolute => f.write_str("absolute or UNC output paths are forbidden"),
            Self::ParentReference => f.write_str("parent-directory components are forbidden"),
            Self::DriveOrStream => {
                f.write_str("drive-qualified paths and drive-relative paths are forbidden")
            }
            Self::ControlCharacter => {
                f.write_str("control characters are forbidden in output paths")
            }
            Self::ForbiddenCharacter(ch) => {
                write!(f, "character {ch:?} is forbidden in portable output paths")
            }
            Self::ReservedName => f.write_str("Windows reserved device names are forbidden"),
            Self::TrailingDotOrSpace => {
                f.write_str("path components may not end in a dot or space")
            }
            Self::TrailingSeparator => {
                f.write_str("a regular file path may not end in a separator")
            }
            Self::TooDeep { limit } => write!(f, "output path exceeds depth limit {limit}"),
            Self::TooLong { limit } => write!(f, "output path exceeds byte limit {limit}"),
            Self::ComponentTooLong { limit } => {
                write!(f, "output path component exceeds byte limit {limit}")
            }
        }
    }
}

impl std::error::Error for PathError {}

/// A validated relative path, stored in normalized `/`-separated form.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SafeRelativePath {
    text: String,
    components: Vec<String>,
}

impl SafeRelativePath {
    /// Validate and normalize a decoded archive name for a regular file.
    pub fn parse(name: &str, limits: &PathLimits) -> Result<Self, PathError> {
        if name.is_empty() {
            return Err(PathError::Empty);
        }
        if name.starts_with('/') || name.starts_with('\\') {
            return Err(PathError::Absolute);
        }
        let mut chars = name.chars();
        let first = chars.next();
        let second = chars.next();
        if second == Some(':') {
            if first.is_some_and(|ch| ch.is_ascii_uppercase()) {
                return Err(PathError::DriveOrStream);
            }
            return Err(PathError::ForbiddenCharacter(':'));
        }
        for ch in name.chars() {
            if ch == '\0' || ch.is_control() {
                return Err(PathError::ControlCharacter);
            }
            if matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                return Err(PathError::ForbiddenCharacter(ch));
            }
        }
        if name.ends_with('/') || name.ends_with('\\') {
            return Err(PathError::TrailingSeparator);
        }

        let mut components = Vec::new();
        for component in name.split(['/', '\\']) {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                return Err(PathError::ParentReference);
            }
            if component.ends_with(' ') || component.ends_with('.') {
                return Err(PathError::TrailingDotOrSpace);
            }
            if is_reserved_device_name(component) {
                return Err(PathError::ReservedName);
            }
            if component.len() > limits.max_component_bytes {
                return Err(PathError::ComponentTooLong {
                    limit: limits.max_component_bytes,
                });
            }
            components.push(component.to_owned());
        }
        if components.is_empty() {
            return Err(PathError::Empty);
        }
        if components.len() > limits.max_depth {
            return Err(PathError::TooDeep {
                limit: limits.max_depth,
            });
        }
        let text = components.join("/");
        if text.len() > limits.max_path_bytes {
            return Err(PathError::TooLong {
                limit: limits.max_path_bytes,
            });
        }
        Ok(Self { text, components })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// Portable collision key: Unicode compatibility/canonical normalization
    /// followed by Unicode lowercase mapping. This is deliberately stricter
    /// than any single host file system.
    pub fn collision_key(&self) -> String {
        collision_key(&self.text)
    }
}

impl AsRef<str> for SafeRelativePath {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for SafeRelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

pub(crate) fn collision_key(text: &str) -> String {
    text.nfkc().collect::<String>().to_lowercase()
}

fn is_reserved_device_name(component: &str) -> bool {
    let base = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
