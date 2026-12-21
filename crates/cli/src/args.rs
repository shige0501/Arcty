//! Command-line argument model and parser.

use std::ffi::OsString;
use std::path::PathBuf;

use arcty_archive::EntryId;

pub(crate) const HELP: &str = "\
Arcty - portable archive extraction library CLI

USAGE:
  arcty probe  <path>... [--max-entries <N>]
  arcty list   <path>... [--page-size <1..=500>] [--legacy windows-31j]
  arcty verify <path>... [--entry <ID>]... [--legacy windows-31j] [--jobs <N>]
  arcty extract <path>... -o <DIR> [--entry <ID>]... [--legacy windows-31j] [--work-dir <DIR>] [--jobs <N>]
  arcty export --workspace <DIR> --output <DIR>
  arcty --help

COMMANDS:
  probe    Validate the complete archive structure and report its format.
  list     List entries with session-local IDs, method, declared size and CRC-32.
  verify   Decode selected entries without writing files and report integrity per entry.
  extract  Extract selected entries into a private workspace, then export them without overwriting.
  export   Resume an incomplete export from a retained workspace without re-extracting.

OPTIONS:
  --entry <ID>       Select an entry ID from `list`; may be repeated or comma-separated. Default: all files.
  --legacy <ENC>     Explicitly decode unflagged non-ASCII names. Supported: windows-31j.
  -o, --output <DIR> External destination for `extract` or `export`. Existing files are never overwritten.
                     For multiple files or a directory input, DIR is a batch root and each archive
                     receives a deterministic unique subdirectory; a single file keeps DIR as its root.
  --work-dir <DIR>   Base for the private extraction workspace (default: system temporary directory).
  --workspace <DIR>  Retained workspace path printed by an incomplete `extract` (for `export`).
  --page-size <N>    Entries per list page (default: 100, maximum: 500).
  --max-entries <N>  Maximum archive entries to index (default: 10000). Raise for large ZIP64/TAR archives.
  --max-file-size <BYTES>       Maximum size of one output file (default: 512MiB). Suffixes K/M/G/T are binary.
  --max-total-output <BYTES>    Maximum total output size (default: 1GiB).
  --max-normalized-bytes <BYTES> Memory budget for non-ZIP decoded payloads (default: 512MiB).
  --cab-part <FILE>  Additional cabinet part for a multi-cabinet set; repeat in cabinet order
                     after the primary .cab path. Supported by probe/list/verify/extract.
  --rar-part <FILE>  Additional RAR volume for a multi-volume set; repeat in volume order after
                     the primary .rar path. Supported by probe/list/verify/extract.
  --password <TEXT>  Password for encrypted 7zAES archives (encoded as UTF-16LE internally).
  --jobs <N>         Worker threads for verify/extract (0=auto, default: 0). In multi-input or
                     directory mode, workers process archives in parallel and each archive runs sequentially.
  -h, --help         Show this help.

FORMATS:
  .zip .jar .apk     ZIP32/ZIP64 Store/Deflate (JAR/APK are classified ZIP containers)
  .tar               ustar, GNU longname/longlink, pax path/size
  .gz .tar.gz .tgz   GZIP members; tar.gz/tgz are decoded as TAR inside GZIP;
                     cpio.gz initramfs is decoded as CPIO inside GZIP
  .lzh .lha          LHA header levels 0-3, methods -lh0-, -lh1-, -lh4- to -lh7-, -lz5-, -lzs-
  .7z                Copy, LZMA and LZMA2, plain/encoded headers, solid folders
  .rar .partNN.rar   RAR5 plaintext headers and Store entries only; compressed,
                     encrypted, solid or split extraction is refused explicitly
  .rar (RAR4)        identified and refused explicitly
  .ar .deb .a        Unix ar members (GNU/BSD long names, Debian container)
  .cpio .newc        SVR4 newc/crc CPIO and initramfs images (old CPIO refused)
  .lz4 .tar.lz4      LZ4 frames (stored/compressed blocks, checksums); .tar.lz4
                     is decoded as TAR inside LZ4
  .xz .tar.xz .txz   XZ single-stream LZMA2 blocks with None/CRC32/CRC64 checks;
                     BCJ/Delta/SHA-256 and concatenated XZ streams are refused

EXIT STATUS:
  0  success (all selected entries verified/exported)
  1  operational error, verification mismatch, or incomplete export (workspace retained)
  2  invalid command line
  130  interrupted by Ctrl-C during verification, extraction, or export
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    Probe,
    List,
    Verify,
    Extract,
    Export,
}

impl Command {
    pub(crate) fn parse(value: &OsString) -> Result<Self, String> {
        match value.to_str() {
            Some("probe") => Ok(Self::Probe),
            Some("list") => Ok(Self::List),
            Some("verify") => Ok(Self::Verify),
            Some("extract") => Ok(Self::Extract),
            Some("export") => Ok(Self::Export),
            Some(other) => Err(format!("unknown command: {other}")),
            None => Err("command is not valid UTF-8".to_owned()),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Options {
    pub(crate) inputs: Vec<PathBuf>,
    pub(crate) output: Option<PathBuf>,
    pub(crate) work_dir: Option<PathBuf>,
    pub(crate) workspace: Option<PathBuf>,
    pub(crate) entries: Vec<EntryId>,
    pub(crate) legacy: bool,
    pub(crate) page_size: usize,
    pub(crate) max_entries: usize,
    pub(crate) max_file_size: u64,
    pub(crate) max_total_output: u64,
    pub(crate) max_normalized_bytes: u64,
    pub(crate) jobs: usize,
    pub(crate) deb_data: bool,
    pub(crate) deb_control: bool,
    pub(crate) zstd_dict: Option<PathBuf>,
    pub(crate) cab_parts: Vec<PathBuf>,
    pub(crate) rar_parts: Vec<PathBuf>,
    pub(crate) password: Option<String>,
}

pub(crate) fn parse_options(args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options {
        inputs: Vec::new(),
        output: None,
        work_dir: None,
        workspace: None,
        entries: Vec::new(),
        legacy: false,
        page_size: 100,
        max_entries: 10_000,
        max_file_size: 512 * 1024 * 1024,
        max_total_output: 1024 * 1024 * 1024,
        max_normalized_bytes: 512 * 1024 * 1024,
        jobs: 0,
        deb_data: false,
        deb_control: false,
        zstd_dict: None,
        cab_parts: Vec::new(),
        rar_parts: Vec::new(),
        password: None,
    };
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-o" | "--output") => {
                let value = args.next().ok_or("--output requires a directory")?;
                options.output = Some(PathBuf::from(value));
            }
            Some("--work-dir") => {
                let value = args.next().ok_or("--work-dir requires a directory")?;
                options.work_dir = Some(PathBuf::from(value));
            }
            Some("--workspace") => {
                let value = args.next().ok_or("--workspace requires a directory")?;
                options.workspace = Some(PathBuf::from(value));
            }
            Some("--entry") => {
                let value = args.next().ok_or("--entry requires an ID")?;
                let value = value.to_str().ok_or("--entry ID is not valid UTF-8")?;
                for part in value.split(',') {
                    let id: u32 = part
                        .trim()
                        .parse()
                        .map_err(|_| format!("invalid entry ID: {part:?}"))?;
                    options.entries.push(EntryId(id));
                }
            }
            Some("--legacy") => {
                let value = args.next().ok_or("--legacy requires an encoding name")?;
                let value = value
                    .to_str()
                    .ok_or("--legacy encoding is not valid UTF-8")?;
                if value.eq_ignore_ascii_case("windows-31j") || value.eq_ignore_ascii_case("cp932")
                {
                    options.legacy = true;
                } else {
                    return Err(format!("unsupported legacy encoding: {value}"));
                }
            }
            Some("--page-size") => {
                let value = args.next().ok_or("--page-size requires a number")?;
                let value = value.to_str().ok_or("--page-size is not valid UTF-8")?;
                let size: usize = value
                    .parse()
                    .map_err(|_| format!("invalid page size: {value:?}"))?;
                if !(1..=500).contains(&size) {
                    return Err("--page-size must be between 1 and 500".to_owned());
                }
                options.page_size = size;
            }
            Some("--max-entries") => {
                let value = args.next().ok_or("--max-entries requires a number")?;
                let value = value.to_str().ok_or("--max-entries is not valid UTF-8")?;
                let size: usize = value
                    .parse()
                    .map_err(|_| format!("invalid max entries: {value:?}"))?;
                if size == 0 {
                    return Err("--max-entries must be at least 1".to_owned());
                }
                options.max_entries = size;
            }
            Some("--max-file-size") => {
                let value = args.next().ok_or("--max-file-size requires a byte size")?;
                let value = value.to_str().ok_or("--max-file-size is not valid UTF-8")?;
                options.max_file_size = parse_size(value, "--max-file-size")?;
            }
            Some("--max-total-output") => {
                let value = args
                    .next()
                    .ok_or("--max-total-output requires a byte size")?;
                let value = value
                    .to_str()
                    .ok_or("--max-total-output is not valid UTF-8")?;
                options.max_total_output = parse_size(value, "--max-total-output")?;
            }
            Some("--max-normalized-bytes") => {
                let value = args
                    .next()
                    .ok_or("--max-normalized-bytes requires a byte size")?;
                let value = value
                    .to_str()
                    .ok_or("--max-normalized-bytes is not valid UTF-8")?;
                options.max_normalized_bytes = parse_size(value, "--max-normalized-bytes")?;
            }
            Some("--deb-data") => {
                options.deb_data = true;
            }
            Some("--deb-control") => {
                options.deb_control = true;
            }
            Some("--zstd-dict") => {
                let value = args
                    .next()
                    .ok_or("--zstd-dict requires a dictionary file")?;
                options.zstd_dict = Some(PathBuf::from(value));
            }
            Some("--cab-part") => {
                let value = args
                    .next()
                    .ok_or("--cab-part requires a cabinet part path")?;
                options.cab_parts.push(PathBuf::from(value));
            }
            Some("--rar-part") => {
                let value = args.next().ok_or("--rar-part requires a RAR volume path")?;
                options.rar_parts.push(PathBuf::from(value));
            }
            Some("--password") => {
                let value = args.next().ok_or("--password requires a text value")?;
                let value = value.to_str().ok_or("--password is not valid UTF-8")?;
                options.password = Some(value.to_owned());
            }
            Some("--jobs") => {
                let value = args.next().ok_or("--jobs requires a number")?;
                let value = value.to_str().ok_or("--jobs is not valid UTF-8")?;
                let jobs: usize = value
                    .parse()
                    .map_err(|_| format!("invalid job count: {value:?}"))?;
                if jobs > 256 {
                    return Err("--jobs must be between 0 and 256".to_owned());
                }
                options.jobs = jobs;
            }
            Some(value) if value.starts_with('-') => {
                return Err(format!("unknown option: {value}"));
            }
            _ => {
                options.inputs.push(PathBuf::from(arg));
            }
        }
    }
    Ok(options)
}

fn parse_size(value: &str, option: &str) -> Result<u64, String> {
    let (digits, multiplier) = match value.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&value[..value.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&value[..value.len() - 1], 1024 * 1024 * 1024),
        Some(b't' | b'T') => (&value[..value.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (value, 1),
    };
    let number: u64 = digits
        .parse()
        .map_err(|_| format!("invalid size for {option}: {value:?}"))?;
    let size = number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size for {option} overflows: {value:?}"))?;
    if size == 0 {
        return Err(format!("{option} must be at least 1 byte"));
    }
    Ok(size)
}

pub(crate) fn usage_error(message: &str) -> u8 {
    eprintln!("error: {message}");
    eprintln!("run `arcty --help` for usage");
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, String> {
        parse_options(args.iter().map(OsString::from))
    }

    #[test]
    fn parses_archive_entries_encoding_and_output_options() {
        let options = parse(&[
            "archive.7z",
            "--entry",
            "1,3",
            "--entry",
            "5",
            "--legacy",
            "CP932",
            "--page-size",
            "50",
            "--output",
            "out",
            "--work-dir",
            "work",
            "--workspace",
            "ws",
            "--max-entries",
            "100000",
            "--max-file-size",
            "6G",
            "--max-total-output",
            "20G",
            "--max-normalized-bytes",
            "2g",
            "--jobs",
            "4",
        ])
        .unwrap();
        assert_eq!(options.inputs, [std::path::PathBuf::from("archive.7z")]);
        assert_eq!(options.entries, [EntryId(1), EntryId(3), EntryId(5)]);
        assert!(options.legacy);
        assert_eq!(options.page_size, 50);
        assert_eq!(options.output.as_deref(), Some(std::path::Path::new("out")));
        assert_eq!(
            options.work_dir.as_deref(),
            Some(std::path::Path::new("work"))
        );
        assert_eq!(
            options.workspace.as_deref(),
            Some(std::path::Path::new("ws"))
        );
        assert_eq!(options.max_entries, 100_000);
        assert_eq!(options.max_file_size, 6 * 1024 * 1024 * 1024);
        assert_eq!(options.max_total_output, 20 * 1024 * 1024 * 1024);
        assert_eq!(options.max_normalized_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(options.jobs, 4);
    }

    #[test]
    fn rejects_unknown_missing_and_out_of_range_options() {
        for (args, expected) in [
            (vec!["--unknown"], "unknown option"),
            (vec!["--output"], "--output requires"),
            (vec!["--entry", "abc"], "invalid entry ID"),
            (vec!["--legacy", "utf-8"], "unsupported legacy encoding"),
            (vec!["--page-size", "0"], "between 1 and 500"),
            (vec!["--page-size", "501"], "between 1 and 500"),
            (vec!["--jobs", "257"], "between 0 and 256"),
            (vec!["--max-entries", "0"], "at least 1"),
            (vec!["--max-file-size", "0"], "at least 1 byte"),
            (vec!["--max-total-output", "huge"], "invalid size"),
            (
                vec!["--max-normalized-bytes", "18014398509481984T"],
                "overflows",
            ),
            (vec!["--jobs", "257"], "between 0 and 256"),
        ] {
            let error = parse(&args).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
    }

    #[test]
    fn parses_multiple_inputs_and_short_output_option() {
        let options = parse(&["a.zip", "dir/", "b.tar.gz", "-o", "out"]).unwrap();
        assert_eq!(
            options.inputs,
            [
                std::path::PathBuf::from("a.zip"),
                std::path::PathBuf::from("dir/"),
                std::path::PathBuf::from("b.tar.gz")
            ]
        );
        assert_eq!(options.output.as_deref(), Some(std::path::Path::new("out")));
    }

    #[test]
    fn parses_command_names() {
        for (text, expected) in [
            ("probe", Command::Probe),
            ("list", Command::List),
            ("verify", Command::Verify),
            ("extract", Command::Extract),
            ("export", Command::Export),
        ] {
            assert_eq!(Command::parse(&OsString::from(text)).unwrap(), expected);
        }
        assert!(Command::parse(&OsString::from("unpack"))
            .unwrap_err()
            .contains("unknown command"));
    }
}
