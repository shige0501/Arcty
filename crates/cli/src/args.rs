//! Command-line argument model and parser.

use std::ffi::OsString;
use std::path::PathBuf;

use arcty_archive::EntryId;

pub(crate) const HELP: &str = "\
Arcty - portable archive extraction library CLI

USAGE:
  arcty probe  <archive>
  arcty list   <archive> [--page-size <1..=500>] [--legacy windows-31j]
  arcty verify <archive> [--entry <ID>]... [--legacy windows-31j]
  arcty extract <archive> --output <DIR> [--entry <ID>]... [--legacy windows-31j] [--work-dir <DIR>]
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
  --output <DIR>     External destination for `extract` or `export`. Existing files are never overwritten.
  --work-dir <DIR>   Base for the private extraction workspace (default: system temporary directory).
  --workspace <DIR>  Retained workspace path printed by an incomplete `extract` (for `export`).
  --page-size <N>    Entries per list page (default: 100, maximum: 500).
  -h, --help         Show this help.

FORMATS:
  .zip .jar .apk     ZIP32 Store/Deflate (JAR/APK are classified ZIP containers)
  .tar               ustar, GNU longname/longlink, pax path/size
  .gz .tar.gz .tgz   GZIP members; tar.gz/tgz are decoded as TAR inside GZIP
  .lzh .lha          LHA header levels 0-2, methods -lh0-, -lh5-, -lh6-, -lh7-
  .7z                Copy, LZMA and LZMA2, plain/encoded headers, solid folders
  .rar .partNN.rar   RAR5 plaintext headers and Store entries only; compressed,
                     encrypted, solid or split extraction is refused explicitly
  .rar (RAR4)        identified and refused explicitly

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
    pub(crate) archive: Option<PathBuf>,
    pub(crate) output: Option<PathBuf>,
    pub(crate) work_dir: Option<PathBuf>,
    pub(crate) workspace: Option<PathBuf>,
    pub(crate) entries: Vec<EntryId>,
    pub(crate) legacy: bool,
    pub(crate) page_size: usize,
}

pub(crate) fn parse_options(args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options {
        archive: None,
        output: None,
        work_dir: None,
        workspace: None,
        entries: Vec::new(),
        legacy: false,
        page_size: 100,
    };
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--output") => {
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
            Some(value) if value.starts_with('-') => {
                return Err(format!("unknown option: {value}"));
            }
            _ => {
                if options.archive.is_some() {
                    return Err("unexpected extra positional argument".to_owned());
                }
                options.archive = Some(PathBuf::from(arg));
            }
        }
    }
    Ok(options)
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
        ])
        .unwrap();
        assert_eq!(
            options.archive.as_deref(),
            Some(std::path::Path::new("archive.7z"))
        );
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
            (vec!["a", "b"], "extra positional"),
        ] {
            let error = parse(&args).unwrap_err();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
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
