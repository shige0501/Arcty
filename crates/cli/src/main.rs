//! Arcty command-line entry point and top-level dispatch.

mod args;
mod batch;
mod commands;
mod manifest;
mod progress;

use std::ffi::OsString;
use std::process::ExitCode;

use args::{parse_options, usage_error, Command, HELP};

fn main() -> ExitCode {
    ExitCode::from(run())
}

fn run() -> u8 {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() || args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{HELP}");
        return if args.is_empty() { 2 } else { 0 };
    }
    let command = match Command::parse(&args[0]) {
        Ok(command) => command,
        Err(message) => return usage_error(&message),
    };
    let options = match parse_options(args.into_iter().skip(1)) {
        Ok(options) => options,
        Err(message) => return usage_error(&message),
    };
    if command == Command::Export {
        let Some(workspace) = options.workspace.clone() else {
            return usage_error("export requires --workspace <DIR>");
        };
        let Some(output) = options.output.clone() else {
            return usage_error("export requires --output <DIR>");
        };
        if !options.inputs.is_empty()
            || options.work_dir.is_some()
            || !options.entries.is_empty()
            || options.legacy
            || !options.cab_parts.is_empty()
            || !options.rar_parts.is_empty()
            || options.password.is_some()
        {
            return usage_error("export accepts only --workspace and --output");
        }
        return commands::resume_export(&workspace, &output);
    }
    if options.inputs.is_empty() {
        return usage_error("an archive path is required");
    }
    if options.deb_data && options.deb_control {
        return usage_error("--deb-data and --deb-control cannot be combined");
    }
    if !options.cab_parts.is_empty()
        && (options.inputs.len() != 1
            || options.deb_data
            || options.deb_control
            || options.zstd_dict.is_some()
            || batch::is_batch(&options))
    {
        return usage_error(
            "--cab-part requires exactly one primary .cab path and cannot be combined with --deb-data, --deb-control, --zstd-dict or batch mode",
        );
    }
    if !options.rar_parts.is_empty()
        && (options.inputs.len() != 1
            || options.deb_data
            || options.deb_control
            || options.zstd_dict.is_some()
            || !options.cab_parts.is_empty()
            || batch::is_batch(&options))
    {
        return usage_error(
            "--rar-part requires exactly one primary .rar path and cannot be combined with --cab-part, --deb-data, --deb-control, --zstd-dict or batch mode",
        );
    }
    if batch::is_batch(&options) {
        return batch::run(command, &options);
    }
    let archive_path = options.inputs[0].clone();
    match command {
        Command::Probe => {
            if options.output.is_some()
                || options.work_dir.is_some()
                || options.workspace.is_some()
                || !options.entries.is_empty()
                || options.legacy
            {
                return usage_error("probe accepts only an archive path");
            }
            commands::probe(&archive_path, &options)
        }
        Command::List => {
            if options.output.is_some()
                || options.work_dir.is_some()
                || options.workspace.is_some()
                || !options.entries.is_empty()
            {
                return usage_error(
                    "list accepts only --page-size and --legacy (and an archive path)",
                );
            }
            commands::list(&archive_path, &options)
        }
        Command::Verify => {
            if options.output.is_some() || options.work_dir.is_some() || options.workspace.is_some()
            {
                return usage_error("verify does not accept --output, --work-dir or --workspace");
            }
            commands::verify(&archive_path, &options)
        }
        Command::Extract => {
            let Some(output) = options.output.clone() else {
                return usage_error("extract requires --output <DIR>");
            };
            if options.workspace.is_some() {
                return usage_error("extract does not accept --workspace; use `export` to resume");
            }
            commands::extract(&archive_path, &output, &options)
        }
        Command::Export => usage_error("internal error: export command was not dispatched"),
    }
}
