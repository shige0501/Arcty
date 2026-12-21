//! Live terminal progress rendering for verify and extract.

use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

use arcty_archive::ProgressEvent;

const REDRAW_INTERVAL: Duration = Duration::from_millis(100);

/// Throttled, carriage-return based progress display on standard error.
/// Output is suppressed when stderr is not a terminal so scripts and tests
/// keep receiving only their stable, line-oriented output.
pub(crate) struct ProgressDisplay {
    enabled: bool,
    active: bool,
    last_render: Option<Instant>,
}

impl ProgressDisplay {
    pub(crate) fn new() -> Self {
        Self {
            enabled: std::io::stderr().is_terminal(),
            active: false,
            last_render: None,
        }
    }

    pub(crate) fn handle(&mut self, event: &ProgressEvent) {
        if !self.enabled {
            return;
        }
        match event {
            ProgressEvent::EntryStarted {
                path,
                index,
                total_entries,
                uncompressed_size,
                ..
            } => {
                if self.active {
                    eprintln!();
                }
                self.active = true;
                self.last_render = None;
                eprint!(
                    "\r[{}/{}] {} ({} bytes) ...",
                    index + 1,
                    total_entries,
                    path,
                    uncompressed_size
                );
                let _ = std::io::stderr().flush();
            }
            ProgressEvent::EntryProgress {
                entry,
                bytes,
                uncompressed_size,
                total_written,
                total_bytes,
                ..
            } => {
                let percent = if *uncompressed_size == 0 {
                    100
                } else {
                    bytes.saturating_mul(100) / uncompressed_size
                };
                let should_render = self
                    .last_render
                    .map(|last| last.elapsed() >= REDRAW_INTERVAL)
                    .unwrap_or(true)
                    || percent >= 100;
                if should_render {
                    self.last_render = Some(Instant::now());
                    eprint!(
                        "\r  #{} {:>3}% ({}/{} bytes) total {}/{}",
                        entry.0,
                        percent.min(100),
                        bytes,
                        uncompressed_size,
                        total_written,
                        total_bytes
                    );
                    let _ = std::io::stderr().flush();
                }
            }
            ProgressEvent::EntryFinished {
                index,
                total_entries,
                bytes,
                ..
            } => {
                eprint!(
                    "\r[{}/{}] done ({} bytes)\x1b[K\n",
                    index + 1,
                    total_entries,
                    bytes
                );
                let _ = std::io::stderr().flush();
                self.active = false;
                self.last_render = None;
            }
        }
    }
}

impl Drop for ProgressDisplay {
    fn drop(&mut self) {
        if self.enabled && self.active {
            eprintln!();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_terminal_display_is_silent_and_has_no_active_line() {
        let mut display = ProgressDisplay {
            enabled: false,
            active: false,
            last_render: None,
        };
        display.handle(&ProgressEvent::EntryFinished {
            entry: arcty_archive::EntryId(0),
            index: 0,
            total_entries: 1,
            bytes: 0,
            total_written: 0,
        });
        assert!(!display.active);
        assert!(display.last_render.is_none());
    }
}
