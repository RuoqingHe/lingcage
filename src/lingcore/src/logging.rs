// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Logger of a program built on lingcore, one line per record to stderr
//! or a file. A line is formatted first and written with one `write`,
//! so a thread under an allowlist which keeps `write` alone can log,
//! and lines of two threads do not mix.
//!
//! Each line carries seconds since the logger was created, the level,
//! the thread and the target:
//!
//! ```text
//! lingcore: 0.012345s WARN  [device] lingcore::devices::virtio::mmio: ...
//! ```

use std::cell::Cell;
use std::fs::File;
use std::io::{self, Write};
use std::sync::Mutex;
use std::time::Instant;

use log::{LevelFilter, Log, Metadata, Record};

// Set by `stop_waiting`, read by `write_stderr` before each line.
thread_local! {
    static NO_WAIT: Cell<bool> = const { Cell::new(false) };
}

/// Serialize the temporary nonblocking change of stderr flags.
#[cfg(all(feature = "hv", target_os = "linux"))]
static STDERR_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Sink of the lines.
enum Sink {
    Stderr,
    /// Lock keeps lines of two threads apart in the file.
    File(Mutex<File>),
}

/// Logger writing one line per record, installed by `install`.
pub struct Logger {
    /// Name of the program, ahead of each line.
    name: &'static str,
    started: Instant,
    /// Records above this level are dropped.
    level: LevelFilter,
    sink: Sink,
}

impl Logger {
    /// Create a logger for program `name`, writing records up to `level`
    /// to `file`, or to stderr without one.
    pub fn new(name: &'static str, level: LevelFilter, file: Option<File>) -> Self {
        Logger {
            name,
            started: Instant::now(),
            level,
            sink: match file {
                Some(file) => Sink::File(Mutex::new(file)),
                None => Sink::Stderr,
            },
        }
    }

    /// Install the logger as the one `log` macros write to. It is leaked,
    /// since it stays for life of the process. A second install fails.
    pub fn install(self) -> Result<(), log::SetLoggerError> {
        let level = self.level;
        log::set_logger(Box::leak(Box::new(self)))?;
        log::set_max_level(level);
        Ok(())
    }

    /// Returns line for `record`, newline included.
    fn line(&self, record: &Record<'_>) -> String {
        let thread = std::thread::current();
        format!(
            "{}: {:.6}s {:<5} [{}] {}: {}\n",
            self.name,
            self.started.elapsed().as_secs_f64(),
            record.level(),
            thread.name().unwrap_or("?"),
            record.target(),
            record.args()
        )
    }
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= self.level
    }

    /// Write line of `record`. A write which fails drops the line, there
    /// is no one to tell.
    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = self.line(record);
        let _ = match &self.sink {
            Sink::Stderr => {
                write_stderr(&line);
                Ok(())
            }
            Sink::File(file) => file
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .write_all(line.as_bytes()),
        };
    }

    fn flush(&self) {}
}

/// Stop waiting on stderr, for the lines written at exit. Logger and
/// `write_stderr` then drop a line stderr does not take at once. Call it after
/// vCPU threads are joined, since their allowlist refuses `fcntl`.
pub fn stop_waiting() {
    NO_WAIT.with(|flag| flag.set(true));
}

/// Write `line` to stderr, dropping it if the write fails. After
/// `stop_waiting` a line stderr does not take at once is dropped as well.
pub fn write_stderr(line: &str) {
    if NO_WAIT.with(Cell::get) {
        write_once(line.as_bytes());
    } else {
        let _ = io::stderr().write_all(line.as_bytes());
    }
}

/// Write once with `O_NONBLOCK` set, and restore the old flags afterwards.
#[cfg(all(feature = "hv", target_os = "linux"))]
fn write_once(bytes: &[u8]) {
    let _guard = STDERR_WRITE_LOCK.lock().unwrap();
    let fd = libc::STDERR_FILENO;
    // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return;
    }
    // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return;
    }
    // SAFETY: `bytes` is valid for reads of `bytes.len()` bytes.
    let _ = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
    let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
}

/// Fall back to the ordinary blocking write on non-Linux hosts.
#[cfg(not(all(feature = "hv", target_os = "linux")))]
fn write_once(bytes: &[u8]) {
    let _ = io::stderr().write_all(bytes);
}

/// Returns level for `verbosity` counts of `-v`, warnings alone with
/// none, then info, debug and trace.
pub fn level_of(verbosity: u8) -> LevelFilter {
    match verbosity {
        0 => LevelFilter::Warn,
        1 => LevelFilter::Info,
        2 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use log::Level;

    use crate::logging::*;

    /// Path of a log file under the temp dir, named after `tag`.
    fn log_at(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("lingcore-log-{tag}-{}", std::process::id()))
    }

    #[test]
    fn test_level_of_verbosity() {
        assert_eq!(level_of(0), LevelFilter::Warn);
        assert_eq!(level_of(1), LevelFilter::Info);
        assert_eq!(level_of(2), LevelFilter::Debug);
        assert_eq!(level_of(3), LevelFilter::Trace);
        assert_eq!(level_of(9), LevelFilter::Trace);
    }

    #[test]
    fn test_line_carries_level_thread_and_target() {
        let logger = Logger::new("test", LevelFilter::Debug, None);
        let line = std::thread::Builder::new()
            .name("device".to_string())
            .spawn(move || {
                logger.line(
                    &Record::builder()
                        .args(format_args!("hello {}", 7))
                        .level(Level::Warn)
                        .target("lingcore::x")
                        .build(),
                )
            })
            .expect("spawn")
            .join()
            .expect("join");
        assert!(line.starts_with("test: "), "line: {line}");
        assert!(
            line.ends_with("s WARN  [device] lingcore::x: hello 7\n"),
            "line: {line}"
        );
    }

    #[test]
    fn test_records_above_level_dropped() {
        let logger = Logger::new("test", LevelFilter::Info, None);
        assert!(logger.enabled(&Metadata::builder().level(Level::Warn).build()));
        assert!(logger.enabled(&Metadata::builder().level(Level::Info).build()));
        assert!(!logger.enabled(&Metadata::builder().level(Level::Debug).build()));
    }

    #[test]
    fn test_file_gets_line() {
        let path = log_at("file");
        let file = File::create(&path).expect("create the log");
        let logger = Logger::new("test", LevelFilter::Info, Some(file));
        logger.log(
            &Record::builder()
                .args(format_args!("kept"))
                .level(Level::Info)
                .target("t")
                .build(),
        );
        logger.log(
            &Record::builder()
                .args(format_args!("dropped"))
                .level(Level::Debug)
                .target("t")
                .build(),
        );
        let mut text = String::new();
        File::open(&path)
            .expect("open the log")
            .read_to_string(&mut text)
            .expect("read the log");
        std::fs::remove_file(&path).expect("remove the log");
        assert_eq!(text.lines().count(), 1, "log: {text}");
        assert!(text.ends_with(" t: kept\n"), "log: {text}");
    }

    #[cfg(all(feature = "hv", target_os = "linux"))]
    #[test]
    fn test_write_stderr_no_wait() {
        // A full stderr does not block the exit write, and flags are restored.
        use std::os::fd::AsRawFd;
        use std::time::{Duration, Instant};

        struct Restore(libc::c_int);

        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: `original` is an owned descriptor returned by `dup`.
                let _ = unsafe { libc::dup2(self.0, libc::STDERR_FILENO) };
                // SAFETY: `original` is an owned descriptor returned by `dup`.
                let _ = unsafe { libc::close(self.0) };
            }
        }

        let (_reader, mut writer, _) = crate::test_utils::pipe();
        // SAFETY: `writer` is a valid pipe descriptor.
        let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 8192) };
        assert!(size >= 8192);
        writer
            .write_all(&vec![1u8; 4096])
            .expect("fill half of the pipe");
        // SAFETY: `dup` duplicates the current stderr descriptor.
        let original = unsafe { libc::dup(libc::STDERR_FILENO) };
        assert!(original >= 0);
        let _restore = Restore(original);
        // SAFETY: `dup2` replaces stderr with the pipe writer.
        let rc = unsafe { libc::dup2(writer.as_raw_fd(), libc::STDERR_FILENO) };
        assert_eq!(rc, libc::STDERR_FILENO);
        stop_waiting();
        let began = Instant::now();
        write_stderr(&"x".repeat(8192));
        assert!(began.elapsed() < Duration::from_millis(100));
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let flags = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        NO_WAIT.with(|flag| flag.set(false));
    }

    #[test]
    fn test_stop_waiting_is_thread_local() {
        // The exit policy does not affect another thread's logger.
        stop_waiting();
        let other = std::thread::spawn(|| NO_WAIT.with(Cell::get));
        assert!(!other.join().unwrap());
        assert!(NO_WAIT.with(Cell::get));
        NO_WAIT.with(|flag| flag.set(false));
    }
}
