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
//!
//! Under `no_wait`, diagnostics are best-effort and lossy: a line is written
//! at once to the current target, or dropped when the target is full, lacks
//! pipe buffer slots, exceeds the staging pipe, runs out of descriptors, is a
//! terminal reporting no room, or cannot be written without blocking or
//! changing shared flags. Dropped-byte counts are approximate.

use std::cell::Cell;
use std::fs::File;
use std::io::{self, Write};
use std::marker::PhantomData;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::time::Instant;

use log::{LevelFilter, Log, Metadata, Record};

// Live `NoWait` guards on the current thread.
thread_local! {
    static NO_WAIT: Cell<usize> = const { Cell::new(0) };
}

/// Private nonblocking pipe staging pipe-bound lines for `splice`, or `None`
/// once the process ran out of descriptors.
#[cfg(target_os = "linux")]
static STAGING: OnceLock<Mutex<Option<(File, File)>>> = OnceLock::new();

/// Guard keeping exit lines of the current thread off a blocking sink.
/// Drops on the thread which created it, restoring its policy once the
/// last guard drops.
///
/// ```compile_fail
/// let guard = lingcore::logging::no_wait();
/// std::thread::spawn(move || drop(guard));
/// ```
pub struct NoWait(PhantomData<*const ()>);

/// Write strategy under `no_wait`.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nowait {
    /// Regular file, safe to write synchronously.
    Direct,
    /// Socket, written with `MSG_DONTWAIT`.
    Socket,
    /// Pipe or FIFO, spliced with `SPLICE_F_NONBLOCK`.
    Pipe,
    /// Terminal or other character device, written once if `poll` reports
    /// room, so an interactive caller still sees the line.
    Device,
    /// Unknown target, dropped to avoid blocking or changing shared
    /// `O_NONBLOCK` flags.
    Drop,
}

/// Sink of the lines.
enum Sink {
    Stderr,
    File {
        /// Lock keeps lines of two threads apart in the file.
        file: Mutex<File>,
        /// Clone prepared in `new` for `no_wait` lines, so the exit path
        /// never waits on `file`.
        #[cfg(target_os = "linux")]
        exit: Option<File>,
    },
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
        // Open the staging pipe before any guest thread installs its allowlist.
        #[cfg(target_os = "linux")]
        staging();
        Logger {
            name,
            started: Instant::now(),
            level,
            sink: match file {
                Some(file) => {
                    #[cfg(target_os = "linux")]
                    let exit = file.try_clone().ok();
                    Sink::File {
                        file: Mutex::new(file),
                        #[cfg(target_os = "linux")]
                        exit,
                    }
                }
                None => Sink::Stderr,
            },
        }
    }

    /// Install the logger as the one `log` macros write to. It stays for
    /// life of the process. A second install fails and drops `self`.
    pub fn install(self) -> Result<(), log::SetLoggerError> {
        let level = self.level;
        log::set_boxed_logger(Box::new(self))?;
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
        match &self.sink {
            Sink::Stderr => write_stderr(&line),
            Sink::File { file, .. } => {
                #[cfg(target_os = "linux")]
                if no_wait_active() {
                    if let Sink::File {
                        exit: Some(exit), ..
                    } = &self.sink
                    {
                        let fd = exit.as_raw_fd();
                        write_nowait(nowait_of(fd), fd, line.as_bytes());
                    }
                    return;
                }
                let _ = file
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .write_all(line.as_bytes());
            }
        }
    }

    fn flush(&self) {}
}

/// Drop diagnostics instead of waiting on a full sink until the returned
/// guard drops. Writes under `no_wait` are single-shot and lossy: nothing is
/// buffered across calls, shared flags are never changed, and a target which
/// cannot take the line safely at once drops it. A vCPU thread keeps blocking
/// writes.
pub fn no_wait() -> NoWait {
    NO_WAIT.with(|count| count.set(count.get() + 1));
    NoWait(PhantomData)
}

/// Write `line` to the current stderr. Under `no_wait` a full or unsafe
/// target drops the line at once instead of blocking.
pub fn write_stderr(line: &str) {
    #[cfg(target_os = "linux")]
    if no_wait_active() {
        write_nowait(
            nowait_of(libc::STDERR_FILENO),
            libc::STDERR_FILENO,
            line.as_bytes(),
        );
        return;
    }
    let _ = io::stderr().write_all(line.as_bytes());
}

/// Returns whether the current thread holds a `NoWait` guard.
#[cfg(target_os = "linux")]
fn no_wait_active() -> bool {
    NO_WAIT.with(|count| count.get() > 0)
}

/// Returns whether the current thread holds a `NoWait` guard.
#[cfg(test)]
pub(crate) fn no_wait_active_for_test() -> bool {
    NO_WAIT.with(|count| count.get() > 0)
}

/// Classify `fd` for `no_wait` writes.
#[cfg(target_os = "linux")]
fn nowait_of(fd: RawFd) -> Nowait {
    // SAFETY: all-zero `stat` is valid output storage for `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid output storage; `fd` is an open descriptor.
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        return Nowait::Drop;
    }
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => Nowait::Direct,
        libc::S_IFSOCK => Nowait::Socket,
        libc::S_IFIFO => Nowait::Pipe,
        libc::S_IFCHR => Nowait::Device,
        _ => Nowait::Drop,
    }
}

/// Write `bytes` under `no_wait` without waiting on a full sink.
#[cfg(target_os = "linux")]
fn write_nowait(how: Nowait, fd: RawFd, bytes: &[u8]) {
    match how {
        Nowait::Direct => write_direct(fd, bytes),
        Nowait::Socket => send_nowait(fd, bytes),
        Nowait::Pipe => splice_nowait(fd, bytes),
        Nowait::Device => write_polled(fd, bytes),
        Nowait::Drop => {}
    }
}

/// Write all `bytes` to a regular file, retrying signals.
#[cfg(target_os = "linux")]
fn write_direct(fd: RawFd, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is valid for reads of `bytes.len()` bytes.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if n == 0 {
            return;
        }
        bytes = &bytes[n as usize..];
    }
}

/// Write `bytes` to a device in one `write` if `poll` reports room at once,
/// dropping the line, or what a short write leaves, otherwise. A terminal
/// with its output stopped reports no room, so the line does not wait.
#[cfg(target_os = "linux")]
fn write_polled(fd: RawFd, bytes: &[u8]) {
    let mut polled = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `polled` is one valid pollfd, and a zero timeout does not wait.
    if unsafe { libc::poll(&mut polled, 1, 0) } != 1 || polled.revents & libc::POLLOUT == 0 {
        return;
    }
    // SAFETY: `bytes` is valid for reads of `bytes.len()` bytes.
    unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
}

/// Write to a socket with `MSG_DONTWAIT`, dropping what does not fit now.
#[cfg(target_os = "linux")]
fn send_nowait(fd: RawFd, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is valid for reads of `bytes.len()` bytes.
        let n = unsafe {
            libc::send(
                fd,
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if n <= 0 {
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        bytes = &bytes[n as usize..];
    }
}

/// Returns the process-wide staging pipe, or `None` if descriptors ran out.
#[cfg(target_os = "linux")]
fn staging() -> &'static Mutex<Option<(File, File)>> {
    STAGING.get_or_init(|| {
        let mut fds = [0; 2];
        // SAFETY: `fds` is valid storage for two new pipe descriptors.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        // SAFETY: both descriptors were returned by `pipe2` when `rc == 0`.
        let pair =
            (rc == 0).then(|| unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) });
        Mutex::new(pair)
    })
}

/// Splice `bytes` through the staging pipe with `SPLICE_F_NONBLOCK`, so a
/// full pipe refuses the line at once and `fd` keeps its file status flags.
#[cfg(target_os = "linux")]
fn splice_nowait(fd: RawFd, bytes: &[u8]) {
    let guard = &mut *staging().lock().unwrap_or_else(|p| p.into_inner());
    splice_through(guard.as_mut(), fd, bytes);
}

/// Splice `bytes` through `pair`, or drop them if no staging pipe exists.
#[cfg(target_os = "linux")]
fn splice_through(pair: Option<&mut (File, File)>, fd: RawFd, bytes: &[u8]) {
    use std::io::Read;

    let Some((reader, writer)) = pair else {
        return;
    };
    let mut staged = 0;
    while staged < bytes.len() {
        match writer.write(&bytes[staged..]) {
            Ok(0) => break,
            Ok(count) => staged += count,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if staged > 0 {
        loop {
            // SAFETY: both descriptors are open; NULL offsets splice in order.
            let moved = unsafe {
                libc::splice(
                    reader.as_raw_fd(),
                    std::ptr::null_mut(),
                    fd,
                    std::ptr::null_mut(),
                    staged,
                    libc::SPLICE_F_NONBLOCK,
                )
            };
            if moved < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
    // Drop any unsent tail so the next line starts on a clean boundary.
    let mut buf = [0u8; 4096];
    while let Ok(count) = reader.read(&mut buf) {
        if count == 0 {
            break;
        }
    }
}

impl Drop for NoWait {
    fn drop(&mut self) {
        NO_WAIT.with(|count| count.set(count.get() - 1));
    }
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
    #[cfg(target_os = "linux")]
    use std::time::Duration;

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

    #[test]
    fn test_no_wait_restores_thread_policy() {
        // Guards nest in any drop order on one thread and stay off others.
        assert!(!no_wait_active_for_test());
        let outer = no_wait();
        assert!(no_wait_active_for_test());
        let other = std::thread::spawn(no_wait_active_for_test);
        assert!(!other.join().unwrap());
        let inner = no_wait();
        drop(outer);
        assert!(no_wait_active_for_test());
        drop(inner);
        assert!(!no_wait_active_for_test());
        {
            let _scoped = no_wait();
            assert!(no_wait_active_for_test());
        }
        assert!(!no_wait_active_for_test());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_nowait_pipe_full_drops_and_keeps_flags() {
        // A full pipe drops a `no_wait` line at once with flags unchanged,
        // and the next line starts clean once the pipe has room.
        let (mut reader, mut writer, size) = crate::test_utils::pipe();
        writer.write_all(&vec![1u8; size]).expect("fill the pipe");
        let fd = writer.as_raw_fd();
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        let began = Instant::now();
        {
            let _exit = no_wait();
            write_nowait(Nowait::Pipe, fd, b"dropped\n");
        }
        assert!(began.elapsed() < Duration::from_millis(50));
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let held = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(held, flags);

        reader
            .read_exact(&mut vec![0u8; size])
            .expect("empty filler");
        {
            let _exit = no_wait();
            write_nowait(Nowait::Pipe, fd, b"kept\n");
        }
        let mut text = [0u8; 32];
        let count = reader.read(&mut text).expect("read line");
        assert_eq!(&text[..count], b"kept\n");
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let after = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(after, flags);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_nowait_pty_writes_without_touching_flags() {
        // A PTY with room takes a `no_wait` line at once, and shared file
        // status flags are never toggled.
        let (mut master, pty) = raw_pty_pair();
        let caller = pty.try_clone().expect("clone pty");
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let flags = unsafe { libc::fcntl(caller.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        let began = Instant::now();
        {
            let _exit = no_wait();
            write_nowait(nowait_of(caller.as_raw_fd()), caller.as_raw_fd(), b"line\n");
        }
        assert!(began.elapsed() < Duration::from_millis(50));
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let after = unsafe { libc::fcntl(caller.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(after, flags);
        let mut polled = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `polled` is one valid pollfd.
        let ready = unsafe { libc::poll(&mut polled, 1, 1000) };
        assert_eq!(ready, 1, "no line reached the terminal");
        let mut text = [0u8; 16];
        let count = master.read(&mut text).expect("read the line");
        assert_eq!(&text[..count], b"line\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_nowait_stopped_pty_drops_at_once() {
        // A PTY with its output stopped reports no room, so a `no_wait` line
        // is dropped instead of waiting.
        let (_master, pty) = raw_pty_pair();
        // SAFETY: `pty` is an open terminal descriptor.
        assert_eq!(unsafe { libc::tcflow(pty.as_raw_fd(), libc::TCOOFF) }, 0);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _exit = no_wait();
            write_nowait(nowait_of(pty.as_raw_fd()), pty.as_raw_fd(), b"held\n");
            let _ = done_tx.send(());
        });
        let done = done_rx.recv_timeout(Duration::from_secs(1));
        assert!(done.is_ok(), "line waited on a stopped terminal");
    }

    /// Open a raw PTY pair, returning both ends.
    #[cfg(target_os = "linux")]
    fn raw_pty_pair() -> (File, File) {
        let mut master = -1;
        let mut slave = -1;
        // SAFETY: `master` and `slave` are valid output integers.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: all-zero `termios` is valid output storage.
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `slave` is an open PTY descriptor and `term` is valid.
        unsafe {
            libc::tcgetattr(slave, &mut term);
            term.c_oflag &= !libc::OPOST;
            libc::tcsetattr(slave, libc::TCSANOW, &term);
        }
        // SAFETY: both descriptors were returned by `openpty`.
        unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_emfile_drops_without_panic() {
        // Without a staging pipe, a pipe diagnostic is dropped without
        // blocking, panicking or touching flags.
        let (_reader, writer, _) = crate::test_utils::pipe();
        let fd = writer.as_raw_fd();
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        splice_through(None, fd, b"error\n");
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let after = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(after, flags);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_exit_file_log_skips_busy_file_lock() {
        // An exit line goes to the prepared clone even while `file` is locked.
        let (mut reader, writer, _) = crate::test_utils::pipe();
        let logger = Logger::new("test", LevelFilter::Debug, Some(writer));
        let Sink::File { file, .. } = &logger.sink else {
            unreachable!();
        };
        let held = file.lock().unwrap();
        let began = Instant::now();
        {
            let _exit = no_wait();
            logger.log(
                &Record::builder()
                    .args(format_args!("exit"))
                    .level(Level::Error)
                    .target("t")
                    .build(),
            );
        }
        assert!(began.elapsed() < Duration::from_millis(50));
        let mut text = [0u8; 128];
        let count = reader.read(&mut text).expect("read exit line");
        let line = std::str::from_utf8(&text[..count]).expect("utf8");
        assert!(line.ends_with("] t: exit\n"), "line: {line}");
        drop(held);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_drop_logger_keeps_caller_socket_usable() {
        // Dropping a logger on a cloned socket neither shuts down the caller's
        // socket nor loses a line the writable socket already took.
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let (mut reading, writing) = UnixStream::pair().expect("socket pair");
        let mut caller = writing.try_clone().expect("clone caller socket");
        let file = File::from(OwnedFd::from(writing));
        let logger = Logger::new("test", LevelFilter::Debug, Some(file));
        {
            let _exit = no_wait();
            logger.log(
                &Record::builder()
                    .args(format_args!("bye"))
                    .level(Level::Info)
                    .target("t")
                    .build(),
            );
        }
        drop(logger);
        caller.write_all(b"caller\n").expect("caller still writes");
        drop(caller);
        let mut text = String::new();
        reading.read_to_string(&mut text).expect("read to EOF");
        assert!(text.contains(" t: bye\n"), "log: {text}");
        assert!(text.ends_with("caller\n"), "log: {text}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_nowait_socket_full_drops_at_once() {
        // A full socket refuses a `no_wait` line at once with flags unchanged.
        use std::os::unix::net::UnixStream;

        let (_reading, mut writing) = UnixStream::pair().expect("socket pair");
        writing.set_nonblocking(true).expect("nonblocking");
        let pad = [0u8; 4096];
        while writing.write(&pad).is_ok() {}
        writing.set_nonblocking(false).expect("blocking");
        let fd = writing.as_raw_fd();
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        let began = Instant::now();
        {
            let _exit = no_wait();
            write_nowait(Nowait::Socket, fd, b"full\n");
        }
        assert!(began.elapsed() < Duration::from_millis(50));
        // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
        let after = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(after, flags);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_logger_nowait_pipe_full_drops_at_once() {
        // `Logger::log` under `no_wait` drops a line on a full pipe at once.
        let (_reader, mut writer, size) = crate::test_utils::pipe();
        writer.write_all(&vec![1u8; size]).expect("fill the pipe");
        let logger = Logger::new("test", LevelFilter::Debug, Some(writer));
        let began = Instant::now();
        {
            let _exit = no_wait();
            logger.log(
                &Record::builder()
                    .args(format_args!("full"))
                    .level(Level::Info)
                    .target("t")
                    .build(),
            );
        }
        assert!(began.elapsed() < Duration::from_millis(50));
    }
}
