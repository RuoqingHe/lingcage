// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Per-thread syscall allowlists of the threads running a guest.
//!
//! Filter is installed from inside a thread and stays until the thread
//! exits. It only bounds syscalls of that thread, descriptors and memory
//! still belong to the process. On a glibc host, the trim path of
//! malloc reads `/proc/sys/vm/overcommit_memory`, and a confined thread
//! is not allowed to `openat`. `Refusal::Trap` ends the process for it.
//! An embedder on glibc should disable trimming
//! (`mallopt(M_TRIM_THRESHOLD, -1)`) or accept `Refusal::Errno`, since
//! under it malloc treats the read as absent.
//!
//! The `SIGBUS` handler of a file-backed guest mapping also runs on
//! these threads. It calls `mmap` and returns, both are on each list
//! below, so a page truncated out of a RAM image is repaired under the
//! allowlist instead of refused by it.

use std::collections::BTreeMap;

use seccompiler::{
    SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    TargetArch,
};
use thiserror::Error;

mod report;

/// Errors thrown while assembling an allowlist or installing it on a
/// thread.
#[derive(Debug, Error)]
pub enum Error {
    /// Failed to compile the allowlist to a BPF program.
    #[error("failed to assemble the syscall allowlist")]
    Assemble(#[source] seccompiler::BackendError),
    /// Kernel refused the program.
    #[error("failed to install the syscall allowlist")]
    Install(#[source] seccompiler::Error),
    /// `sigaction` failed to register the `SIGSYS` handler.
    #[error("failed to install the SIGSYS handler")]
    Report(#[source] std::io::Error),
}

/// Result alias for the seccomp module.
pub type Result<T, E = Error> = std::result::Result<T, E>;

// TODO: Allowlist for the thread assembling a guest is not defined yet.
/// Kind of thread, which selects its allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Thread {
    /// Runs a vCPU and writes the console. Console sink which needs more
    /// than `write` needs a wider list.
    Vcpu {
        /// Set if the guest has host PCI functions through VFIO, the thread
        /// then reaches their configuration space, BARs and interrupts.
        vfio: bool,
    },
    /// Waits on an ioeventfd, serves the rings and raises the line of the
    /// device.
    Device {
        /// Set if the network link is the stack in this process,
        /// `Link::User`, the thread then opens host sockets.
        user_net: bool,
        /// Set if a directory of the host is served, the thread then
        /// reaches the filesystem.
        fs: bool,
    },
}

/// Action on a syscall outside of the allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `SIGSYS` to the process.
    Trap,
    /// Call returns `ENOSYS` and the thread continues.
    Errno,
}

/// Syscalls in each allowlist, `brk` and the `mmap` family for the
/// allocator, `futex` for a hold, `rt_sigreturn` for a kick, `exit`,
/// `exit_group` for the `SIGSYS` handler, `write` for a log line and
/// `clock_gettime` for its stamp on a host without the vDSO.
///
/// Not listed: process creation, sockets, `ptrace`, `openat`, `mount`
/// and module loading.
const COMMON: &[libc::c_long] = &[
    libc::SYS_brk,
    libc::SYS_clock_gettime,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_futex,
    libc::SYS_madvise,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_mremap,
    libc::SYS_munmap,
    libc::SYS_restart_syscall,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sched_yield,
    libc::SYS_sigaltstack,
    libc::SYS_write,
];

/// Architecture which the allowlist checks syscall numbers against.
#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;
#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "riscv64")]
const ARCH: TargetArch = TargetArch::riscv64;

/// Syscall behind `poll(2)`. x86_64 has `poll`, the architectures on the
/// generic syscall table only have `ppoll`.
#[cfg(target_arch = "x86_64")]
const SYS_POLL: libc::c_long = libc::SYS_poll;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
const SYS_POLL: libc::c_long = libc::SYS_ppoll;

/// Index of `request` in `ioctl(fd, request, ...)`.
const IOCTL_REQUEST: u8 = 1;

/// `KVM_RUN` is `_IO(KVMIO, 0x80)` with `KVMIO` 0xAE, from
/// `include/uapi/linux/kvm.h`.
const KVM_RUN: u64 = 0xae80;

/// `FIONBIO`, the request issued by `set_nonblocking` on a socket, from
/// `include/uapi/asm-generic/ioctls.h`.
const FIONBIO: u64 = 0x5421;

/// `KVM_IRQ_LINE` is `_IOW(KVMIO, 0x61, struct kvm_irq_level)`, eight
/// bytes, from `include/uapi/linux/kvm.h`. A riscv64 thread raises the
/// line of a device through it. An aarch64 thread pulses an irqfd
/// instead, so it needs no rule for the call.
#[cfg(target_arch = "riscv64")]
const KVM_IRQ_LINE: u64 = 0x4008_ae61;

/// `KVM_SIGNAL_MSI` is `_IOW(KVMIO, 0xa5, struct kvm_msi)`, 32 bytes,
/// from `include/uapi/linux/kvm.h`. The device thread of an x86_64 guest
/// sends the MSI-X message of a PCI transport through it.
#[cfg(target_arch = "x86_64")]
const KVM_SIGNAL_MSI: u64 = 0x4020_aea5;

/// `KVM_SET_USER_MEMORY_REGION` is `_IOW(KVMIO, 0x46, struct
/// kvm_userspace_memory_region)`, 32 bytes, from
/// `include/uapi/linux/kvm.h`. A vCPU thread maps a BAR of a host PCI
/// function at the address the guest moves it to.
const KVM_SET_USER_MEMORY_REGION: u64 = 0x4020_ae46;

/// `KVM_SET_GSI_ROUTING` is `_IOW(KVMIO, 0x6a, struct kvm_irq_routing)`,
/// eight bytes, from `include/uapi/linux/kvm.h`. A vCPU thread routes an
/// MSI-X vector of a host PCI function the guest programs.
const KVM_SET_GSI_ROUTING: u64 = 0x4008_ae6a;

/// `KVM_IRQFD` is `_IOW(KVMIO, 0x76, struct kvm_irqfd)`, 32 bytes, from
/// `include/uapi/linux/kvm.h`. A vCPU thread ties that vector to its
/// eventfd.
const KVM_IRQFD: u64 = 0x4020_ae76;

/// `KVM_SET_DEVICE_ATTR` is `_IOW(KVMIO, 0xe1, struct kvm_device_attr)`,
/// 24 bytes, from `include/uapi/linux/kvm.h`. A vCPU thread dropping the
/// last owner of a host PCI function takes its group off the KVM device.
const KVM_SET_DEVICE_ATTR: u64 = 0x4018_aee1;

/// `VFIO_DEVICE_SET_IRQS` is `_IO(VFIO_TYPE, VFIO_BASE + 10)`, with
/// `VFIO_TYPE` ';' and `VFIO_BASE` 100, from `include/uapi/linux/vfio.h`.
/// A vCPU thread hands the eventfds of the vectors to the function.
const VFIO_DEVICE_SET_IRQS: u64 = 0x3b6e;

/// `VFIO_GROUP_UNSET_CONTAINER` is `_IO(VFIO_TYPE, VFIO_BASE + 5)`, from
/// `include/uapi/linux/vfio.h`. Taken by the last owner of a function.
const VFIO_GROUP_UNSET_CONTAINER: u64 = 0x3b69;

/// `VFIO_IOMMU_UNMAP_DMA` is `_IO(VFIO_TYPE, VFIO_BASE + 14)`, from
/// `include/uapi/linux/vfio.h`. Taken by the last owner of a function.
const VFIO_IOMMU_UNMAP_DMA: u64 = 0x3b72;

impl Thread {
    /// Returns the name of this thread in a `SIGSYS` report.
    fn tag(self) -> &'static str {
        match self {
            Thread::Vcpu { .. } => "vcpu",
            Thread::Device { .. } => "device",
        }
    }

    /// Returns the syscalls needed by this thread beyond `COMMON`, with the
    /// conditions on their arguments. Empty rule list allows the syscall
    /// unconditionally.
    fn extras(self) -> Result<BTreeMap<i64, Vec<SeccompRule>>> {
        // `socket` for the address family `family` only.
        let family = |family: libc::c_int| -> Result<SeccompRule> {
            SeccompRule::new(vec![
                SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, family as u64)
                    .map_err(Error::Assemble)?,
            ])
            .map_err(Error::Assemble)
        };
        // `ioctl` for `request` only. Other request is refused.
        let request = |request: u64| -> Result<SeccompRule> {
            SeccompRule::new(vec![
                SeccompCondition::new(
                    IOCTL_REQUEST,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Eq,
                    request,
                )
                .map_err(Error::Assemble)?,
            ])
            .map_err(Error::Assemble)
        };
        match self {
            // `ioctl` for `KVM_RUN`, and on riscv64 for `KVM_IRQ_LINE` which
            // raises the line of the console. The thread there also draws the
            // `seed` CSR of the guest from `getrandom`.
            Thread::Vcpu { vfio } => {
                let mut list = BTreeMap::from([
                    (
                        libc::SYS_ioctl,
                        vec![
                            request(KVM_RUN)?,
                            #[cfg(target_arch = "riscv64")]
                            request(KVM_IRQ_LINE)?,
                        ],
                    ),
                    #[cfg(target_arch = "riscv64")]
                    (libc::SYS_getrandom, Vec::new()),
                ]);
                // Configuration space and BARs of a host PCI function are
                // read and written at offsets of its descriptor, and a read of
                // the pending bits polls the eventfd of a vector. The thread
                // dropping the last owner of the function closes it, so
                // teardown is listed too. Opening a function and mapping RAM
                // for its DMA are not.
                if vfio {
                    for call in [
                        libc::SYS_close,
                        libc::SYS_pread64,
                        libc::SYS_pwrite64,
                        SYS_POLL,
                    ] {
                        list.insert(call, Vec::new());
                    }
                    let mut requests = Vec::new();
                    for wanted in [
                        KVM_SET_USER_MEMORY_REGION,
                        KVM_SET_GSI_ROUTING,
                        KVM_IRQFD,
                        KVM_SET_DEVICE_ATTR,
                        VFIO_DEVICE_SET_IRQS,
                        VFIO_GROUP_UNSET_CONTAINER,
                        VFIO_IOMMU_UNMAP_DMA,
                    ] {
                        requests.push(request(wanted)?);
                    }
                    list.entry(libc::SYS_ioctl).or_default().extend(requests);
                }
                Ok(list)
            }
            // The ioeventfd is polled and read, the disk is sought, read,
            // written and flushed, the channel accepts incoming connections and
            // opens, connects, sends on, receives on, shuts and closes a host
            // socket per connection. `ioctl` is for `FIONBIO`, on riscv64 for
            // `KVM_IRQ_LINE` to raise the line of a device, and on x86_64
            // for `KVM_SIGNAL_MSI` to send a message of a PCI transport.
            // `socket` is for `AF_UNIX` only, other family is refused. `splice` with
            // `SPLICE_F_NONBLOCK` writes a log line to a pipe without waiting.
            Thread::Device { user_net, fs } => {
                let mut list = BTreeMap::from([
                    (libc::SYS_accept4, Vec::new()),
                    (libc::SYS_close, Vec::new()),
                    (libc::SYS_connect, Vec::new()),
                    (libc::SYS_fcntl, Vec::new()),
                    (libc::SYS_fdatasync, Vec::new()),
                    (libc::SYS_fstat, Vec::new()),
                    (libc::SYS_lseek, Vec::new()),
                    (SYS_POLL, Vec::new()),
                    (libc::SYS_read, Vec::new()),
                    (libc::SYS_recvfrom, Vec::new()),
                    (libc::SYS_sendto, Vec::new()),
                    (libc::SYS_shutdown, Vec::new()),
                    (libc::SYS_splice, Vec::new()),
                    (
                        libc::SYS_ioctl,
                        vec![
                            request(FIONBIO)?,
                            #[cfg(target_arch = "riscv64")]
                            request(KVM_IRQ_LINE)?,
                            #[cfg(target_arch = "x86_64")]
                            request(KVM_SIGNAL_MSI)?,
                        ],
                    ),
                    (libc::SYS_socket, vec![family(libc::AF_UNIX)?]),
                ]);
                // A shared directory is walked, opened, read and written, and
                // a guest asking for room reaches `statfs`. Paths served are
                // held inside the directory the device was given.
                if fs {
                    for call in [
                        libc::SYS_openat,
                        libc::SYS_statx,
                        libc::SYS_newfstatat,
                        libc::SYS_getdents64,
                        libc::SYS_write,
                        libc::SYS_fsync,
                        libc::SYS_ftruncate,
                        libc::SYS_statfs,
                        libc::SYS_fstatfs,
                        libc::SYS_mkdirat,
                        libc::SYS_unlinkat,
                        libc::SYS_renameat2,
                        libc::SYS_symlinkat,
                        libc::SYS_readlinkat,
                        libc::SYS_fchmodat,
                        libc::SYS_utimensat,
                        // glibc of x86_64 still reaches the calls which name a
                        // path of their own, the other architectures have only
                        // the `*at` forms above.
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_fstat,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_mkdir,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_rmdir,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_unlink,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_rename,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_renameat,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_symlink,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_readlink,
                    ] {
                        list.insert(call, Vec::new());
                    }
                }
                // The stack opens `AF_INET` sockets as well, binds the UDP
                // ones, asks a connect how it went through `getpeername` and
                // `getsockopt`, and its hash maps draw their keys from
                // `getrandom`.
                if user_net {
                    list.insert(libc::SYS_bind, Vec::new());
                    list.insert(libc::SYS_getrandom, Vec::new());
                    list.insert(libc::SYS_getpeername, Vec::new());
                    list.insert(libc::SYS_getsockopt, Vec::new());
                    list.insert(
                        libc::SYS_socket,
                        vec![family(libc::AF_UNIX)?, family(libc::AF_INET)?],
                    );
                }
                Ok(list)
            }
        }
    }
}

/// Assembled allowlist of a thread kind. Assembling is separated from
/// installing, so that a list which fails to assemble is reported by
/// the caller starting the threads.
#[derive(Clone)]
pub struct Filter {
    program: seccompiler::BpfProgram,
    thread: Thread,
    refusal: Refusal,
}

impl Filter {
    /// Assemble the allowlist for `thread`, with `refusal` as the action on
    /// a syscall outside of it.
    pub fn new(thread: Thread, refusal: Refusal) -> Result<Self> {
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
            COMMON.iter().map(|&number| (number, Vec::new())).collect();
        rules.extend(thread.extras()?);
        let refused = match refusal {
            Refusal::Trap => SeccompAction::Trap,
            Refusal::Errno => SeccompAction::Errno(libc::ENOSYS as u32),
        };
        let filter = SeccompFilter::new(rules, refused, SeccompAction::Allow, ARCH)
            .map_err(Error::Assemble)?;
        let program = seccompiler::BpfProgram::try_from(filter).map_err(Error::Assemble)?;
        Ok(Filter {
            program,
            thread,
            refusal,
        })
    }

    /// Install the allowlist on the calling thread, it stays until the
    /// thread exits. Call it from inside the thread, before the guest runs.
    ///
    /// Under `Refusal::Trap` the `SIGSYS` handler is registered first,
    /// since `rt_sigaction` is on no allowlist.
    pub fn confine(&self) -> Result<()> {
        if self.refusal == Refusal::Trap {
            report::arm(self.thread.tag()).map_err(Error::Report)?;
        }
        seccompiler::apply_filter(&self.program).map_err(Error::Install)
    }
}

#[cfg(test)]
mod tests {
    use crate::seccomp::*;

    /// Return value and errno of a syscall, so that a refusal (`ENOSYS`) is
    /// distinguished from a call which the kernel ran and failed (`EBADF`).
    type Answer = (libc::c_long, i32);

    #[test]
    fn test_vcpu_with_vfio_reaches_functions() {
        // Each call on descriptor -1: one allowed fails with `EBADF`, one
        // refused with `ENOSYS`. `poll` of one descriptor at address 0
        // fails with `EFAULT` before it waits, also as `ppoll`.
        fn answers(thread: Thread) -> Vec<i64> {
            under(thread, || {
                // Value of a call, or its errno negated, read before the
                // next call sets it.
                let answer = |value: libc::c_long| match value {
                    -1 => -i64::from(std::io::Error::last_os_error().raw_os_error().unwrap()),
                    value => value,
                };
                let mut answers = Vec::new();
                // `VFIO_IOMMU_MAP_DMA`, `VFIO_DEVICE_RESET` and
                // `KVM_CREATE_VM` stay refused.
                for request in [
                    KVM_SET_USER_MEMORY_REGION,
                    KVM_SET_GSI_ROUTING,
                    KVM_IRQFD,
                    KVM_SET_DEVICE_ATTR,
                    VFIO_DEVICE_SET_IRQS,
                    VFIO_GROUP_UNSET_CONTAINER,
                    VFIO_IOMMU_UNMAP_DMA,
                    0x3b71,
                    0x3b6f,
                    0xae01,
                ] {
                    // SAFETY: descriptor -1 is refused before the argument
                    // is read.
                    answers.push(answer(unsafe {
                        libc::syscall(libc::SYS_ioctl, -1, request, 0)
                    }));
                }
                for call in [libc::SYS_close, libc::SYS_pread64, libc::SYS_pwrite64] {
                    // SAFETY: descriptor -1 is refused before the buffer is
                    // read or written.
                    answers.push(answer(unsafe { libc::syscall(call, -1, 0, 0, 0) }));
                }
                // SAFETY: address 0 is refused before any memory is read.
                answers.push(answer(unsafe { libc::syscall(SYS_POLL, 0, 1, 0, 0) }));
                answers
            })
        }

        let bad = -i64::from(libc::EBADF);
        let fault = -i64::from(libc::EFAULT);
        let refused = -i64::from(libc::ENOSYS);
        assert_eq!(
            answers(Thread::Vcpu { vfio: true }),
            [
                bad, bad, bad, bad, bad, bad, bad, refused, refused, refused, bad, bad, bad, fault
            ]
        );
        assert_eq!(
            answers(Thread::Vcpu { vfio: false }),
            [refused; 14],
            "a vCPU thread of a guest without functions reaches them"
        );
    }

    /// Run `work` on a new thread under the allowlist of `thread` with
    /// `Refusal::Errno` and return its result. No assert runs inside, since
    /// a panic under the allowlist would need syscalls it refuses.
    fn under<T, F>(thread: Thread, work: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        std::thread::spawn(move || {
            let filter = Filter::new(thread, Refusal::Errno).expect("assemble allowlist");
            filter.confine().expect("install allowlist");
            work()
        })
        .join()
        .expect("join confined thread")
    }

    /// Returns the last errno without further syscall.
    fn errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or_default()
    }

    #[test]
    fn test_extras_disjoint_from_common() {
        for thread in [
            Thread::Vcpu { vfio: false },
            Thread::Device {
                user_net: false,
                fs: false,
            },
            Thread::Device {
                user_net: true,
                fs: false,
            },
        ] {
            for number in thread.extras().expect("assemble extras").keys() {
                assert!(
                    !COMMON.contains(number),
                    "{thread:?} names syscall {number}, which COMMON already allows"
                );
            }
        }
    }

    #[test]
    fn test_refuse_syscall_off_list() {
        let (allowed, refused, left) = under(Thread::Vcpu { vfio: false }, || {
            // SAFETY: zero-length write to stderr from a valid pointer.
            let allowed = unsafe { libc::write(2, [].as_ptr(), 0) };
            // SAFETY: `socket` takes no pointer, it returns a descriptor or -1.
            let refused = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            (allowed, refused, errno())
        });
        assert_eq!(allowed, 0, "allowed write got refused");
        assert_eq!(refused, -1, "socket opened on a confined thread");
        assert_eq!(left, libc::ENOSYS, "socket failed for other reason");
    }

    #[test]
    fn test_vcpu_thread_ioctl_only_kvm_run() {
        // vCPU thread keeps `ioctl` for `KVM_RUN` only, `TIOCGWINSZ` on
        // the same syscall is refused by the argument condition. Both name
        // a closed descriptor, so `EBADF` shows the kernel ran the call.
        let (entering, terminal): (Answer, Answer) = under(Thread::Vcpu { vfio: false }, || {
            // SAFETY: -1 is not an open descriptor, the kernel fails the call
            // before reading the third argument.
            let entering = unsafe { libc::ioctl(-1, KVM_RUN as _, 0) };
            let entering = (entering as libc::c_long, errno());
            // SAFETY: same as above.
            let terminal = unsafe { libc::ioctl(-1, libc::TIOCGWINSZ as _, 0) };
            (entering, (terminal as libc::c_long, errno()))
        });
        assert_eq!(
            entering,
            (-1, libc::EBADF),
            "KVM_RUN did not reach the kernel"
        );
        assert_eq!(
            terminal,
            (-1, libc::ENOSYS),
            "TIOCGWINSZ was allowed on a vCPU thread"
        );
    }

    #[test]
    fn test_logger_writes_under_allowlist() {
        // The line logged under the vCPU allowlist is read back. It is
        // returned from the closure, since a drop inside would close the
        // socket pair with a call the list refuses.
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;

        use log::Log as _;

        use crate::logging::Logger;

        let (mut reading, writing) = UnixStream::pair().expect("socket pair");
        let file = std::fs::File::from(std::os::fd::OwnedFd::from(writing));
        let logger = Logger::new("test", log::LevelFilter::Debug, Some(file));
        let logger = under(Thread::Vcpu { vfio: false }, move || {
            logger.log(
                &log::Record::builder()
                    .args(format_args!("confined hello"))
                    .level(log::Level::Warn)
                    .target("seccomp")
                    .build(),
            );
            logger
        });
        drop(logger);
        let mut text = String::new();
        reading.read_to_string(&mut text).expect("read the line");
        assert!(text.starts_with("test: "), "line: {text}");
        assert!(text.ends_with(" seccomp: confined hello\n"), "line: {text}");
    }

    #[test]
    fn test_device_thread_refuses_kvm_run() {
        // `KVM_RUN` is refused on a device thread, `lseek` reaches the
        // kernel.
        let device = Thread::Device {
            user_net: false,
            fs: false,
        };
        let (entering, seeking): (Answer, Answer) = under(device, || {
            // SAFETY: -1 is not an open descriptor.
            let entering = unsafe { libc::ioctl(-1, KVM_RUN as _, 0) };
            let entering = (entering as libc::c_long, errno());
            // SAFETY: `lseek` on a closed descriptor touches no memory.
            let seeking = unsafe { libc::lseek(-1, 0, libc::SEEK_SET) };
            (entering, (seeking as libc::c_long, errno()))
        });
        assert_eq!(
            entering,
            (-1, libc::ENOSYS),
            "KVM_RUN was allowed on a device thread"
        );
        assert_eq!(seeking, (-1, libc::EBADF), "lseek did not reach the kernel");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_only_device_thread_sends_msi() {
        let send = || {
            // SAFETY: -1 is not an open descriptor, the kernel fails the call
            // before reading the third argument.
            let sending = unsafe { libc::ioctl(-1, KVM_SIGNAL_MSI as _, 0) };
            (sending as libc::c_long, errno())
        };
        let device = Thread::Device {
            user_net: false,
            fs: false,
        };
        let device: Answer = under(device, send);
        assert_eq!(
            device,
            (-1, libc::EBADF),
            "KVM_SIGNAL_MSI did not reach the kernel"
        );
        let vcpu: Answer = under(Thread::Vcpu { vfio: false }, send);
        assert_eq!(
            vcpu,
            (-1, libc::ENOSYS),
            "KVM_SIGNAL_MSI was allowed on a vCPU thread"
        );
    }

    #[test]
    fn test_device_thread_takes_user_net_and_fs_calls() {
        // `fs` adds `fsync` and `user_net` adds `bind`. Both name a closed
        // descriptor, so `EBADF` shows the kernel ran the call.
        let both = Thread::Device {
            user_net: true,
            fs: true,
        };
        let (flushing, binding): (Answer, Answer) = under(both, || {
            // SAFETY: `fsync` takes no pointer.
            let flushing = unsafe { libc::fsync(-1) };
            let flushing = (flushing as libc::c_long, errno());
            // SAFETY: -1 is not an open descriptor, the kernel fails the call
            // before reading the address.
            let binding = unsafe { libc::bind(-1, std::ptr::null(), 0) };
            (flushing, (binding as libc::c_long, errno()))
        });
        assert_eq!(
            flushing,
            (-1, libc::EBADF),
            "fsync did not reach the kernel"
        );
        assert_eq!(binding, (-1, libc::EBADF), "bind did not reach the kernel");
    }

    #[test]
    fn test_device_thread_fstat_and_splice() {
        // Device threads classify a log descriptor and splice to a pipe
        // without waiting; vCPU threads keep `write` alone and refuse both.
        let probing = || {
            // SAFETY: all-zero `stat` is valid output storage, -1 is closed.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `st` is valid output storage.
            let stat = unsafe { libc::fstat(-1, &mut st) };
            let stat = (stat as libc::c_long, errno());
            // SAFETY: -1 is not an open descriptor, and NULL offsets take no pointer.
            let spliced = unsafe {
                libc::splice(
                    -1,
                    std::ptr::null_mut(),
                    -1,
                    std::ptr::null_mut(),
                    1,
                    libc::SPLICE_F_NONBLOCK,
                )
            };
            (stat, (spliced as libc::c_long, errno()))
        };
        let device = Thread::Device {
            user_net: false,
            fs: false,
        };
        assert_eq!(
            under(device, probing),
            ((-1, libc::EBADF), (-1, libc::EBADF))
        );
        assert_eq!(
            under(Thread::Vcpu { vfio: false }, probing),
            ((-1, libc::ENOSYS), (-1, libc::ENOSYS))
        );
    }

    #[test]
    fn test_sigsys_report() {
        // Report names the thread and the syscall number. It is read from
        // a child process, since the handler ends the process which made
        // it.
        use crate::seccomp::report::tests::ended_in_a_child;

        // Allowlist is assembled here instead of in the child. Building one
        // allocates, which the child of a fork cannot do.
        let filter =
            Filter::new(Thread::Vcpu { vfio: false }, Refusal::Trap).expect("assemble allowlist");
        let ended = ended_in_a_child(|| {
            filter.confine().expect("install allowlist");
            // SAFETY: `socket` takes no pointer. Under `Refusal::Trap` the
            // kernel raises `SIGSYS` instead of returning.
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        });
        let said = &ended.said;
        let owed = format!("the vcpu thread was refused syscall {}", libc::SYS_socket);
        assert!(said.contains(&owed), "stderr was:\n{said}");
        assert_eq!(
            ended.code,
            Some(128 + libc::SIGSYS),
            "exit status is not 128 + SIGSYS"
        );
    }
}
