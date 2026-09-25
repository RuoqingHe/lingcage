// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Building blocks for VMMs running agentic workloads, which means many
//! short-lived guests cloned from a template to run untrusted code.
//!
//! `lingcore` is a library instead of a VMM. Each component is gated
//! behind a Cargo feature.

// bzImage on x86_64 and Image on aarch64 and riscv64, no other format is
// read.
#[cfg(all(
    feature = "boot",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )
))]
pub mod boot;
#[cfg(feature = "devices")]
pub mod console;
#[cfg(feature = "devices")]
pub mod devices;
#[cfg(feature = "hv")]
pub mod hv;
pub mod logging;
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod test_utils;
// Boot tables are of a PC or a device tree, and `KVM_IOEVENTFD` is a
// Linux interface.
#[cfg(all(
    feature = "machine",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )
))]
pub mod machine;
#[cfg(feature = "mem")]
pub mod mem;
// seccomp is Linux specific and syscall numbers are aarch64, x86_64 and
// riscv64 specific.
#[cfg(all(
    feature = "seccomp",
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )
))]
pub mod seccomp;
#[cfg(feature = "vcpu")]
pub mod vcpu;

/// Version of this crate as built by Cargo. A template records the
/// version which captured it, and is refused at registration by another
/// version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
