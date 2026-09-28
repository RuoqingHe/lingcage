// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Direct boot of a kernel or firmware loaded into guest RAM. x86_64
//! uses bzImage or an ELF firmware entered by the PVH protocol, while
//! aarch64 and riscv64 use Image.

#[cfg(target_arch = "x86_64")]
pub(crate) mod bzimage;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(crate) mod image;
#[cfg(target_arch = "x86_64")]
mod mode;
#[cfg(target_arch = "x86_64")]
pub(crate) mod pvh;

#[cfg(target_arch = "x86_64")]
pub use crate::boot::bzimage::*;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub use crate::boot::image::*;
#[cfg(target_arch = "x86_64")]
pub use crate::boot::pvh::*;
