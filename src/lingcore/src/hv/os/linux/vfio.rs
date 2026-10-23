// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Hypervisor tracking of Linux VFIO groups and their DMA coherency.

/// Owned hypervisor handle for device assignment. The backend and VFIO
/// integration share it without exposing a dependency's descriptor type in
/// the public `Vm` interface.
pub struct Vfio(pub(crate) vfio_ioctls::VfioDeviceFd);
