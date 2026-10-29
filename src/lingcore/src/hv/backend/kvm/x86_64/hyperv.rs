// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Hyper-V interface of KVM, the leaves a host supports.

use kvm_bindings::{CpuId, KVM_MAX_CPUID_ENTRIES, KVMIO, kvm_cpuid2};
use kvm_ioctls::Kvm;
use vmm_sys_util::ioctl::ioctl_with_mut_ptr;
use vmm_sys_util::ioctl_iowr_nr;

use crate::hv::arch::CpuidEntry;
use crate::hv::backend::kvm::x86_64::cpuid::from_kvm;
use crate::hv::{Error, Result};

// kvm-ioctls does not wrap this call.
ioctl_iowr_nr!(KVM_GET_SUPPORTED_HV_CPUID, KVMIO, 0xc1, kvm_cpuid2);

/// Returns the Hyper-V leaves this host supports, from
/// `KVM_GET_SUPPORTED_HV_CPUID` on `/dev/kvm`. A kernel taking the call
/// only on a vCPU is reported as `Unsupported`.
pub(in crate::hv::backend::kvm) fn supported_cpuid(kvm: &Kvm) -> Result<Vec<CpuidEntry>> {
    let mut cpuid = CpuId::new(KVM_MAX_CPUID_ENTRIES).map_err(|_| Error::Overfull {
        of: "CPUID entries",
    })?;
    // SAFETY: `cpuid` is a `kvm_cpuid2` with room for the `nent` entries it
    // names, and it is alive during the call.
    let got = unsafe {
        ioctl_with_mut_ptr(
            kvm,
            KVM_GET_SUPPORTED_HV_CPUID(),
            cpuid.as_mut_fam_struct_ptr(),
        )
    };
    if got < 0 {
        let errno = kvm_ioctls::Error::last().errno();
        // Kernel before `KVM_CAP_SYS_HYPERV_CPUID` does not know the call
        // on this descriptor.
        if errno == libc::ENOTTY || errno == libc::EINVAL {
            return Err(Error::Unsupported("KVM_GET_SUPPORTED_HV_CPUID"));
        }
        return Err(Error::Os {
            op: "KVM_GET_SUPPORTED_HV_CPUID",
            errno,
        });
    }
    Ok(cpuid.as_slice().iter().map(from_kvm).collect())
}

#[cfg(test)]
mod tests {
    use crate::hv::backend::kvm::x86_64::hyperv::*;

    #[test]
    fn test_supported_leaves_of_host() {
        let kvm = Kvm::new().expect("open /dev/kvm");
        let leaves = supported_cpuid(&kvm).expect("Hyper-V leaves of the host");

        // "Linux KVM Hv" in EBX, ECX and EDX of the first leaf.
        let first = &leaves[0];
        assert_eq!(first.function, 0x4000_0000);
        assert_eq!(first.ebx, 0x756e_694c);
        assert_eq!(first.ecx, 0x564b_2078);
        assert_eq!(first.edx, 0x7648_204d);
        assert!(
            leaves.iter().any(|leaf| leaf.function == 0x4000_0003),
            "leaf of the privileges is not reported"
        );
    }
}
