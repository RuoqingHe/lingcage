// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Hyper-V interface of KVM, the leaves a host supports.
//! The MSRs of the synthetic interrupt controller are listed for a
//! capture, and the exit KVM leaves to userspace is answered.

use kvm_bindings::{
    CpuId, KVM_EXIT_HYPERV_HCALL, KVM_MAX_CPUID_ENTRIES, KVMIO, kvm_cpuid2, kvm_run,
};
use kvm_ioctls::Kvm;
use log::debug;
use vmm_sys_util::ioctl::ioctl_with_mut_ptr;
use vmm_sys_util::ioctl_iowr_nr;

use crate::hv::arch::CpuidEntry;
use crate::hv::backend::kvm::x86_64::cpuid::from_kvm;
use crate::hv::{Error, Result};

// kvm-ioctls does not wrap this call.
ioctl_iowr_nr!(KVM_GET_SUPPORTED_HV_CPUID, KVMIO, 0xc1, kvm_cpuid2);

/// First and last MSR of the synthetic interrupt controller besides its
/// version, `HV_X64_MSR_SCONTROL` and `HV_X64_MSR_EOM` in
/// `include/hyperv/hvgdk_mini.h`.
const SCONTROL: u32 = 0x4000_0080;
const SIEFP: u32 = 0x4000_0082;
const EOM: u32 = 0x4000_0084;

/// First and last MSR of the synthetic interrupt sources,
/// `HV_X64_MSR_SINT0` and `HV_X64_MSR_SINT15`.
const SINT0: u32 = 0x4000_0090;
const SINT15: u32 = 0x4000_009f;

/// First and last MSR of the synthetic timers,
/// `HV_X64_MSR_STIMER0_CONFIG` and `HV_X64_MSR_STIMER3_COUNT`.
const STIMER0_CONFIG: u32 = 0x4000_00b0;
const STIMER3_COUNT: u32 = 0x4000_00b7;

/// `HV_STATUS_INVALID_HYPERCALL_CODE`, the status of a hypercall the
/// hypervisor does not know.
const INVALID_HYPERCALL_CODE: u64 = 2;

/// Returns the MSRs of the synthetic interrupt controller and of its
/// timers. `KVM_GET_MSR_INDEX_LIST` only names one of each, so a capture
/// of a vCPU with the controller enabled reads the rest from here.
pub(in crate::hv::backend::kvm) fn synic_msrs() -> Vec<u32> {
    let mut msrs = vec![SCONTROL];
    msrs.extend(SIEFP..=EOM);
    msrs.extend(SINT0..=SINT15);
    msrs.extend(STIMER0_CONFIG..=STIMER3_COUNT);
    msrs
}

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

/// Answer the exit in `run`, left to userspace by KVM. Hypercall is
/// refused, since it posts to a host partition this machine does not
/// have. Other kinds tell of an MSR write KVM has taken already.
pub(in crate::hv::backend::kvm) fn answer(run: &mut kvm_run) {
    // SAFETY: the exit was `KVM_EXIT_HYPERV`, so `hyperv` is the union arm
    // filled in by KVM.
    let exit = unsafe { &mut run.__bindgen_anon_1.hyperv };
    if exit.type_ != KVM_EXIT_HYPERV_HCALL {
        return;
    }
    // SAFETY: the exit is of type `KVM_EXIT_HYPERV_HCALL`, so `hcall` is
    // the union arm filled in by KVM.
    let call = unsafe { &mut exit.u.hcall };
    // The guest picks the calls, so this stays at debug.
    debug!("Hyper-V hypercall {:#x} not offered, refused", call.input);
    call.result = INVALID_HYPERCALL_CODE;
}

#[cfg(test)]
mod tests {
    use kvm_bindings::{KVM_EXIT_HYPERV, KVM_EXIT_HYPERV_SYNIC};

    use crate::hv::backend::kvm::x86_64::hyperv::*;

    /// `HVCALL_POST_MESSAGE`, one of the two calls KVM leaves to userspace.
    const POST_MESSAGE: u64 = 0x5c;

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

    #[test]
    fn test_hypercall_answered_as_invalid() {
        let mut run = kvm_run {
            exit_reason: KVM_EXIT_HYPERV,
            ..Default::default()
        };
        run.__bindgen_anon_1.hyperv.type_ = KVM_EXIT_HYPERV_HCALL;
        run.__bindgen_anon_1.hyperv.u.hcall.input = POST_MESSAGE;
        // Bytes left by an earlier exit are not a status of this call.
        run.__bindgen_anon_1.hyperv.u.hcall.result = 0xdead;

        answer(&mut run);
        // SAFETY: the test wrote the `hcall` arm above.
        let result = unsafe { run.__bindgen_anon_1.hyperv.u.hcall.result };
        assert_eq!(result, INVALID_HYPERCALL_CODE);
    }

    #[test]
    fn test_synic_exit_left_as_is() {
        let mut run = kvm_run {
            exit_reason: KVM_EXIT_HYPERV,
            ..Default::default()
        };
        run.__bindgen_anon_1.hyperv.type_ = KVM_EXIT_HYPERV_SYNIC;
        run.__bindgen_anon_1.hyperv.u.synic.control = 1;

        answer(&mut run);
        // SAFETY: the test wrote the `synic` arm above.
        let control = unsafe { run.__bindgen_anon_1.hyperv.u.synic.control };
        assert_eq!(control, 1, "a write of the SynIC control was changed");
    }

    #[test]
    fn test_synic_msrs_cover_sources_and_timers() {
        let msrs = synic_msrs();
        // Control, three of event flags, message page and end of message,
        // sixteen sources, and a configuration and a count of four timers.
        assert_eq!(msrs.len(), 1 + 3 + 16 + 8);
        assert!(!msrs.contains(&0x4000_0081), "version is read-only");
        assert!(msrs.contains(&SINT15));
        assert!(msrs.contains(&STIMER3_COUNT));
    }
}
