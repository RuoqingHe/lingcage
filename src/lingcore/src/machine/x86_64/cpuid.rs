// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! CPUID leaves of one vCPU.
//!
//! Leaves returned by `Hypervisor::supported_cpuid` are the ones of the
//! host, APIC ID fields included. Guest kernel compares the ID in CPUID
//! with the one reported by its local APIC and logs `APIC ID mismatch`
//! as a firmware bug, so the fields are set to the vCPU index.

use crate::hv::arch::CpuidEntry;
use crate::machine::{Error, Result};

/// CPUID leaf reporting physical and linear address sizes.
const ADDRESS_SIZES: u32 = 0x8000_0008;

/// Report at most `limit` bits of physical address in `leaves`, and
/// return the width reported. GuestPhysAddrSize, when given, may be
/// narrower than PhysAddrSize.
pub(in crate::machine::x86_64) fn limit_phys_bits(
    leaves: &mut [CpuidEntry],
    limit: u8,
) -> Result<u8> {
    if !(32..=52).contains(&limit) {
        return Err(Error::PhysicalAddressWidth("expected 32 to 52 bits"));
    }
    let width = leaves
        .iter_mut()
        .find(|leaf| leaf.function == ADDRESS_SIZES)
        .ok_or(Error::PhysicalAddressWidth(
            "backend does not report its address width",
        ))?;
    let physical = width.eax as u8;
    let guest = (width.eax >> 16) as u8;
    let supported = if guest == 0 {
        physical
    } else {
        physical.min(guest)
    };
    if !(32..=52).contains(&supported) {
        return Err(Error::PhysicalAddressWidth("invalid backend address width"));
    }
    let bits = supported.min(limit);
    // Preserve linear-address width and reserved fields.
    width.eax = (width.eax & !0x00ff_00ff) | u32::from(bits) | (u32::from(bits) << 16);
    Ok(bits)
}

/// Leaf 1, EBX bits 31:24 hold the initial APIC ID.
const FEATURES: u32 = 0x1;

/// Leaf 0xB, extended topology, EDX holds the x2APIC ID.
const TOPOLOGY: u32 = 0xb;

/// Leaf 0x1F, V2 extended topology, read before leaf 0xB when present,
/// EDX holds the x2APIC ID.
const TOPOLOGY_V2: u32 = 0x1f;

/// Leaf 0x8000001E, AMD extended APIC ID in EAX.
const AMD_IDENTITY: u32 = 0x8000_001e;

/// Bit offset of the 8-bit initial APIC ID in leaf 1 EBX.
const INITIAL_APIC_ID: u32 = 24;

/// Leaf 1 ECX bit 31, the hypervisor present bit. `supported_cpuid`
/// leaves it clear since KVM counts it as emulated, and guest kernel
/// only probes the hypervisor leaves at 0x4000_0000 with it set.
const HYPERVISOR_PRESENT: u32 = 1 << 31;

/// First leaf of the interface of a hypervisor, KVM answers it with its
/// own signature.
const HYPERVISOR: u32 = 0x4000_0000;

/// Last leaf the interface of a hypervisor may take.
const HYPERVISOR_LAST: u32 = 0x4000_00ff;

/// Last leaf of the Hyper-V interface offered to a guest. The leaves KVM
/// reports from 0x4000_0080 on describe a debugger, and none is offered.
const HYPERV_LAST: u32 = 0x4000_000a;

/// `HYPERV_CPUID_FEATURES`, MSRs a guest may access in EAX, hypercalls
/// it may issue in EBX and features in EDX.
const HYPERV_FEATURES: u32 = 0x4000_0003;

/// Leaf of the recommendations, EAX names the features a guest is
/// recommended to use.
const HYPERV_RECOMMENDATIONS: u32 = 0x4000_0004;

/// Leaf of nested virtualization features, clear since enlightened VMCS
/// is not recommended.
const HYPERV_NESTED: u32 = 0x4000_000a;

// Bits of the two leaves by their names in `include/hyperv/hvgdk_mini.h`.
const HV_MSR_VP_RUNTIME_AVAILABLE: u32 = 1 << 0;
const HV_MSR_TIME_REF_COUNT_AVAILABLE: u32 = 1 << 1;
const HV_MSR_SYNIC_AVAILABLE: u32 = 1 << 2;
const HV_MSR_SYNTIMER_AVAILABLE: u32 = 1 << 3;
const HV_MSR_APIC_ACCESS_AVAILABLE: u32 = 1 << 4;
const HV_MSR_HYPERCALL_AVAILABLE: u32 = 1 << 5;
const HV_MSR_VP_INDEX_AVAILABLE: u32 = 1 << 6;
const HV_MSR_REFERENCE_TSC_AVAILABLE: u32 = 1 << 9;
const HV_X64_HYPERCALL_XMM_INPUT_AVAILABLE: u32 = 1 << 4;
const HV_FEATURE_EXT_GVA_RANGES_FLUSH: u32 = 1 << 14;
const HV_X64_REMOTE_TLB_FLUSH_RECOMMENDED: u32 = 1 << 2;
const HV_X64_APIC_ACCESS_RECOMMENDED: u32 = 1 << 3;
const HV_X64_RELAXED_TIMING_RECOMMENDED: u32 = 1 << 5;
const HV_DEPRECATING_AEOI_RECOMMENDED: u32 = 1 << 9;
const HV_X64_CLUSTER_IPI_RECOMMENDED: u32 = 1 << 10;

/// MSRs offered to a guest, EAX of `HYPERV_CPUID_FEATURES`. KVM serves
/// each of them by itself. The reset and crash MSRs end in an exit this
/// machine does not handle, so they are left out.
const OFFERED_MSRS: u32 = HV_MSR_VP_RUNTIME_AVAILABLE
    | HV_MSR_TIME_REF_COUNT_AVAILABLE
    | HV_MSR_SYNIC_AVAILABLE
    | HV_MSR_SYNTIMER_AVAILABLE
    | HV_MSR_APIC_ACCESS_AVAILABLE
    | HV_MSR_HYPERCALL_AVAILABLE
    | HV_MSR_VP_INDEX_AVAILABLE
    | HV_MSR_REFERENCE_TSC_AVAILABLE;

/// Features offered to a guest, EDX of `HYPERV_CPUID_FEATURES`.
const OFFERED_FEATURES: u32 =
    HV_X64_HYPERCALL_XMM_INPUT_AVAILABLE | HV_FEATURE_EXT_GVA_RANGES_FLUSH;

/// Recommendations given to a guest, EAX of `HYPERV_RECOMMENDATIONS`.
const RECOMMENDED: u32 = HV_X64_REMOTE_TLB_FLUSH_RECOMMENDED
    | HV_X64_APIC_ACCESS_RECOMMENDED
    | HV_X64_RELAXED_TIMING_RECOMMENDED
    | HV_DEPRECATING_AEOI_RECOMMENDED
    | HV_X64_CLUSTER_IPI_RECOMMENDED;

/// Returns leaves of `host` with the APIC ID fields set to `index`, the
/// low byte in leaf 1 and the full value in leaves 0xB, 0x1F and
/// 0x8000001E, and with `HYPERVISOR_PRESENT` set in leaf 1 ECX. Other
/// fields and leaves are unchanged.
pub fn for_vcpu(host: &[CpuidEntry], index: u16) -> Vec<CpuidEntry> {
    let id = u32::from(index);
    host.iter()
        .copied()
        .map(|mut leaf| {
            match leaf.function {
                FEATURES => {
                    leaf.ebx = (leaf.ebx & 0x00ff_ffff) | ((id & 0xff) << INITIAL_APIC_ID);
                    leaf.ecx |= HYPERVISOR_PRESENT;
                }
                TOPOLOGY | TOPOLOGY_V2 => leaf.edx = id,
                AMD_IDENTITY => leaf.eax = id,
                _ => {}
            }
            leaf
        })
        .collect()
}

/// Returns `leaves` of a vCPU with a subset of the Hyper-V leaves `host`
/// reports in place of KVM leaves, so a Linux guest loses `kvm-clock`
/// and other KVM features.
pub fn with_hyperv(leaves: Vec<CpuidEntry>, host: &[CpuidEntry]) -> Vec<CpuidEntry> {
    let mut leaves: Vec<CpuidEntry> = leaves
        .into_iter()
        .filter(|leaf| !(HYPERVISOR..=HYPERVISOR_LAST).contains(&leaf.function))
        .collect();
    for leaf in host {
        if !(HYPERVISOR..=HYPERV_LAST).contains(&leaf.function) {
            continue;
        }
        let mut leaf = *leaf;
        match leaf.function {
            // EAX is the last leaf of the interface.
            HYPERVISOR => leaf.eax = leaf.eax.min(HYPERV_LAST),
            HYPERV_FEATURES => {
                leaf.eax &= OFFERED_MSRS;
                // No hypercall is offered. Posting a message or signalling an
                // event needs a host partition, and this machine has none.
                leaf.ebx = 0;
                leaf.edx &= OFFERED_FEATURES;
            }
            HYPERV_RECOMMENDATIONS => leaf.eax &= RECOMMENDED,
            HYPERV_NESTED => {
                leaf.eax = 0;
                leaf.ebx = 0;
                leaf.ecx = 0;
                leaf.edx = 0;
            }
            _ => {}
        }
        leaves.push(leaf);
    }
    leaves
}

#[cfg(test)]
mod tests {
    use crate::machine::x86_64::cpuid::*;

    #[test]
    fn test_hyperv_leaves_offer_filtered_subset() {
        // Offer only the filtered subset, with the nested leaf clear.
        const KVM_FEATURE: u32 = 0x4000_0001;
        const DEBUGGER: u32 = 0x4000_0080;
        let full = |function| CpuidEntry {
            function,
            eax: u32::MAX,
            ebx: u32::MAX,
            ecx: u32::MAX,
            edx: u32::MAX,
            ..Default::default()
        };
        let leaves = with_hyperv(
            vec![full(KVM_FEATURE)],
            &[
                full(HYPERVISOR),
                full(HYPERV_FEATURES),
                full(HYPERV_RECOMMENDATIONS),
                full(HYPERV_NESTED),
                full(DEBUGGER),
            ],
        );
        let at = |function| {
            leaves
                .iter()
                .find(|leaf| leaf.function == function)
                .copied()
        };
        assert_eq!(at(HYPERVISOR).unwrap().eax, HYPERV_LAST);
        assert_eq!(at(KVM_FEATURE), None, "KVM leaf is replaced");
        assert_eq!(at(DEBUGGER), None);
        let features = at(HYPERV_FEATURES).unwrap();
        assert_eq!(features.eax, OFFERED_MSRS);
        assert_eq!(features.ebx, 0, "no hypercall is offered");
        assert_eq!(features.edx, OFFERED_FEATURES);
        assert_eq!(at(HYPERV_RECOMMENDATIONS).unwrap().eax, RECOMMENDED);
        let nested = at(HYPERV_NESTED).unwrap();
        assert_eq!(
            (nested.eax, nested.ebx, nested.ecx, nested.edx),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn test_physical_limit_preserves_linear_width() {
        // Limit physical widths without changing linear or reserved bits.
        for native in [36, 40, 46, 52] {
            for limit in [36, 40, 52] {
                let mut leaves = vec![CpuidEntry {
                    function: ADDRESS_SIZES,
                    eax: 0xa500_3900 | u32::from(native),
                    ..Default::default()
                }];
                let expected = limit.min(native);
                assert_eq!(limit_phys_bits(&mut leaves, limit).unwrap(), expected);
                assert_eq!(leaves[0].eax & 0xff00_ff00, 0xa500_3900);
                assert_eq!(leaves[0].eax as u8, expected);
                assert_eq!((leaves[0].eax >> 16) as u8, expected);
            }
        }
        let mut leaves = vec![CpuidEntry {
            function: ADDRESS_SIZES,
            eax: 0x0028_3930,
            ..Default::default()
        }];
        assert_eq!(limit_phys_bits(&mut leaves, 52).unwrap(), 40);
        assert!(limit_phys_bits(&mut leaves, 31).is_err());
        assert!(limit_phys_bits(&mut leaves, 53).is_err());
        assert!(limit_phys_bits(&mut [], 52).is_err());
    }

    /// Host leaves carrying APIC ID 3, fixed so that the test does not
    /// depend on the machine it runs on.
    fn host() -> Vec<CpuidEntry> {
        vec![
            CpuidEntry {
                function: FEATURES,
                ebx: 0x0308_0800,
                ecx: 0x76f8_3203,
                edx: 0x078b_fbff,
                ..Default::default()
            },
            CpuidEntry {
                function: TOPOLOGY,
                index: Some(0),
                edx: 3,
                ..Default::default()
            },
            CpuidEntry {
                function: AMD_IDENTITY,
                eax: 3,
                ..Default::default()
            },
            CpuidEntry {
                function: ADDRESS_SIZES,
                eax: 0x0000_3030,
                ..Default::default()
            },
        ]
    }

    #[test]
    fn test_apic_id_set_per_vcpu() {
        let leaves = for_vcpu(&host(), 1);

        let features = leaves
            .iter()
            .find(|l| l.function == FEATURES)
            .expect("leaf");
        assert_eq!(
            features.ebx >> INITIAL_APIC_ID,
            1,
            "leaf 1 EBX still carries APIC ID of the host"
        );
        // Bits 23:0 of EBX stay as the host.
        assert_eq!(features.ebx & 0x00ff_ffff, 0x0008_0800);
        assert_eq!(
            features.ecx,
            0x76f8_3203 | HYPERVISOR_PRESENT,
            "feature bit moved or hypervisor bit is clear"
        );
        assert_eq!({ features.edx }, 0x078b_fbff, "feature bit moved");

        let topology = leaves
            .iter()
            .find(|l| l.function == TOPOLOGY)
            .expect("leaf");
        assert_eq!({ topology.edx }, 1, "leaf 0xB EDX carries ID of the host");

        let amd = leaves
            .iter()
            .find(|l| l.function == AMD_IDENTITY)
            .expect("leaf");
        assert_eq!({ amd.eax }, 1);

        assert_eq!(leaves.len(), 4);
        let other = leaves
            .iter()
            .find(|l| l.function == ADDRESS_SIZES)
            .expect("leaf");
        assert_eq!({ other.eax }, 0x0000_3030, "unrelated leaf changed");
    }

    #[test]
    fn test_hypervisor_present_bit() {
        let leaves = for_vcpu(&host(), 0);
        let features = leaves
            .iter()
            .find(|l| l.function == FEATURES)
            .expect("leaf");

        assert_eq!(
            features.ecx & HYPERVISOR_PRESENT,
            HYPERVISOR_PRESENT,
            "hypervisor bit is clear"
        );
        // Other ECX bits stay as the host.
        assert_eq!(
            features.ecx & !HYPERVISOR_PRESENT,
            0x76f8_3203,
            "host feature bit cleared"
        );
    }

    #[test]
    fn test_no_leaf_added() {
        // Leaf 0x8000001E is from AMD, a host without it must not gain
        // one.
        let short: Vec<CpuidEntry> = host()
            .into_iter()
            .filter(|leaf| leaf.function != AMD_IDENTITY)
            .collect();

        let leaves = for_vcpu(&short, 2);
        assert_eq!(leaves.len(), short.len(), "leaf count changed");
        assert!(
            !leaves.iter().any(|leaf| leaf.function == AMD_IDENTITY),
            "leaf 0x8000001E was added"
        );
        for leaf in &leaves {
            match leaf.function {
                FEATURES => assert_eq!(leaf.ebx >> INITIAL_APIC_ID, 2),
                TOPOLOGY | TOPOLOGY_V2 => assert_eq!({ leaf.edx }, 2),
                _ => {}
            }
        }
    }

    /// Hyper-V leaves as a host with a 6.8 kernel reports them, fixed so
    /// that the test does not depend on the machine it runs on.
    fn hyperv_host() -> Vec<CpuidEntry> {
        let leaf = |function, eax, ebx, ecx, edx| CpuidEntry {
            function,
            index: None,
            eax,
            ebx,
            ecx,
            edx,
        };
        vec![
            // "Linux KVM Hv" in EBX, ECX and EDX.
            leaf(
                HYPERVISOR,
                0x4000_0082,
                0x756e_694c,
                0x564b_2078,
                0x7648_204d,
            ),
            leaf(0x4000_0001, 0x3123_7648, 0, 0, 0),
            leaf(HYPERV_FEATURES, 0x0000_aaff, 0x0010_0830, 0, 0x0008_4d12),
            leaf(HYPERV_RECOMMENDATIONS, 0x0004_0e2c, 0x0000_0fff, 0, 0),
            leaf(0x4000_0005, 0x0000_1000, 0x0000_0040, 0, 0),
            leaf(HYPERV_LAST, 0x000a_0000, 1, 0, 0),
            leaf(0x4000_0080, 0, 0x756e_694c, 0x564b_2078, 0x7648_204d),
            leaf(0x4000_0082, 2, 0, 0, 0),
        ]
    }

    #[test]
    fn test_hyperv_leaves_replace_kvm_ones() {
        // KVM answers `HYPERVISOR` with "KVMKVMKVM", and its features follow.
        let mut host = host();
        host.push(CpuidEntry {
            function: HYPERVISOR,
            eax: 0x4000_0001,
            ebx: 0x4b4d_564b,
            ..Default::default()
        });
        host.push(CpuidEntry {
            function: 0x4000_0001,
            eax: 0x0100_7afb,
            ..Default::default()
        });
        let leaves = with_hyperv(for_vcpu(&host, 0), &hyperv_host());

        let first: Vec<&CpuidEntry> = leaves
            .iter()
            .filter(|leaf| leaf.function == HYPERVISOR)
            .collect();
        assert_eq!(first.len(), 1, "two hypervisors answer the first leaf");
        assert_eq!({ first[0].ebx }, 0x756e_694c, "signature is not of Hyper-V");
        assert_eq!({ first[0].eax }, HYPERV_LAST, "leaf past the last is named");
        assert!(
            leaves.iter().all(|leaf| leaf.function != 0x4000_0080),
            "leaf of the debugger is offered"
        );
        // Leaves outside of the interface stay as `for_vcpu` returned them.
        assert!(leaves.iter().any(|leaf| leaf.function == FEATURES));
        assert!(leaves.iter().any(|leaf| leaf.function == 0x8000_0008));
    }

    #[test]
    fn test_hyperv_bits_held_by_host_and_list() {
        let leaves = with_hyperv(Vec::new(), &hyperv_host());
        let features = leaves
            .iter()
            .find(|leaf| leaf.function == HYPERV_FEATURES)
            .expect("leaf");
        // The host has each MSR offered, so no bit of the list is dropped.
        assert_eq!({ features.eax }, OFFERED_MSRS);
        assert_eq!({ features.ebx }, 0, "a hypercall is offered");
        assert_eq!({ features.edx }, OFFERED_FEATURES);
        let info = leaves
            .iter()
            .find(|leaf| leaf.function == HYPERV_RECOMMENDATIONS)
            .expect("leaf");
        assert_eq!({ info.eax }, RECOMMENDED);
        // Spinlock retries in EBX are not a bit list, they stay.
        assert_eq!({ info.ebx }, 0x0000_0fff);
    }

    #[test]
    fn test_hyperv_bit_missing_on_host_dropped() {
        // A host without the hypercall to flush the TLB of other vCPUs.
        let mut host = hyperv_host();
        for leaf in host.iter_mut() {
            if leaf.function == HYPERV_RECOMMENDATIONS {
                leaf.eax &= !HV_X64_REMOTE_TLB_FLUSH_RECOMMENDED;
            }
        }
        let leaves = with_hyperv(Vec::new(), &host);
        let info = leaves
            .iter()
            .find(|leaf| leaf.function == HYPERV_RECOMMENDATIONS)
            .expect("leaf");
        assert_eq!(
            info.eax & HV_X64_REMOTE_TLB_FLUSH_RECOMMENDED,
            0,
            "guest is recommended a hypercall the host refuses"
        );
        assert_eq!(
            { info.eax },
            RECOMMENDED & !HV_X64_REMOTE_TLB_FLUSH_RECOMMENDED
        );
    }

    #[test]
    fn test_vcpu_zero_reads_zero() {
        let leaves = for_vcpu(&host(), 0);
        for leaf in &leaves {
            match leaf.function {
                FEATURES => assert_eq!(leaf.ebx >> INITIAL_APIC_ID, 0),
                TOPOLOGY => assert_eq!({ leaf.edx }, 0),
                AMD_IDENTITY => assert_eq!({ leaf.eax }, 0),
                _ => {}
            }
        }
    }
}
