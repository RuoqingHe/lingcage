// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Firmware boot by the PVH protocol. The firmware is an ELF which names
//! its 32-bit entry in a note, and it reads the memory map and the RSDP
//! from the start info.

use std::io::{Read, Seek};

use linux_loader::loader::KernelLoader;
use linux_loader::loader::elf::start_info::{hvm_memmap_table_entry, hvm_start_info};
use linux_loader::loader::elf::{self, Elf, PvhBootCapability};
use vm_memory::{ByteValued, GuestAddress, ReadVolatile};

use crate::boot::bzimage::{E820_RAM, Error, LOAD_ADDRESS, Result, ram_ranges};
pub use crate::boot::mode::enter_protected_mode;
use crate::mem::GuestRam;

/// Guest address of `hvm_start_info`, which `rbx` of vCPU 0 points to on
/// entry.
pub(crate) const START_INFO: u64 = 0x6000;
/// Guest address of the memory map, which `memmap_paddr` points to.
const MEMMAP: u64 = 0x7000;

/// `XEN_HVM_START_MAGIC_VALUE`, the `magic` of `hvm_start_info`.
const START_MAGIC: u32 = 0x336e_c578;
/// The first `version` of `hvm_start_info` with a memory map.
const START_VERSION: u32 = 1;

const E820_RESERVED: u32 = 2;

/// Load the firmware in `image` into `ram` at the addresses its program
/// headers name. Returns the 32-bit entry its `XEN_ELFNOTE_PHYS32_ENTRY`
/// note names.
pub fn load_firmware<F>(ram: &GuestRam, image: &mut F) -> Result<u64>
where
    F: Read + Seek + ReadVolatile,
{
    let high = Some(GuestAddress(LOAD_ADDRESS));
    let loaded = Elf::load(ram.backing(), None, image, high).map_err(|err| match err {
        // The loader reports a segment it could not copy into guest RAM
        // this way.
        linux_loader::loader::Error::Elf(elf::Error::ReadKernelImage) => Error::FirmwareLoad,
        _ => Error::NotFirmware,
    })?;
    match loaded.pvh_boot_cap {
        PvhBootCapability::PvhEntryPresent(entry) => Ok(entry.0),
        _ => Err(Error::NotFirmware),
    }
}

/// Write `hvm_start_info` and the memory map. The map names `ram` as
/// usable, as an e820 map does, and each `(addr, size)` of `reserved` as
/// reserved. The firmware finds the RSDP at `rsdp`.
pub fn write_start_info(ram: &GuestRam, rsdp: u64, reserved: &[(u64, u64)]) -> Result<()> {
    let mut map = Vec::new();
    for (addr, size) in ram_ranges(ram) {
        map.push(hvm_memmap_table_entry {
            addr,
            size,
            type_: E820_RAM,
            ..Default::default()
        });
    }
    for &(addr, size) in reserved {
        map.push(hvm_memmap_table_entry {
            addr,
            size,
            type_: E820_RESERVED,
            ..Default::default()
        });
    }
    let info = hvm_start_info {
        magic: START_MAGIC,
        version: START_VERSION,
        rsdp_paddr: rsdp,
        memmap_paddr: MEMMAP,
        memmap_entries: map.len() as u32,
        ..Default::default()
    };

    let mut at = MEMMAP;
    for entry in &map {
        ram.write(at, entry.as_slice())
            .map_err(|_| Error::NoRoomForParams)?;
        at += size_of::<hvm_memmap_table_entry>() as u64;
    }
    ram.write(START_INFO, info.as_slice())
        .map_err(|_| Error::NoRoomForParams)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Cursor;

    use crate::boot::pvh::*;

    /// Name of a Xen note, with its terminator.
    const XEN: &[u8; 4] = b"Xen\0";
    /// Type of the note which carries the 32-bit entry.
    const PHYS32_ENTRY: u32 = 18;

    /// Returns a 64-bit ELF with `payload` in one loadable segment at `at`,
    /// and a note naming `entry` as the PVH entry if one is given.
    pub(crate) fn firmware(payload: &[u8], at: u64, entry: Option<u32>) -> Vec<u8> {
        const HEADER: usize = 64;
        const PROGRAM: usize = 56;
        const NOTE: usize = 12 + 4 + 4;
        let body = HEADER + 2 * PROGRAM;

        let mut image = vec![0u8; body + NOTE];
        image[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        // 64-bit, little endian, version 1.
        image[4..7].copy_from_slice(&[2, 1, 1]);
        // ET_EXEC for EM_X86_64.
        image[16..18].copy_from_slice(&2u16.to_le_bytes());
        image[18..20].copy_from_slice(&62u16.to_le_bytes());
        image[20..24].copy_from_slice(&1u32.to_le_bytes());
        image[24..32].copy_from_slice(&at.to_le_bytes());
        image[32..40].copy_from_slice(&(HEADER as u64).to_le_bytes());
        image[52..54].copy_from_slice(&(HEADER as u16).to_le_bytes());
        image[54..56].copy_from_slice(&(PROGRAM as u16).to_le_bytes());
        let segments: u16 = if entry.is_some() { 2 } else { 1 };
        image[56..58].copy_from_slice(&segments.to_le_bytes());

        // PT_LOAD, readable and executable, `payload` behind the note.
        let load = HEADER;
        let size = payload.len() as u64;
        image[load..load + 4].copy_from_slice(&1u32.to_le_bytes());
        image[load + 4..load + 8].copy_from_slice(&5u32.to_le_bytes());
        image[load + 8..load + 16].copy_from_slice(&((body + NOTE) as u64).to_le_bytes());
        image[load + 16..load + 24].copy_from_slice(&at.to_le_bytes());
        image[load + 24..load + 32].copy_from_slice(&at.to_le_bytes());
        image[load + 32..load + 40].copy_from_slice(&size.to_le_bytes());
        image[load + 40..load + 48].copy_from_slice(&size.to_le_bytes());

        if let Some(entry) = entry {
            // PT_NOTE naming one note, aligned to four bytes.
            let note = HEADER + PROGRAM;
            image[note..note + 4].copy_from_slice(&4u32.to_le_bytes());
            image[note + 8..note + 16].copy_from_slice(&(body as u64).to_le_bytes());
            image[note + 32..note + 40].copy_from_slice(&(NOTE as u64).to_le_bytes());
            image[note + 40..note + 48].copy_from_slice(&(NOTE as u64).to_le_bytes());
            image[note + 48..note + 56].copy_from_slice(&4u64.to_le_bytes());
            // Name size, descriptor size and type, then name and entry.
            image[body..body + 4].copy_from_slice(&(XEN.len() as u32).to_le_bytes());
            image[body + 4..body + 8].copy_from_slice(&4u32.to_le_bytes());
            image[body + 8..body + 12].copy_from_slice(&PHYS32_ENTRY.to_le_bytes());
            image[body + 12..body + 16].copy_from_slice(XEN);
            image[body + 16..body + 20].copy_from_slice(&entry.to_le_bytes());
        }
        image.extend_from_slice(payload);
        image
    }

    #[test]
    fn test_entry_read_from_note() {
        let ram = GuestRam::new(&[(0, 4 << 20)]).expect("host pages");
        // The entry of the ELF header is another address.
        let image = firmware(&[0xaa, 0xbb, 0xcc], LOAD_ADDRESS, Some(0x10_0002));
        let entry = load_firmware(&ram, &mut Cursor::new(image)).expect("load");
        assert_eq!(entry, 0x10_0002);

        let mut loaded = [0u8; 3];
        ram.read(LOAD_ADDRESS, &mut loaded).expect("read back");
        assert_eq!(loaded, [0xaa, 0xbb, 0xcc], "segment is not at its address");
    }

    #[test]
    fn test_reject_firmware_without_note() {
        let ram = GuestRam::new(&[(0, 4 << 20)]).expect("host pages");
        let image = firmware(&[0x90], LOAD_ADDRESS, None);
        assert!(matches!(
            load_firmware(&ram, &mut Cursor::new(image)),
            Err(Error::NotFirmware)
        ));
    }

    #[test]
    fn test_reject_image_not_elf() {
        let ram = GuestRam::new(&[(0, 4 << 20)]).expect("host pages");
        let image = vec![0x55u8; 4096];
        assert!(matches!(
            load_firmware(&ram, &mut Cursor::new(image)),
            Err(Error::NotFirmware)
        ));
    }

    #[test]
    fn test_reject_firmware_outside_of_ram() {
        let ram = GuestRam::new(&[(0, 4 << 20)]).expect("host pages");
        let image = firmware(&[0x90; 16], 8 << 20, Some(8 << 20));
        assert!(matches!(
            load_firmware(&ram, &mut Cursor::new(image)),
            Err(Error::FirmwareLoad)
        ));
    }

    #[test]
    fn test_start_info_names_map_and_rsdp() {
        let ram = GuestRam::new(&[(0, 4 << 20)]).expect("host pages");
        write_start_info(&ram, 0xe_0000, &[(0xe800_0000, 256 << 20)]).expect("start info");

        let mut info = hvm_start_info::default();
        ram.read(START_INFO, info.as_mut_slice())
            .expect("read back");
        assert_eq!(info.magic, START_MAGIC);
        assert_eq!(info.version, 1);
        assert_eq!(info.rsdp_paddr, 0xe_0000);
        assert_eq!(info.memmap_paddr, MEMMAP);
        // RAM below the firmware window, RAM above it, then the range
        // given as reserved.
        assert_eq!(info.memmap_entries, 3);

        let mut entries = [hvm_memmap_table_entry::default(); 3];
        for (index, entry) in entries.iter_mut().enumerate() {
            let at = MEMMAP + (index * size_of::<hvm_memmap_table_entry>()) as u64;
            ram.read(at, entry.as_mut_slice()).expect("read back");
        }
        assert_eq!((entries[0].addr, entries[0].type_), (0, E820_RAM));
        assert_eq!(entries[1].addr, LOAD_ADDRESS);
        assert_eq!(entries[1].size, (4 << 20) - LOAD_ADDRESS);
        assert_eq!(entries[2].addr, 0xe800_0000);
        assert_eq!(entries[2].size, 256 << 20);
        assert_eq!(entries[2].type_, E820_RESERVED);
    }
}
