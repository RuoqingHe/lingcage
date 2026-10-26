// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! ACPI tables of an x86_64 guest. The RSDP, an XSDT listing the FADT,
//! the MADT and the MCFG of a PCI bus, and a DSDT naming the VM
//! generation ID, the GED, the console, the PCI bus and virtio register
//! blocks with their lines.

use acpi_tables::fadt::{FADTBuilder, Flags};
use acpi_tables::gas::{AccessSize, AddressSpace, GAS};
use acpi_tables::madt::{
    EnabledStatus, IoApic, LocalInterruptController, MADT, ProcessorLocalApic,
};
use acpi_tables::mcfg::MCFG;
use acpi_tables::rsdp::Rsdp;
use acpi_tables::sdt::Sdt;
use acpi_tables::xsdt::XSDT;
use acpi_tables::{Aml, aml};

use crate::devices::{cmos, shutdown};
use crate::machine::{Error, Result};
use crate::mem::GuestRam;

/// Address of the RSDP, start of the window scanned by
/// `acpi_find_root_pointer` (`ACPI_HI_RSDP_WINDOW_BASE` in
/// `include/acpi/acconfig.h`).
pub const POINTER_AT: u64 = 0x000e_0000;

/// Start of the tables, above the kilobyte of MP table at 0x9fc00.
const TABLES_AT: u64 = 0x000a_0000;

/// Alignment of address of each table.
const ALIGN: u64 = 8;

/// Address of the VM generation ID, `vmgenid::ROOM` bytes below the RSDP.
/// Table area ends here.
pub const GENID_AT: u64 = POINTER_AT - crate::machine::vmgenid::ROOM;

/// Length of `DESCRIPTION_HEADER` in bytes (ACPI 6.5, section 5.2.6).
const HEADER: u32 = 36;

/// `OEMID` field of each table header.
const OEM_ID: [u8; 6] = *b"LINGCG";

/// `OEM Revision` field of each table header.
const OEM_REVISION: u32 = 1;

/// `Local Interrupt Controller Address` field of the MADT.
const LOCAL_APIC: u32 = 0xfee0_0000;

/// `I/O APIC Address` field of I/O APIC structure of the MADT.
const IO_APIC: u32 = 0xfec0_0000;

/// `I/O APIC ID` field of I/O APIC structure of the MADT.
const IO_APIC_ID: u8 = 0;

/// `_HID` of the VM generation ID device, the first id listed by
/// `vmgenid_acpi_ids` (`drivers/virt/vmgenid.c`).
const GENID_HARDWARE: aml::AmlStr = "VMGENCTR";

/// `_CID` of the same device, `vmgenid_acpi_ids` has it as
/// `VM_GEN_COUNTER`.
const GENID_COMPATIBLE: aml::AmlStr = "VM_Gen_Counter";

/// `_HID` of the Generic Event Device, the id matched by
/// `drivers/acpi/evged.c`.
const EVENTS_HARDWARE: aml::AmlStr = "ACPI0013";

/// `Notify` value 0x80, the first device specific one. Handler of the
/// driver is installed for `ACPI_DEVICE_NOTIFY`, the range from 0x80 up.
const CHANGED: aml::Usize = 0x80;

/// Namespace path of the VM generation ID device.
const GENID_PATH: &str = "\\_SB_.VGEN";

/// `_HID` of a virtio-mmio device, the id listed by
/// `virtio_mmio_acpi_match`.
const VIRTIO_HARDWARE: aml::AmlStr = "LNRO0005";

/// `_HID` of a 16550 compatible serial port, the id listed by `8250_pnp`.
const CONSOLE_HARDWARE: &str = "PNP0501";

/// `_HID` of a PCI Express host bridge, and `_CID` of a PCI one.
const PCI_HARDWARE: &str = "PNP0A08";
const PCI_COMPATIBLE: &str = "PNP0A03";

/// `_HID` of motherboard resources, ranges no driver may hand out.
const BOARD_HARDWARE: &str = "PNP0C02";

/// Bytes of the ECAM window taken by one bus.
const ECAM_PER_BUS: u64 = 1 << 20;

/// Path of the sleep state package, read by `acpi_get_sleep_type_data`.
const SOFT_OFF_PATH: &str = "\\_S5_";

/// `IAPC_BOOT_ARCH` bit of no VGA, which is not on the bus (ACPI 6.5,
/// table 5.10). Bit 1, the 8042, stays clear, the command port is placed
/// but a keyboard controller is not.
const NO_VGA: u16 = 1 << 2;

/// `IAPC_BOOT_ARCH` bit of no CMOS RTC, set unless the clock is on the
/// bus.
const NO_CMOS_RTC: u16 = 1 << 5;

/// One device named by the DSDT, with resources carried by its `_CRS`.
///
/// The i8042 is not among them, since a `PNP0303` entry would make the
/// kernel probe keyboard through the data port not placed on the bus.
pub struct Named {
    /// Port base or MMIO address.
    pub at: u64,
    /// Length in ports or bytes.
    pub room: u64,
    /// Interrupt line, `None` for a device without one.
    pub line: Option<u8>,
}

/// PCI bus of a guest.
pub struct Pci {
    /// 64-bit memory aperture for assigned devices.
    pub high: Option<(u64, u64)>,
    /// I/O port aperture for assigned devices.
    pub io: Option<(u16, u16)>,
    /// ECAM window of the bus.
    pub ecam: Named,
    /// Memory window of the bus holding each BAR placed by a guest.
    pub window: Named,
    /// Configuration ports of the bus.
    pub ports: Named,
}

/// Processors listed by the MADT and devices named by the DSDT.
pub struct Parts {
    /// Number of vCPUs, one `Processor Local APIC` structure for each.
    pub vcpus: u16,
    /// Address of the VM generation ID, `\_SB_.VGEN`.
    pub genid: u64,
    /// Interrupt line of the GED, `\_SB_.GED_`.
    pub events: u8,
    /// Port of the shutdown device, named as sleep control and sleep
    /// status register.
    pub sleep: u16,
    /// Set if the CMOS clock is on the bus.
    pub rtc: bool,
    /// Port base of the PM timer, `None` if it is not on the bus.
    pub timer: Option<u16>,
    /// Port the reset register writes to.
    pub reset_port: u16,
    /// Value carried by the reset register.
    pub reset_value: u8,
    /// Serial console, `\_SB_.COM1`.
    pub console: Named,
    /// Virtio register blocks, `\_SB_.V000` onward in slot order.
    pub virtio: Vec<Named>,
    /// PCI bus, `\_SB_.PCI0` and the MCFG table. `None` names no bus.
    pub pci: Option<Pci>,
}

/// Write cursor over the table area, from `TABLES_AT` up to `GENID_AT`.
struct Laying<'a> {
    ram: &'a GuestRam,
    next: u64,
}

impl Laying<'_> {
    /// Write `table` at the cursor and return its address. Table reaching
    /// `GENID_AT` is reported as `Error::NoRoomForTables`.
    fn lay(&mut self, table: &[u8]) -> Result<u64> {
        let at = self.next;
        let past = at + table.len() as u64;
        if past > GENID_AT {
            return Err(Error::NoRoomForTables);
        }
        self.ram.write(at, table)?;
        self.next = past.next_multiple_of(ALIGN);
        Ok(at)
    }
}

/// Write the tables for `parts` into `ram`, the DSDT, the FADT naming
/// it, the MADT, the MCFG if a PCI bus is named, the XSDT listing them,
/// and the RSDP at `POINTER_AT`. Each table is written before the one
/// carrying its address.
pub fn lay(ram: &GuestRam, parts: &Parts) -> Result<()> {
    let mut laying = Laying {
        ram,
        next: TABLES_AT,
    };
    let namespace = lay_namespace(&mut laying, parts)?;
    let machine = lay_machine(&mut laying, namespace, parts)?;
    let processors = lay_processors(&mut laying, parts.vcpus)?;

    let mut list = XSDT::new(OEM_ID, *b"LINGXSDT", OEM_REVISION);
    list.add_entry(machine);
    list.add_entry(processors);
    if let Some(pci) = &parts.pci {
        list.add_entry(lay_ecam(&mut laying, &pci.ecam)?);
    }
    let mut bytes = Vec::new();
    list.to_aml_bytes(&mut bytes);
    let list_at = laying.lay(&bytes)?;

    let mut pointer = Vec::new();
    Rsdp::new(OEM_ID, list_at).to_aml_bytes(&mut pointer);
    ram.write(POINTER_AT, &pointer)?;
    Ok(())
}

/// Write the DSDT, a `Device` for the VM generation ID, the GED, the
/// console and one per virtio block.
fn lay_namespace(laying: &mut Laying, parts: &Parts) -> Result<u64> {
    let (genid, line) = (parts.genid, parts.events);
    let low = genid as u32;
    let high = (genid >> 32) as u32;
    let hardware = aml::Name::new(aml::Path::new("_HID"), &GENID_HARDWARE);
    let compatible = aml::Name::new(aml::Path::new("_CID"), &GENID_COMPATIBLE);
    let address = aml::Name::new(
        aml::Path::new("ADDR"),
        &aml::Package::new(vec![&low, &high]),
    );
    let identifier = aml::Device::new(
        aml::Path::new(GENID_PATH),
        vec![&hardware, &compatible, &address],
    );

    // Kernel runs `_EVT` with the GSI as argument on each interrupt
    // (`acpi_ged_irq_handler` in `drivers/acpi/evged.c`). On a match the
    // method notifies `\_SB_.VGEN`.
    let kind = aml::Name::new(aml::Path::new("_HID"), &EVENTS_HARDWARE);
    let raised = aml::Interrupt::new(true, true, false, false, u32::from(line));
    let resources = aml::Name::new(
        aml::Path::new("_CRS"),
        &aml::ResourceTemplate::new(vec![&raised]),
    );
    let asked = aml::Equal::new(&aml::Arg(0), &line);
    let named = aml::Path::new(GENID_PATH);
    let told = aml::Notify::new(&named, &CHANGED);
    let when = aml::If::new(&asked, vec![&told]);
    let handler = aml::Method::new(aml::Path::new("_EVT"), 1, true, vec![&when]);
    let events = aml::Device::new(
        aml::Path::new("\\_SB_.GED_"),
        vec![&kind, &resources, &handler],
    );

    // `\_S5` names the `SLP_TYP` which the sleep control register takes
    // for soft off. A kernel which can not read one registers no power-off
    // method.
    let state = shutdown::SOFT_OFF;
    let off = aml::Name::new(
        aml::Path::new(SOFT_OFF_PATH),
        &aml::Package::new(vec![&state, &state]),
    );

    let mut namespace = Vec::new();
    off.to_aml_bytes(&mut namespace);
    identifier.to_aml_bytes(&mut namespace);
    events.to_aml_bytes(&mut namespace);
    name_console(&mut namespace, &parts.console);
    if let Some(pci) = &parts.pci {
        name_pci(&mut namespace, pci);
    }
    for (slot, block) in parts.virtio.iter().enumerate() {
        name_virtio(&mut namespace, slot, block);
    }
    let mut table = Sdt::new(*b"DSDT", HEADER, 6, OEM_ID, *b"LINGDSDT", OEM_REVISION);
    table.append_slice(&namespace);
    laying.lay(table.as_slice())
}

/// Write the FADT, `X_DSDT` naming the namespace, the sleep registers and
/// the reset register. `HW_REDUCED_ACPI` is set, so a kernel takes no PM1
/// block and no SCI, and powers off through the sleep control register
/// (ACPI 6.5, section 4.1).
fn lay_machine(laying: &mut Laying, namespace: u64, parts: &Parts) -> Result<u64> {
    let mut table = FADTBuilder::new(OEM_ID, *b"LINGFADT", OEM_REVISION)
        .dsdt_64(namespace)
        .flag(Flags::Wbinvd)
        .flag(Flags::PwrButton)
        .flag(Flags::SlpButton)
        .flag(Flags::ResetRegSup)
        .flag(Flags::HwReducedAcpi);
    // One port takes sleep control and reads sleep status.
    let sleep = GAS::new(
        AddressSpace::SystemIo,
        u8::BITS as u8,
        0,
        AccessSize::ByteAccess,
        u64::from(parts.sleep),
    );
    table.sleep_control_reg = sleep;
    table.sleep_status_reg = sleep;
    // PM timer counts 32 bits, which `TMR_VAL_EXT` reports.
    if let Some(timer) = parts.timer {
        table = table.flag(Flags::TmrValExt);
        table.x_pm_tmr_blk = GAS::new(
            AddressSpace::SystemIo,
            u32::BITS as u8,
            0,
            AccessSize::DwordAccess,
            u64::from(timer),
        );
    }
    let clock = if parts.rtc { 0 } else { NO_CMOS_RTC };
    table.iapc_boot_arch = (NO_VGA | clock).into();
    if parts.rtc {
        table.century = cmos::CENTURY;
    }
    table.reset_reg = GAS::new(
        AddressSpace::SystemIo,
        u8::BITS as u8,
        0,
        AccessSize::ByteAccess,
        u64::from(parts.reset_port),
    );
    table.reset_value = parts.reset_value;

    let mut bytes = Vec::new();
    table.finalize().to_aml_bytes(&mut bytes);
    laying.lay(&bytes)
}

/// Write the MADT, a `Processor Local APIC` structure per vCPU plus the
/// I/O APIC. With it present the kernel takes its SMP configuration
/// from ACPI and skips the MP table (`arch/x86/kernel/mpparse.c`).
fn lay_processors(laying: &mut Laying, vcpus: u16) -> Result<u64> {
    let mut table = MADT::new(
        OEM_ID,
        *b"LINGAPIC",
        OEM_REVISION,
        LocalInterruptController::Address(LOCAL_APIC),
    );
    for index in 0..vcpus {
        let id = u8::try_from(index).map_err(|_| Error::NoRoomForMpTable)?;
        table.add_structure(ProcessorLocalApic::new(id, id, EnabledStatus::Enabled));
    }
    table.add_structure(IoApic::new(IO_APIC_ID, IO_APIC, 0));
    let mut bytes = Vec::new();
    table.to_aml_bytes(&mut bytes);
    laying.lay(&bytes)
}

/// Write the MCFG table, one entry naming `ecam` as the window of the
/// buses it has room for, segment 0 from bus 0 on.
fn lay_ecam(laying: &mut Laying, ecam: &Named) -> Result<u64> {
    let mut table = MCFG::new(OEM_ID, *b"LINGMCFG", OEM_REVISION);
    let last = (ecam.room / ECAM_PER_BUS - 1) as u8;
    table.add_ecam(ecam.at, 0, 0, last);
    let mut bytes = Vec::new();
    table.to_aml_bytes(&mut bytes);
    laying.lay(&bytes)
}

/// Name the PCI bus `\_SB_.PCI0`, `PNP0A08`, with its bus numbers, its
/// configuration ports and its memory window in `_CRS`. The ECAM window
/// is kept away from the drivers by `\_SB_.MBRD`, `PNP0C02`.
fn name_pci(namespace: &mut Vec<u8>, pci: &Pci) {
    let hardware = aml::Name::new(aml::Path::new("_HID"), &aml::EISAName::new(PCI_HARDWARE));
    let compatible = aml::Name::new(aml::Path::new("_CID"), &aml::EISAName::new(PCI_COMPATIBLE));
    let segment = aml::Name::new(aml::Path::new("_SEG"), &0u8);
    let unique = aml::Name::new(aml::Path::new("_UID"), &0u8);
    let last = (pci.ecam.room / ECAM_PER_BUS - 1) as u16;
    let buses = aml::AddressSpace::new_bus_number(0u16, last);
    let ports = ports(&pci.ports);
    let window = aml::AddressSpace::new_memory(
        aml::AddressSpaceCacheable::NotCacheable,
        true,
        pci.window.at as u32,
        (pci.window.at + pci.window.room - 1) as u32,
        None,
    );
    let high = pci.high.map(|(at, size)| {
        aml::AddressSpace::new_memory(
            aml::AddressSpaceCacheable::NotCacheable,
            true,
            at,
            at + size - 1,
            None,
        )
    });
    let io = pci.io.map(|(at, size)| {
        aml::AddressSpace::new_io(u32::from(at), u32::from(at) + u32::from(size) - 1, None)
    });
    let mut ranges: Vec<&dyn Aml> = vec![&buses, &ports, &window];
    if let Some(high) = &high {
        ranges.push(high);
    }
    if let Some(io) = &io {
        ranges.push(io);
    }
    let resources = aml::Name::new(aml::Path::new("_CRS"), &aml::ResourceTemplate::new(ranges));
    aml::Device::new(
        aml::Path::new("\\_SB_.PCI0"),
        vec![&hardware, &compatible, &segment, &unique, &resources],
    )
    .to_aml_bytes(namespace);

    let hardware = aml::Name::new(aml::Path::new("_HID"), &aml::EISAName::new(BOARD_HARDWARE));
    let unique = aml::Name::new(aml::Path::new("_UID"), &0u8);
    let ecam = aml::Memory32Fixed::new(true, pci.ecam.at as u32, pci.ecam.room as u32);
    let resources = aml::Name::new(
        aml::Path::new("_CRS"),
        &aml::ResourceTemplate::new(vec![&ecam]),
    );
    aml::Device::new(
        aml::Path::new("\\_SB_.MBRD"),
        vec![&hardware, &unique, &resources],
    )
    .to_aml_bytes(namespace);
}

/// Name the console `\_SB_.COM1`, `PNP0501`, with its ports and line in
/// `_CRS`.
fn name_console(namespace: &mut Vec<u8>, console: &Named) {
    let hardware = aml::Name::new(
        aml::Path::new("_HID"),
        &aml::EISAName::new(CONSOLE_HARDWARE),
    );
    let unique = aml::Name::new(aml::Path::new("_UID"), &0u8);
    let ports = ports(console);
    let raised = line(console);
    let mut held: Vec<&dyn Aml> = vec![&ports];
    if let Some(raised) = raised.as_ref() {
        held.push(raised);
    }
    let resources = aml::Name::new(aml::Path::new("_CRS"), &aml::ResourceTemplate::new(held));
    aml::Device::new(
        aml::Path::new("\\_SB_.COM1"),
        vec![&hardware, &unique, &resources],
    )
    .to_aml_bytes(namespace);
}

/// Name virtio block `slot` as `\_SB_.V<slot>`, `LNRO0005`, with its
/// window and line in `_CRS`.
fn name_virtio(namespace: &mut Vec<u8>, slot: usize, block: &Named) {
    let hardware = aml::Name::new(aml::Path::new("_HID"), &VIRTIO_HARDWARE);
    let unique = aml::Name::new(aml::Path::new("_UID"), &(slot as u32));
    let window = aml::Memory32Fixed::new(true, block.at as u32, block.room as u32);
    let raised = line(block);
    let mut held: Vec<&dyn Aml> = vec![&window];
    if let Some(raised) = raised.as_ref() {
        held.push(raised);
    }
    let resources = aml::Name::new(aml::Path::new("_CRS"), &aml::ResourceTemplate::new(held));
    // Name segment is four characters, `V` plus three digits of `slot`.
    let path = format!("V{slot:03}");
    aml::Device::new(
        aml::Path::new(&format!("\\_SB_.{path}")),
        vec![&hardware, &unique, &resources],
    )
    .to_aml_bytes(namespace);
}

/// Returns the `IO` port descriptor for `part`.
fn ports(part: &Named) -> aml::IO {
    let first = part.at as u16;
    let room = part.room as u8;
    aml::IO::new(first, first, 1, room)
}

/// Returns the `Interrupt` descriptor for the line of `part`, edge
/// triggered, active high and exclusive. `None` for a part without
/// line.
fn line(part: &Named) -> Option<aml::Interrupt> {
    part.line
        .map(|raised| aml::Interrupt::new(true, true, false, false, u32::from(raised)))
}

#[cfg(test)]
mod tests {
    use crate::machine::x86_64::acpi::*;

    /// Two vCPUs, the VM generation ID, the shutdown device, console at
    /// `COM1` and two virtio blocks, the shape assembled by
    /// `machine::Machine`.
    fn parts() -> Parts {
        Parts {
            vcpus: 2,
            genid: GENID_AT,
            events: 9,
            sleep: 0x600,
            rtc: false,
            timer: None,
            reset_port: 0x64,
            reset_value: 0xfe,
            console: Named {
                at: 0x3f8,
                room: 8,
                line: Some(4),
            },
            virtio: vec![
                Named {
                    at: 0xd000_0000,
                    room: 0x200,
                    line: Some(5),
                },
                Named {
                    at: 0xd000_0200,
                    room: 0x200,
                    line: Some(6),
                },
            ],
            pci: None,
        }
    }

    /// The parts with a PCI bus and no virtio register block, the shape of
    /// a guest whose virtio devices are on the bus.
    fn pci_parts() -> Parts {
        Parts {
            virtio: Vec::new(),
            pci: Some(Pci {
                high: None,
                io: None,
                ecam: Named {
                    at: 0xe800_0000,
                    room: 1 << 20,
                    line: None,
                },
                window: Named {
                    at: 0xc000_0000,
                    room: 640 << 20,
                    line: None,
                },
                ports: Named {
                    at: 0xcf8,
                    room: 8,
                    line: None,
                },
            }),
            ..parts()
        }
    }

    /// Guest RAM covering the first MiB, table area and RSDP included.
    fn ram() -> GuestRam {
        GuestRam::new(&[(0, 0x10_0000)]).expect("host pages")
    }

    /// Returns `len` bytes of `ram` at `gpa`.
    fn read(ram: &GuestRam, gpa: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        ram.read(gpa, &mut bytes).expect("read tables back");
        bytes
    }

    /// Returns address of the FADT, reached the same way a kernel reaches
    /// it, the RSDP, then the first entry of the XSDT.
    fn machine_table(ram: &GuestRam) -> u64 {
        let pointer = read(ram, POINTER_AT, 36);
        let list = u64::from_le_bytes(pointer[24..32].try_into().expect("eight bytes"));
        u64::from_le_bytes(read(ram, list + 36, 8).try_into().expect("entry"))
    }

    #[test]
    fn test_rsdp_in_scan_window() {
        let ram = ram();
        lay(&ram, &parts()).expect("lay tables");

        // Kernel scans `ACPI_HI_RSDP_WINDOW_BASE` for the signature, so the
        // address is checked together with the bytes.
        let pointer = read(&ram, POINTER_AT, 36);
        assert_eq!(&pointer[..8], b"RSD PTR ", "no RSDP signature");
        assert_eq!(pointer[15], 2, "RSDP revision is not 2");

        // The XSDT lies in the table area below the RSDP.
        let list = u64::from_le_bytes(pointer[24..32].try_into().expect("eight bytes"));
        assert!(
            (TABLES_AT..POINTER_AT).contains(&list),
            "XSDT at {list:#x}, outside of table area"
        );
        assert_eq!(&read(&ram, list, 4), b"XSDT", "no XSDT at RSDP address");
    }

    #[test]
    fn test_dsdt_names_devices_with_lines() {
        let ram = ram();
        lay(&ram, &parts()).expect("lay tables");

        // The DSDT is reached from the RSDP through the XSDT and the FADT,
        // same path as the kernel takes, so a table naming wrong address
        // fails here.
        let machine = machine_table(&ram);
        assert_eq!(&read(&ram, machine, 4), b"FACP", "no FADT at XSDT entry");
        // `X_DSDT` is at offset 140 of the FADT (`struct acpi_table_fadt`).
        let namespace =
            u64::from_le_bytes(read(&ram, machine + 140, 8).try_into().expect("address"));
        assert_eq!(
            &read(&ram, namespace, 4),
            b"DSDT",
            "no DSDT at X_DSDT of FADT"
        );

        let length = u32::from_le_bytes(read(&ram, namespace + 4, 4).try_into().expect("length"));
        let written = read(&ram, namespace, length as usize);
        // Both `LNRO0005` blocks and `COM1` are in the DSDT.
        let names = |wanted: &[u8]| written.windows(wanted.len()).any(|run| run == wanted);
        assert!(
            names(VIRTIO_HARDWARE.as_bytes()),
            "no LNRO0005 device in the DSDT"
        );
        assert!(
            written
                .windows(VIRTIO_HARDWARE.len())
                .filter(|run| *run == VIRTIO_HARDWARE.as_bytes())
                .count()
                == 2,
            "not two LNRO0005 devices in the DSDT"
        );
        assert!(names(b"COM1"), "no COM1 device in the DSDT");
    }

    /// Offsets of the fields read below, from `struct acpi_table_fadt` in
    /// `include/acpi/actbl.h`.
    const SCI_INT: u64 = 46;
    const PM1A_EVT_BLK: u64 = 56;
    const PM1A_CNT_BLK: u64 = 64;
    const FLAGS: u64 = 112;
    const RESET_REG: u64 = 116;
    const RESET_VALUE: u64 = 128;
    const SLEEP_CONTROL_REG: u64 = 244;
    const SLEEP_STATUS_REG: u64 = 256;

    #[test]
    fn test_fadt_sleep_and_reset_registers() {
        let ram = ram();
        let parts = parts();
        lay(&ram, &parts).expect("lay tables");
        let machine = machine_table(&ram);
        let long = |at: u64| u32::from_le_bytes(read(&ram, machine + at, 4).try_into().unwrap());

        // A hardware-reduced machine takes neither a PM1 block nor an SCI.
        assert_ne!(
            long(FLAGS) & Flags::HwReducedAcpi as u32,
            0,
            "machine is not hardware reduced"
        );
        assert_ne!(
            long(FLAGS) & Flags::ResetRegSup as u32,
            0,
            "no reset support"
        );
        assert_eq!(long(PM1A_EVT_BLK), 0, "FADT names a PM1 event block");
        assert_eq!(long(PM1A_CNT_BLK), 0, "FADT names a PM1 control block");
        assert_eq!(
            read(&ram, machine + SCI_INT, 2),
            [0, 0],
            "FADT names an SCI"
        );

        // Both sleep registers are a byte at the port of the shutdown
        // device.
        for at in [SLEEP_CONTROL_REG, SLEEP_STATUS_REG] {
            let register = read(&ram, machine + at, 12);
            assert_eq!(register[0], AddressSpace::SystemIo as u8, "not a port");
            assert_eq!(register[1], u8::BITS as u8, "not a byte wide");
            assert_eq!(
                u64::from_le_bytes(register[4..12].try_into().expect("eight bytes")),
                u64::from(parts.sleep)
            );
        }

        // The reset register, a byte written to the i8042 command port.
        let register = read(&ram, machine + RESET_REG, 12);
        assert_eq!(register[0], AddressSpace::SystemIo as u8, "not a port");
        assert_eq!(register[1], u8::BITS as u8, "not a byte wide");
        assert_eq!(
            u64::from_le_bytes(register[4..12].try_into().expect("eight bytes")),
            u64::from(parts.reset_port)
        );
        assert_eq!(read(&ram, machine + RESET_VALUE, 1)[0], parts.reset_value);
    }

    #[test]
    fn test_fadt_reports_cmos_clock() {
        // `CENTURY`, one byte at offset 108 of the FADT, then `IAPC_BOOT_ARCH`.
        const CENTURY_AT: u64 = 108;
        const BOOT_ARCH: u64 = 109;
        for rtc in [false, true] {
            let ram = ram();
            let parts = Parts { rtc, ..parts() };
            lay(&ram, &parts).expect("lay tables");
            let machine = machine_table(&ram);
            let flags = u16::from_le_bytes(
                read(&ram, machine + BOOT_ARCH, 2)
                    .try_into()
                    .expect("two bytes"),
            );
            assert_eq!(
                flags & NO_CMOS_RTC == 0,
                rtc,
                "CMOS RTC reported {} with the clock {}",
                if flags & NO_CMOS_RTC == 0 {
                    "present"
                } else {
                    "absent"
                },
                if rtc { "placed" } else { "not placed" }
            );
            assert_ne!(flags & NO_VGA, 0, "VGA reported present");
            assert_eq!(
                read(&ram, machine + CENTURY_AT, 1)[0],
                if rtc { cmos::CENTURY } else { 0 },
                "FADT century register"
            );
        }
    }

    #[test]
    fn test_fadt_names_pm_timer() {
        // `X_PM_TMR_BLK`, a GAS at offset 208 of the FADT.
        const X_PM_TMR_BLK: u64 = 208;
        for timer in [None, Some(0x608)] {
            let ram = ram();
            lay(&ram, &Parts { timer, ..parts() }).expect("lay tables");
            let machine = machine_table(&ram);
            let flags = u32::from_le_bytes(read(&ram, machine + FLAGS, 4).try_into().unwrap());
            let block = read(&ram, machine + X_PM_TMR_BLK, 12);
            let at = u64::from_le_bytes(block[4..12].try_into().expect("eight bytes"));
            match timer {
                Some(port) => {
                    assert_eq!(block[0], AddressSpace::SystemIo as u8, "not a port");
                    assert_eq!(block[1], u32::BITS as u8, "not 32 bits wide");
                    assert_eq!(at, u64::from(port));
                    assert_ne!(flags & Flags::TmrValExt as u32, 0, "no TMR_VAL_EXT");
                }
                None => {
                    assert_eq!(at, 0, "FADT names a PM timer which is not placed");
                    assert_eq!(flags & Flags::TmrValExt as u32, 0, "TMR_VAL_EXT set");
                }
            }
        }
    }

    #[test]
    fn test_mcfg_names_ecam_of_bus_zero() {
        let ram = ram();
        lay(&ram, &pci_parts()).expect("lay tables");

        // The MCFG is the third entry of the XSDT, behind FADT and MADT.
        let pointer = read(&ram, POINTER_AT, 36);
        let list = u64::from_le_bytes(pointer[24..32].try_into().expect("eight bytes"));
        let length = u32::from_le_bytes(read(&ram, list + 4, 4).try_into().expect("length"));
        assert_eq!(length, 36 + 3 * 8, "XSDT does not list three tables");
        let table = u64::from_le_bytes(read(&ram, list + 36 + 16, 8).try_into().expect("entry"));
        assert_eq!(&read(&ram, table, 4), b"MCFG", "no MCFG at XSDT entry");

        // One entry behind the header and eight reserved bytes: base,
        // segment, first bus and last bus.
        let entry = read(&ram, table + 44, 12);
        assert_eq!(
            u64::from_le_bytes(entry[0..8].try_into().expect("eight bytes")),
            0xe800_0000
        );
        assert_eq!(entry[8..12], [0, 0, 0, 0], "not bus 0 of segment 0 alone");
        let mut sum = 0u8;
        for byte in read(&ram, table, 60) {
            sum = sum.wrapping_add(byte);
        }
        assert_eq!(sum, 0, "checksum of the MCFG is off");
    }

    #[test]
    fn test_dsdt_names_pci_bus() {
        let ram = ram();
        lay(&ram, &pci_parts()).expect("lay tables");
        let machine = machine_table(&ram);
        let namespace =
            u64::from_le_bytes(read(&ram, machine + 140, 8).try_into().expect("address"));
        let length = u32::from_le_bytes(read(&ram, namespace + 4, 4).try_into().expect("length"));
        let written = read(&ram, namespace, length as usize);
        let names = |wanted: &[u8]| written.windows(wanted.len()).any(|run| run == wanted);

        assert!(names(b"PCI0"), "no PCI bus in the DSDT");
        assert!(names(b"MBRD"), "ECAM window is not kept away from drivers");
        assert!(names(b"COM1"), "no COM1 device in the DSDT");
        assert!(
            !names(VIRTIO_HARDWARE.as_bytes()),
            "a virtio register block is named beside the PCI bus"
        );
        // Base of the memory window and of the ECAM window, little endian.
        assert!(names(&0xc000_0000u32.to_le_bytes()), "no memory window");
        assert!(names(&0xe800_0000u32.to_le_bytes()), "no ECAM window");
    }

    #[test]
    fn test_dsdt_names_64_bit_and_port_windows() {
        let mut parts = pci_parts();
        let pci = parts.pci.as_mut().expect("a PCI bus");
        pci.high = Some((9 << 30, (1 << 40) - (9 << 30)));
        pci.io = Some((0xc000, 0x4000));
        let mut aml = Vec::new();
        name_pci(&mut aml, pci);
        // Each descriptor holds the first address of its range, then the
        // last.
        let has = |first: &[u8], last: &[u8]| {
            let wanted = [first, last].concat();
            aml.windows(wanted.len()).any(|run| run == wanted)
        };
        assert!(
            has(
                &(9u64 << 30).to_le_bytes(),
                &((1u64 << 40) - 1).to_le_bytes()
            ),
            "no 64-bit window"
        );
        assert!(
            has(&0xc000u32.to_le_bytes(), &0xffffu32.to_le_bytes()),
            "no port window"
        );
    }

    #[test]
    fn test_dsdt_s5_sleep_state() {
        let ram = ram();
        lay(&ram, &parts()).expect("lay tables");
        let machine = machine_table(&ram);
        let namespace =
            u64::from_le_bytes(read(&ram, machine + 140, 8).try_into().expect("address"));
        let length =
            u32::from_le_bytes(read(&ram, namespace + 4, 4).try_into().expect("four bytes"));

        // `acpi_get_sleep_type_data` looks the name up in the namespace and
        // takes the first element of the package as `SLP_TYP`.
        let table = read(&ram, namespace, length as usize);
        let at = table
            .windows(4)
            .position(|window| window == b"_S5_")
            .expect("no _S5 in the DSDT");
        assert!(
            table[at..].contains(&shutdown::SOFT_OFF),
            "_S5 does not carry the sleep type taken by the sleep control register"
        );
    }
}
