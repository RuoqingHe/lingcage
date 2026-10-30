// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Assembly of an x86_64 guest. The memory map, the bzImage, MP and
//! ACPI tables, and the vCPUs, with vCPU 0 entered in long mode. A
//! firmware is entered in protected mode instead, by the PVH protocol.
//! The `cfg` is on the declaration in `machine/mod.rs`.

/// ACPI tables in guest RAM.
mod acpi;
/// CPUID leaves per vCPU.
mod cpuid;
/// MP table in guest RAM.
mod mptable;

use std::fs::File;
use std::io::Write;

use crate::boot;
use crate::devices::Shared;
use crate::devices::bus::Bus;
use crate::devices::cmos::{self, Cmos};
use crate::devices::i8042::I8042;
use crate::devices::pci::{PciBus, PciConfigIo, PciConfigMmio, PciWindow};
use crate::devices::pmtimer::{self, PmTimer};
use crate::devices::serial::Serial;
use crate::devices::shutdown::Shutdown;
use crate::devices::virtio::mmio;
use crate::hv::hypervisor::Hypervisor;
use crate::hv::vcpu::Vcpu;
use crate::hv::vm::Vm;
use crate::machine::vmgenid::VmGenId;
use crate::machine::{BOOT_VCPU, Config, Error, Payload, Result, virtio_at};
use crate::mem::GuestRam;

/// End of low RAM. Window from here to 4 GiB holds the I/O APIC and the
/// LAPIC.
const MMIO_HOLE: u64 = 0xc000_0000;

/// Start of RAM above the window.
const HIGH_RAM: u64 = 0x1_0000_0000;

/// Port base of the first serial console, `ttyS0`.
const COM1: u16 = 0x3f8;

/// Size of the 16550 register window in bytes.
const COM1_SIZE: u16 = 8;

/// Command port of the i8042 keyboard controller. Data port is not
/// placed on the bus.
const I8042_COMMAND: u16 = 0x64;

/// Command which makes the i8042 pulse the reset line, the value
/// carried by the reset register of FADT.
const I8042_RESET: u8 = 0xfe;

/// Port of the ACPI shutdown device, above the ports of fixed devices
/// of a PC.
const SHUTDOWN_AT: u16 = 0x600;

/// Port base of the CMOS clock, its index port and its data port.
const CMOS_AT: u16 = 0x70;

/// Port base of the ACPI PM timer, behind the shutdown device.
const PM_TIMER_AT: u16 = 0x608;

/// Port base of the configuration ports of the PCI bus.
const PCI_CONFIG_AT: u16 = 0xcf8;

/// Ports taken by `CONFIG_ADDRESS` and `CONFIG_DATA`.
const PCI_CONFIG_SIZE: u16 = 8;

/// Guest address of the memory window of the PCI bus, the start of the
/// hole below 4 GiB. The firmware places each BAR from here on.
pub(in crate::machine) const PCI_WINDOW_AT: u64 = MMIO_HOLE;

/// Size of the memory window of the PCI bus.
pub(in crate::machine) const PCI_WINDOW_SIZE: u64 = 640 << 20;

/// First port of the port window of the PCI bus, for the I/O BARs of host
/// PCI functions. It runs to the last port.
const PCI_IO_AT: u16 = 0xc000;

/// Size of the port window of the PCI bus.
const PCI_IO_SIZE: u16 = 0x4000;

/// `config` with `max_phys_bits` set to the width of the host when it names
/// no width and the guest takes host PCI functions, since their 64-bit BARs
/// go below it.
pub(in crate::machine) fn resolve_address_width(
    hv: &impl Hypervisor,
    config: &Config,
) -> Result<Config> {
    let mut resolved = config.clone();
    if !config.vfio.is_empty() && config.max_phys_bits.is_none() {
        // No width is wider than 52 bits, so the host keeps its own.
        let bits = cpuid::limit_phys_bits(&mut hv.supported_cpuid()?, 52)?;
        resolved.max_phys_bits = Some(bits);
    }
    Ok(resolved)
}

/// Returns the 64-bit window of the PCI bus for the BARs of host PCI
/// functions, from the end of RAM, 4 GiB at the lowest, to the top of the
/// width `resolve_address_width` gave.
pub(in crate::machine) fn pci_high_window(config: &Config) -> Result<(u64, u64)> {
    let (last, size) = *layout(config.memory)
        .last()
        .ok_or(Error::PhysicalAddressWidth("empty RAM layout"))?;
    let start = (last + size).max(HIGH_RAM);
    let bits = config
        .max_phys_bits
        .ok_or(Error::PhysicalAddressWidth("width not resolved"))?;
    let end = 1u64 << bits;
    if start >= end {
        return Err(Error::PhysicalAddressWidth("no room above RAM"));
    }
    Ok((start, end - start))
}

/// Guest address of the ECAM window of the PCI bus, after its memory
/// window. `CLOUDHV.fd` expects the ECAM window at this address.
const PCI_ECAM_AT: u64 = PCI_WINDOW_AT + PCI_WINDOW_SIZE;

/// Size of the ECAM window, the configuration space of bus 0.
const PCI_ECAM_SIZE: u64 = 1 << 20;

/// Bytes from `PCI_ECAM_AT` reported as reserved to firmware, the room
/// 256 buses would take.
const PCI_ECAM_RESERVED: u64 = 256 << 20;

/// MMIO address of the first virtio register block of a guest with a PCI
/// bus, above the ECAM room, since the memory window of the bus covers
/// `VIRTIO_AT`.
const VIRTIO_BESIDE_PCI_AT: u64 = PCI_ECAM_AT + PCI_ECAM_RESERVED;

/// Returns the MMIO address of the first virtio register block, `pci` set if
/// the guest has a PCI bus.
pub(in crate::machine) fn virtio_base(pci: bool) -> u64 {
    match pci {
        true => VIRTIO_BESIDE_PCI_AT,
        false => VIRTIO_AT,
    }
}

/// IRQ of the first serial console, `ttyS0`.
pub(in crate::machine) const COM1_IRQ: u8 = 4;

/// MMIO address of the first virtio register block, in the hole below
/// the APICs. Each device takes the next block.
pub(in crate::machine) const VIRTIO_AT: u64 = 0xd000_0000;

/// IRQ of the GED. No device on the bus takes line 9, which is the SCI
/// on a PC.
pub(in crate::machine) const EVENTS_IRQ: u8 = 9;

/// IRQ of the first virtio device, an ISA line free on PC.
pub(in crate::machine) const VIRTIO_IRQ: u8 = 5;

/// Lines a virtio device is put on, in the order they are taken. The
/// GED is left out, since the kernel holds it from the tables and
/// refuses a device which asks for it with `EBUSY`. Line 10 carried the
/// SCI of a PM1 block and is left out too, so each device keeps its line.
///
/// Lines up to fifteen come first. The 8259 pair carries those and the
/// I/O APIC alone carries the rest, so a guest booted with `noapic`
/// keeps the devices of any configuration which fits in the first nine.
const VIRTIO_LINES: [u8; 17] = [
    VIRTIO_IRQ, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
];

/// Virtio devices the lines of this machine reach.
pub(in crate::machine) const VIRTIO_DEVICES: usize = VIRTIO_LINES.len();

/// Returns the line of virtio register block `slot`, or `None` once the
/// lines of the bus are spent.
pub(in crate::machine) fn virtio_line(slot: u8) -> Option<u8> {
    VIRTIO_LINES.get(usize::from(slot)).copied()
}

/// Guest address of the VM generation ID, below the RSDP.
pub(in crate::machine) const GENID_AT: u64 = acpi::GENID_AT;

/// Image left in RAM by `load`.
pub(in crate::machine) enum Loaded {
    /// Kernel, boot parameters name the initramfs.
    Kernel(boot::Kernel),
    /// Firmware, with the entry of the PVH protocol.
    Firmware(u64),
}

/// Returns the guest ranges occupied by `size` bytes of RAM, up to
/// `MMIO_HOLE` and the rest starting from `HIGH_RAM`.
pub(in crate::machine) fn layout(size: u64) -> Vec<(u64, u64)> {
    if size <= MMIO_HOLE {
        vec![(0, size)]
    } else {
        vec![(0, MMIO_HOLE), (HIGH_RAM, size - MMIO_HOLE)]
    }
}

/// Load the kernel and the initramfs named by `config` into `ram`, then
/// write boot parameters and the MP table. A firmware is loaded alone,
/// it finds the processors in the ACPI tables `enter` writes.
pub(in crate::machine) fn load(config: &Config, ram: &GuestRam) -> Result<Loaded> {
    let (image, initrd, cmdline) = match &config.payload {
        Payload::Kernel {
            image,
            initrd,
            cmdline,
        } => (image, initrd, cmdline),
        Payload::Firmware { image } => {
            let mut image = File::open(image).map_err(Error::Image)?;
            return Ok(Loaded::Firmware(boot::load_firmware(ram, &mut image)?));
        }
    };
    let mut image = File::open(image).map_err(Error::Image)?;
    let kernel = boot::load_kernel(ram, &mut image)?;
    let initrd = match initrd {
        Some(path) => {
            let mut image = File::open(path).map_err(Error::Image)?;
            Some(boot::load_initrd(ram, &kernel, &mut image)?)
        }
        None => None,
    };
    boot::write_boot_params(ram, &kernel, cmdline, initrd)?;
    mptable::write(ram, config.vcpus)?;
    Ok(Loaded::Kernel(kernel))
}

/// Create the irqchip, then the vCPUs counted by `config` with their
/// CPUID leaves from `hv`. `KVM_CREATE_IRQCHIP` fails once a vCPU
/// exists. The rest wait in reset state for the INIT sent by kernel.
/// With `Config::hyperv` the vCPUs offer the Hyper-V interface and have
/// its synthetic interrupt controller enabled.
pub(in crate::machine) fn create_vcpus<H: Hypervisor>(
    hv: &H,
    vm: &H::Vm,
    config: &Config,
) -> Result<Vec<<H::Vm as Vm>::Vcpu>> {
    vm.enable_in_kernel_irqchip()?;
    let mut host = hv.supported_cpuid()?;
    if let Some(limit) = config.max_phys_bits {
        let bits = cpuid::limit_phys_bits(&mut host, limit)?;
        // RAM above the width is out of reach of the guest.
        if layout(config.memory)
            .iter()
            .any(|&(at, size)| at + size > 1 << bits)
        {
            return Err(Error::PhysicalAddressWidth("RAM above the width"));
        }
    }
    let hyperv = match config.hyperv {
        true => Some(hv.supported_hyperv_cpuid()?),
        false => None,
    };
    let mut vcpus = Vec::with_capacity(usize::from(config.vcpus));
    for index in 0..config.vcpus {
        let mut vcpu = vm.create_vcpu(index)?;
        let mut leaves = cpuid::for_vcpu(&host, index);
        if let Some(hyperv) = &hyperv {
            leaves = cpuid::with_hyperv(leaves, hyperv);
        }
        vcpu.set_cpuid(&leaves)?;
        if hyperv.is_some() {
            vcpu.enable_hyperv_synic()?;
        }
        vcpus.push(vcpu);
    }
    Ok(vcpus)
}

/// Place the fixed devices on `bus`, `uart` on COM1, the i8042 command
/// port used by a kernel for its reset request, and the shutdown device
/// taking its power-off request through the sleep registers of FADT.
/// The CMOS clock, the PM timer and the PCI bus are placed as `config`
/// switches them. Returns the PCI bus.
pub(in crate::machine) fn place_fixed<W>(
    bus: &mut Bus,
    uart: Shared<Serial<W>>,
    config: &Config,
) -> Result<Option<Shared<PciBus>>>
where
    W: Write + Send + 'static,
{
    bus.place_port(COM1, COM1_SIZE, Box::new(uart))?;
    bus.place_port(I8042_COMMAND, 1, Box::new(I8042))?;
    bus.place_port(SHUTDOWN_AT, 1, Box::new(Shutdown))?;
    if config.rtc.placed(&config.payload) {
        bus.place_port(CMOS_AT, cmos::SIZE, Box::new(Cmos::default()))?;
    }
    if config.pm_timer.placed(&config.payload) {
        bus.place_port(PM_TIMER_AT, pmtimer::SIZE, Box::new(PmTimer::new()))?;
    }
    if !config.pci.placed(&config.payload) {
        return Ok(None);
    }
    let pci = Shared::new(PciBus::new(PCI_WINDOW_AT));
    let ports = PciConfigIo::new(pci.clone());
    bus.place_port(PCI_CONFIG_AT, PCI_CONFIG_SIZE, Box::new(ports))?;
    let ecam = PciConfigMmio::new(pci.clone());
    bus.place_mmio(PCI_ECAM_AT, PCI_ECAM_SIZE, Box::new(ecam))?;
    bus.place_mmio(PCI_WINDOW_AT, PCI_WINDOW_SIZE, Box::new(pci.clone()))?;
    if !config.vfio.is_empty() {
        let (start, size) = pci_high_window(config)?;
        bus.place_mmio(
            start,
            size,
            Box::new(PciWindow::new(pci.clone(), start, false)),
        )?;
        bus.place_port(
            PCI_IO_AT,
            PCI_IO_SIZE,
            Box::new(PciWindow::new(pci.clone(), u64::from(PCI_IO_AT), true)),
        )?;
    }
    Ok(Some(pci))
}

/// Write the ACPI tables and enter vCPU 0 of `vcpus` at `kernel` in
/// long mode. The tables name devices on the bus with their lines, so
/// command line carries no `virtio_mmio.device=` fragments. A firmware
/// is entered in protected mode, with the start info naming the RSDP.
/// The tables name the PCI bus and `blocks` virtio register blocks.
pub(in crate::machine) fn enter<V: Vcpu>(
    ram: &GuestRam,
    config: &Config,
    vcpus: &mut [V],
    kernel: &Loaded,
    genid: &VmGenId,
    blocks: u8,
) -> Result<()> {
    let pci = config.pci.placed(&config.payload);
    acpi::lay(
        ram,
        &acpi::Parts {
            vcpus: config.vcpus,
            genid: genid.at(),
            events: EVENTS_IRQ,
            sleep: SHUTDOWN_AT,
            rtc: config.rtc.placed(&config.payload),
            timer: config
                .pm_timer
                .placed(&config.payload)
                .then_some(PM_TIMER_AT),
            reset_port: I8042_COMMAND,
            reset_value: I8042_RESET,
            console: acpi::Named {
                at: u64::from(COM1),
                room: u64::from(COM1_SIZE),
                line: Some(COM1_IRQ),
            },
            virtio: (0..blocks)
                .map(|slot| acpi::Named {
                    at: virtio_at(virtio_base(pci), slot),
                    room: mmio::SIZE,
                    line: virtio_line(slot),
                })
                .collect(),
            pci: pci.then_some(acpi::Pci {
                high: match config.vfio.is_empty() {
                    true => None,
                    false => Some(pci_high_window(config)?),
                },
                io: match config.vfio.is_empty() {
                    true => None,
                    false => Some((PCI_IO_AT, PCI_IO_SIZE)),
                },
                ecam: acpi::Named {
                    at: PCI_ECAM_AT,
                    room: PCI_ECAM_SIZE,
                    line: None,
                },
                window: acpi::Named {
                    at: PCI_WINDOW_AT,
                    room: PCI_WINDOW_SIZE,
                    line: None,
                },
                ports: acpi::Named {
                    at: u64::from(PCI_CONFIG_AT),
                    room: u64::from(PCI_CONFIG_SIZE),
                    line: None,
                },
            }),
        },
    )?;
    let first = &mut vcpus[usize::from(BOOT_VCPU)];
    match kernel {
        Loaded::Kernel(kernel) => boot::enter_long_mode(ram, first, kernel)?,
        Loaded::Firmware(entry) => {
            let reserved: &[(u64, u64)] = match pci {
                true => &[(PCI_ECAM_AT, PCI_ECAM_RESERVED)],
                false => &[],
            };
            boot::write_start_info(ram, acpi::POINTER_AT, reserved)?;
            boot::enter_protected_mode(ram, first, *entry)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn test_virtio_lines_carried_by_8259_come_first() {
        /// Last line the 8259 pair carries. A guest booted with the
        /// APIC off reaches no device behind it.
        const LAST_PIC_LINE: u8 = 15;

        let taken: Vec<u8> = (0..).map_while(virtio_line).collect();
        let pic = taken
            .iter()
            .take_while(|line| **line <= LAST_PIC_LINE)
            .count();
        assert_eq!(pic, 9, "lines the 8259 pair carries: {taken:?}");
        assert!(
            taken[pic..].iter().all(|line| *line > LAST_PIC_LINE),
            "a line the 8259 pair carries sits behind one it does not: {taken:?}"
        );
    }

    #[test]
    fn test_virtio_lines_leave_out_events_and_line_10() {
        let taken: Vec<u8> = (0..).map_while(virtio_line).collect();
        assert!(
            !taken.contains(&EVENTS_IRQ),
            "a virtio device sits on the line of the GED: {taken:?}"
        );
        assert!(
            !taken.contains(&10),
            "a virtio device sits on line 10, which kept devices on their lines: {taken:?}"
        );
        assert!(
            !taken.contains(&COM1_IRQ),
            "a virtio device sits on the line of the console: {taken:?}"
        );
        let mut sorted = taken.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), taken.len(), "two devices share a line");
        assert_eq!(virtio_line(taken.len() as u8), None, "the lines run on");
        assert_eq!(
            taken.len(),
            VIRTIO_DEVICES,
            "the count and the table differ"
        );
    }
    use crate::machine::x86_64::*;
    #[cfg(all(feature = "kvm", target_os = "linux"))]
    use crate::machine::*;

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_vfio_guest_takes_width_of_host() {
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut config = Config::default();
        let width = |config: &Config| resolve_address_width(&hv, config).unwrap().max_phys_bits;
        assert_eq!(
            width(&config),
            None,
            "a guest without functions takes a width"
        );
        config.vfio = vec![std::path::PathBuf::from("function")];
        assert!(
            width(&config).is_some(),
            "a guest with functions takes no width"
        );
        config.max_phys_bits = Some(40);
        assert_eq!(width(&config), Some(40));
    }

    #[test]
    fn test_pci_aperture_uses_address_width_and_ram() {
        // Keep the aperture above RAM and below the resolved CPU limit.
        for bits in [36, 40, 46, 52] {
            for memory in [512 << 20, 8 << 30, 32 << 30] {
                let config = Config {
                    memory,
                    max_phys_bits: Some(bits),
                    ..Default::default()
                };
                let (start, size) = pci_high_window(&config).unwrap();
                assert_eq!(start + size, 1u64 << bits);
                for (at, length) in layout(memory) {
                    assert!(start >= at + length);
                }
                assert!(start >= HIGH_RAM);
            }
        }
        assert!(
            pci_high_window(&Config {
                memory: 1 << 36,
                max_phys_bits: Some(36),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn test_layout_skips_mmio_hole() {
        // RAM which fits below the window is one region.
        assert_eq!(layout(512 << 20), [(0, 512 << 20)]);
        assert_eq!(layout(MMIO_HOLE), [(0, MMIO_HOLE)]);

        // The rest goes above 4 GiB, no range covers the window.
        assert_eq!(
            layout(MMIO_HOLE + (1 << 30)),
            [(0, MMIO_HOLE), (HIGH_RAM, 1 << 30)]
        );
        for (base, size) in layout(8 << 30) {
            assert!(
                base + size <= MMIO_HOLE || base >= HIGH_RAM,
                "RAM at {base:#x} covers the device window"
            );
        }
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_boot_and_console_output() {
        use std::io;
        use std::sync::{Arc, Mutex};

        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// Sink for the test to read back after the run.
        #[derive(Clone)]
        struct Tap(Arc<Mutex<Vec<u8>>>);

        impl Write for Tap {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // mov edx, 0x3f8 / mov al, 'o' / out dx, al / mov al, 'k' / out dx, al
        // in al, 0x61 / and al, 0xcf / out dx, al / ud2
        //
        // Port 0x61 belongs to the PIT. With PIT in the kernel, bits 4 and 5
        // toggle and the rest read zero, without it the port is unclaimed and
        // reads as all ones. `ud2` with an empty IDT triple faults, so the run
        // ends in `Shutdown`.
        let program = [
            0xba, 0xf8, 0x03, 0x00, 0x00, 0xb0, 0x6f, 0xee, 0xb0, 0x6b, 0xee, 0xe4, 0x61, 0x24,
            0xcf, 0xee, 0x0f, 0x0b,
        ];
        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&program);

        let image = std::env::temp_dir().join(format!("lingcore-machine-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let console = Tap(Arc::new(Mutex::new(Vec::new())));
        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: "console=ttyS0".to_string(),
            },
            // With `Trap` a syscall missed by the allowlists ends the test with
            // `SIGSYS`.
            confine: Some(Refusal::Trap),
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, console.clone()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        machine.start().expect("start");
        assert_eq!(machine.wait().expect("run"), VmExit::Shutdown);
        assert_eq!(
            console.0.lock().unwrap().as_slice(),
            b"ok\x00",
            "guest console got other bytes"
        );
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_console_input_to_running_guest() {
        use std::io;
        use std::sync::{Arc, Mutex};

        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// Console sink for the test to read back.
        #[derive(Clone)]
        struct Tap(Arc<Mutex<Vec<u8>>>);

        impl Write for Tap {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // Guest polls `DATA` until it reads a non-zero byte and echoes it.
        // `DATA` reads zero while the queue is empty, so one read finds and
        // takes the byte. `ecx` bounds the poll. With no byte the guest
        // echoes the zero and stops, so a failure shows as wrong byte
        // instead of a hang.
        let program = [
            0xb9, 0x00, 0x00, 0x01, 0x00, // mov ecx, 0x10000
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xec, // poll: in al, dx
            0x84, 0xc0, //       test al, al
            0x75, 0x02, //       jnz send
            0xe2, 0xf9, //       loop poll
            0xee, // send: out dx, al
            0x0f, 0x0b, //       ud2
        ];
        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&program);

        let image = std::env::temp_dir().join(format!("lingcore-input-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let console = Tap(Arc::new(Mutex::new(Vec::new())));
        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: "console=ttyS0".to_string(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, console.clone()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        // The share is taken before `start` and used after, with the guest
        // on its vCPU thread.
        let input = machine.console();
        machine.start().expect("start the guest");
        input.receive(b"Z").expect("receive a byte");

        assert_eq!(machine.wait().expect("run"), VmExit::Shutdown);
        assert_eq!(
            console.0.lock().unwrap().as_slice(),
            b"Z",
            "guest did not echo the byte"
        );
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_i8042_reset_exits_reboot() {
        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        // Guest writes the reset command, then executes `ud2`. A run which
        // dropped the reset ends on the fault instead, so exit reason tells
        // the two apart.
        let program = [
            0xb0, 0xfe, // mov al, 0xfe
            0xe6, 0x64, // out 0x64, al
            0x0f, 0x0b, // ud2
        ];
        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&program);

        let image = std::env::temp_dir().join(format!("lingcore-reset-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: "console=ttyS0".to_string(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        machine.start().expect("start the guest");
        assert_eq!(
            machine.wait().expect("run"),
            VmExit::Reboot,
            "guest ran past the reset"
        );
    }

    /// Run `program` as a kernel in an image named after `test`, with
    /// `adjust` applied to the configuration, and return the exit with the
    /// bytes the console got.
    #[cfg(all(feature = "kvm", target_os = "linux"))]
    fn run_on_ports(
        test: &str,
        program: &[u8],
        adjust: impl FnOnce(&mut Config),
    ) -> (VmExit, Vec<u8>) {
        use std::io;
        use std::sync::{Arc, Mutex};

        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// Sink for the test to read back after the run.
        #[derive(Clone)]
        struct Tap(Arc<Mutex<Vec<u8>>>);

        impl Write for Tap {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(program);
        let image = std::env::temp_dir().join(format!("lingcore-{test}-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let console = Tap(Arc::new(Mutex::new(Vec::new())));
        let mut config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: "console=ttyS0".to_string(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        adjust(&mut config);
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, console.clone()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        machine.start().expect("start the guest");
        let exit = machine.wait().expect("run");
        let bytes = console.0.lock().unwrap().clone();
        (exit, bytes)
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_sleep_control_powers_off() {
        // Guest writes soft off to the shutdown device, then a byte to the
        // console and `ud2`. A run which dropped the power-off ends on the
        // fault too, but with the byte sent.
        let program = [
            0xba, 0x00, 0x06, 0x00, 0x00, // mov edx, 0x600
            0xb0, 0x34, // mov al, (5 << 2) | (1 << 5)
            0xee, // out dx, al
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xb0, 0x78, // mov al, 'x'
            0xee, // out dx, al
            0x0f, 0x0b, // ud2
        ];
        let (exit, console) = run_on_ports("power-off", &program, |_| {});
        assert_eq!(exit, VmExit::Shutdown);
        assert_eq!(console, b"", "guest ran past the power-off");
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_shutdown_device_reset_exits_reboot() {
        // `RESET` written to the shutdown device resets the guest. A run
        // which dropped the reset ends on the fault of `ud2` instead.
        let program = [
            0xba, 0x00, 0x06, 0x00, 0x00, // mov edx, 0x600
            0xb0, 0x01, // mov al, 1
            0xee, // out dx, al
            0x0f, 0x0b, // ud2
        ];
        let (exit, _) = run_on_ports("shutdown-reset", &program, |_| {});
        assert_eq!(exit, VmExit::Reboot, "guest ran past the reset");
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_cmos_clock_placed_by_switch() {
        // Guest reads status register D through the CMOS ports and sends it
        // to the console. An unclaimed port reads all ones.
        let program = [
            0xb0, 0x0d, // mov al, 0x0d
            0xe6, 0x70, // out 0x70, al
            0xe4, 0x71, // in al, 0x71
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xee, // out dx, al
            0x0f, 0x0b, // ud2
        ];
        // Status register D reports the time valid.
        for (rtc, read) in [
            (Switch::On, 0x80),
            (Switch::Auto, 0xff),
            (Switch::Off, 0xff),
        ] {
            let (exit, console) = run_on_ports("cmos", &program, |config| config.rtc = rtc);
            assert_eq!(exit, VmExit::Shutdown);
            assert_eq!(console, [read], "guest read status D with {rtc:?}");
        }
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_pm_timer_placed_by_switch() {
        // Guest reads the PM timer and sends its four bytes to the console.
        // An unclaimed port reads all ones.
        let program = [
            0xba, 0x08, 0x06, 0x00, 0x00, // mov edx, 0x608
            0xed, // in eax, dx
            0x89, 0xc1, // mov ecx, eax
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0x0f, 0x0b, // ud2
        ];
        for pm_timer in [Switch::On, Switch::Auto, Switch::Off] {
            let (exit, console) =
                run_on_ports("pm-timer", &program, |config| config.pm_timer = pm_timer);
            assert_eq!(exit, VmExit::Shutdown);
            assert_eq!(console.len(), 4, "guest sent other bytes with {pm_timer:?}");
            // The counter reads all ones only at the tick before it wraps.
            assert_eq!(
                console == [0xff; 4],
                pm_timer != Switch::On,
                "guest read {console:x?} with {pm_timer:?}"
            );
        }
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_hyperv_interface_offered_by_switch() {
        // Guest sends the first byte of the signature in leaf 0x40000000,
        // then turns on its synthetic interrupt controller through MSR
        // `SCONTROL` and sends `y`. Without the controller the write
        // faults and ends the run before `y`.
        let program = [
            0xb8, 0x00, 0x00, 0x00, 0x40, // mov eax, 0x40000000
            0x0f, 0xa2, // cpuid
            0x88, 0xd8, // mov al, bl
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xee, // out dx, al
            0xb9, 0x80, 0x00, 0x00, 0x40, // mov ecx, 0x40000080
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0x31, 0xd2, // xor edx, edx
            0x0f, 0x30, // wrmsr
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xb0, 0x79, // mov al, 'y'
            0xee, // out dx, al
            0x0f, 0x0b, // ud2
        ];
        // "Linux KVM Hv" against "KVMKVMKVM".
        for (hyperv, sent) in [(true, &b"Ly"[..]), (false, &b"K"[..])] {
            let (exit, console) = run_on_ports("hyperv", &program, |config| {
                config.hyperv = hyperv;
            });
            assert_eq!(exit, VmExit::Shutdown);
            assert_eq!(console, sent, "guest with hyperv {hyperv}");
        }

        // A write of the reset MSR, not offered in the leaves, faults in
        // the guest on a host enforcing them instead of resetting here.
        let kvm = kvm_ioctls::Kvm::new().unwrap();
        if kvm.check_extension_raw(u64::from(kvm_bindings::KVM_CAP_HYPERV_ENFORCE_CPUID)) > 0 {
            const RESET_MSR: u32 = 0x4000_0003;
            let [b0, b1, b2, b3] = RESET_MSR.to_le_bytes();
            let reset = [
                0xb9, b0, b1, b2, b3, // mov ecx, RESET_MSR
                0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
                0x31, 0xd2, // xor edx, edx
                0x0f, 0x30, // wrmsr
                0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
                0xb0, 0x79, // mov al, 'y'
                0xee, // out dx, al
                0x0f, 0x0b, // ud2
            ];
            let (exit, console) = run_on_ports("hyperv-enforce", &reset, |config| {
                config.hyperv = true;
            });
            assert_eq!(exit, VmExit::Shutdown);
            assert!(console.is_empty(), "unoffered reset MSR faulted in guest");
        }
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_cpuid_reports_address_width_limit() {
        // Guest sends the physical address width of CPUID leaf 0x80000008.
        let program = [
            0xb8, 0x08, 0x00, 0x00, 0x80, // mov eax, 0x80000008
            0x0f, 0xa2, // cpuid
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xee, // out dx, al
            0x0f, 0x0b, // ud2
        ];
        let (exit, console) = run_on_ports("phys-bits", &program, |config| {
            config.max_phys_bits = Some(36);
        });
        assert_eq!(exit, VmExit::Shutdown);
        assert_eq!(console, [36]);
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_reject_ram_above_address_width() {
        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let image = std::env::temp_dir().join(format!("lingcore-width-{}", std::process::id()));
        std::fs::write(&image, bzimage(&[0u8; 0x200])).expect("write the kernel image");
        let config = Config {
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            // RAM past 3 GiB goes above 4 GiB.
            memory: (3 << 30) + (16 << 20),
            max_phys_bits: Some(32),
            confine: None,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let made = Machine::new(&hv, &config, Vec::new());
        std::fs::remove_file(&image).expect("remove the kernel image");
        assert!(matches!(made, Err(Error::PhysicalAddressWidth(_))));
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_pci_bus_placed_by_switch() {
        // Guest reads vendor and device ID of PCI device 1 through the
        // configuration ports and sends the four bytes to the console. With
        // no bus the ports read all ones.
        let program = [
            0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
            0xb8, 0x00, 0x08, 0x00, 0x80, // mov eax, 0x80000800
            0xef, // out dx, eax
            0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
            0xed, // in eax, dx
            0x89, 0xc1, // mov ecx, eax
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0x0f, 0x0b, // ud2
        ];
        // Device 1 is the entropy source on the virtio PCI transport.
        for (pci, read) in [
            (Switch::On, [0xf4, 0x1a, 0x44, 0x10]),
            (Switch::Auto, [0xff; 4]),
            (Switch::Off, [0xff; 4]),
        ] {
            let (exit, console) = run_on_ports("pci", &program, |config| config.pci = pci);
            assert_eq!(exit, VmExit::Shutdown);
            assert_eq!(console, read, "guest read other IDs with {pci:?}");
        }
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_mmio_disk_beside_pci_bus() {
        // A firmware reads the magic of the first virtio register block,
        // the disk asked onto MMIO, then powers off. Blocks of a guest with a
        // PCI bus start above its ECAM room.
        use std::io;
        use std::sync::{Arc, Mutex};

        use crate::boot::pvh::tests::firmware;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// Sink for the test to read back after the run.
        #[derive(Clone)]
        struct Tap(Arc<Mutex<Vec<u8>>>);

        impl Write for Tap {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let program = [
            0xa1, 0x00, 0x00, 0x00, 0xf8, // mov eax, [0xf8000000]
            0x89, 0xc1, // mov ecx, eax
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xba, 0x00, 0x06, 0x00, 0x00, // mov edx, 0x600
            0xb0, 0x34, // mov al, 0x34
            0xee, // out dx, al
            0xf4, // hlt
        ];
        let id = std::process::id();
        let image = std::env::temp_dir().join(format!("lingcore-mmio-firmware-{id}"));
        std::fs::write(&image, firmware(&program, 0x10_0000, Some(0x10_0000)))
            .expect("write the firmware image");
        let disk = std::env::temp_dir().join(format!("lingcore-mmio-disk-{id}"));
        std::fs::write(&disk, vec![0u8; 1 << 20]).expect("write the disk");

        let console = Tap(Arc::new(Mutex::new(Vec::new())));
        let config = Config {
            vcpus: 1,
            payload: Payload::Firmware {
                image: image.clone(),
            },
            disks: vec![Disk {
                transport: Transport::Mmio,
                ..Disk::writable(&disk)
            }],
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, console.clone()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the firmware image");

        machine.start().expect("start");
        assert_eq!(machine.wait().expect("run"), VmExit::Shutdown);
        std::fs::remove_file(&disk).expect("remove the disk");
        assert_eq!(
            console.0.lock().unwrap().as_slice(),
            b"virt",
            "no virtio register block above the ECAM room"
        );
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_reject_pci_transport_without_bus() {
        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let id = std::process::id();
        let image = std::env::temp_dir().join(format!("lingcore-no-bus-{id}"));
        std::fs::write(&image, bzimage(&[0u8; 0x200])).expect("write the kernel image");
        let disk = std::env::temp_dir().join(format!("lingcore-no-bus-disk-{id}"));
        std::fs::write(&disk, vec![0u8; 1 << 20]).expect("write the disk");
        let config = Config {
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            disks: vec![Disk {
                transport: Transport::Pci,
                ..Disk::writable(&disk)
            }],
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let made = Machine::new(&hv, &config, Vec::new());
        std::fs::remove_file(&image).expect("remove the kernel image");
        std::fs::remove_file(&disk).expect("remove the disk");
        assert!(matches!(made, Err(Error::NoPciBus)));
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_firmware_entered_by_pvh_protocol() {
        // Make sure a firmware runs 32-bit code with the start info at `ebx`.
        use std::io;
        use std::sync::{Arc, Mutex};

        use crate::boot::pvh::tests::firmware;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// Sink for the test to read back after the run.
        #[derive(Clone)]
        struct Tap(Arc<Mutex<Vec<u8>>>);

        impl Write for Tap {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // 32-bit code. It sends the first byte of the start info at `ebx`
        // and its count of memory map entries, then vendor and device ID of
        // PCI device 1 read through the configuration ports, and writes a
        // power-off to the shutdown device.
        let program = [
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0x8a, 0x03, // mov al, [ebx]
            0xee, // out dx, al
            0x8a, 0x43, 0x30, // mov al, [ebx + 48]
            0xee, // out dx, al
            0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
            0xb8, 0x00, 0x08, 0x00, 0x80, // mov eax, 0x80000800
            0xef, // out dx, eax
            0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
            0xed, // in eax, dx
            0x89, 0xc1, // mov ecx, eax
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xc1, 0xe9, 0x08, // shr ecx, 8
            0x88, 0xc8, 0xee, // mov al, cl / out dx, al
            0xba, 0x00, 0x06, 0x00, 0x00, // mov edx, 0x600
            0xb0, 0x34, // mov al, 0x34
            0xee, // out dx, al
            0xf4, // hlt
        ];
        let image = std::env::temp_dir().join(format!("lingcore-firmware-{}", std::process::id()));
        std::fs::write(&image, firmware(&program, 0x10_0000, Some(0x10_0000)))
            .expect("write the firmware image");

        let console = Tap(Arc::new(Mutex::new(Vec::new())));
        let config = Config {
            vcpus: 1,
            // With `Trap` a syscall missed by the allowlists ends the test with
            // `SIGSYS`.
            confine: Some(Refusal::Trap),
            payload: Payload::Firmware {
                image: image.clone(),
            },
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, console.clone()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the firmware image");

        machine.start().expect("start");
        assert_eq!(machine.wait().expect("run"), VmExit::Shutdown);
        // Magic of the start info opens with 0x78. The map names RAM below
        // the firmware, RAM above it and the ECAM room of the PCI bus present
        // a firmware has by default. Device 1 on it is the entropy source,
        // vendor 0x1af4 and device 0x1044.
        assert_eq!(
            console.0.lock().unwrap().as_slice(),
            [0x78, 3, 0xf4, 0x1a, 0x44, 0x10],
            "firmware read other bytes"
        );
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_unread_console_leaves_vcpu_running() {
        // A guest writing the console to a pipe left unread still pauses,
        // resumes and stops.
        use std::time::Duration;

        use crate::boot::bzimage::tests::bzimage;
        use crate::console::Output;
        use crate::hv::backend::kvm::hypervisor::KvmHv;
        use crate::test_utils::pipe;

        // Write a byte to the UART in a loop.
        let program = [
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xb0, 0x78, // mov al, 'x'
            0xee, // out dx, al
            0xeb, 0xfb, // jmp back to the mov
        ];
        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&program);

        let image = std::env::temp_dir().join(format!("lingcore-unread-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        // A small pipe fills sooner.
        let (_reader, writer, _) = pipe();
        let output = Output::new(writer).expect("output");
        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: "console=ttyS0".to_string(),
            },
            // With `Trap` a syscall missed by the allowlists ends the test with
            // `SIGSYS`.
            confine: Some(Refusal::Trap),
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, output.backlog()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        machine.start().expect("start the guest");
        // Guest fills the pipe in about 0.1 s.
        std::thread::sleep(Duration::from_secs(1));
        machine.pause().expect("pause the guest");
        machine.resume().expect("resume the guest");
        std::thread::sleep(Duration::from_millis(100));
        machine.pause().expect("pause the guest again");
        machine.stop().expect("stop the guest");
        assert_eq!(machine.wait().expect("wait"), VmExit::Interrupted);
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_channel_sockets_go_with_machine() {
        // Sockets of the channel go with the machine, or with its refusal.
        use std::os::unix::net::UnixListener;

        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&[0x0f, 0x0b]); // ud2
        let image = std::env::temp_dir().join(format!("lingcore-channel-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");
        let at = std::env::temp_dir().join(format!("lingcore-sockets-{}", std::process::id()));
        std::fs::create_dir_all(&at).expect("make the directory");

        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            confine: None,
            memory: 16 << 20,
            channel: Some(Channel {
                cid: 3,
                ports: Ports::Prefix(at.join("vs")),
                transport: Transport::Auto,
            }),
            ..Default::default()
        };
        let machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        assert!(at.join("vs").exists(), "the prefix was not bound");
        // Threads of the guest hold an endpoint with no socket to remove.
        assert_eq!(
            machine._channel_sockets.len(),
            1,
            "the prefix stayed with the endpoint"
        );
        drop(machine);
        assert!(!at.join("vs").exists(), "the prefix was left behind");

        // Assembly refused past the channel removes the prefix.
        config.network = Some(Network {
            link: Link::Socket(at.join("absent")),
            mac: None,
            pcap: None,
            metadata: None,
            transport: Transport::Auto,
        });
        assert!(Machine::new(&hv, &config, Vec::new()).is_err());
        assert!(!at.join("vs").exists(), "a refused guest left its prefix");

        // Named ports go with the machine as well.
        config.network = None;
        config.channel = Some(Channel {
            cid: 3,
            ports: Ports::Named(vec![(5000, at.join("first"), Reach::Listen)]),
            transport: Transport::Auto,
        });
        let machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        assert_eq!(
            machine._channel_sockets.len(),
            1,
            "the port stayed with the endpoint"
        );
        drop(machine);
        assert!(!at.join("first").exists(), "the port was left behind");

        // Refused port takes the ports bound before it along.
        let _held = UnixListener::bind(at.join("held")).expect("bind the name first");
        config.channel = Some(Channel {
            cid: 3,
            ports: Ports::Named(vec![
                (5000, at.join("first"), Reach::Listen),
                (5001, at.join("held"), Reach::Listen),
            ]),
            transport: Transport::Auto,
        });
        assert!(matches!(
            Machine::new(&hv, &config, Vec::new()),
            Err(Error::Channel(_))
        ));
        assert!(
            !at.join("first").exists(),
            "a port before the refused one was left"
        );
        assert!(
            at.join("held").exists(),
            "socket of another process was removed"
        );

        std::fs::remove_file(&image).expect("remove the kernel image");
        std::fs::remove_dir_all(&at).expect("remove the directory");
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_dirty_capture_writes_marked_pages() {
        // First capture holds the pages the loader wrote. Marks are kept,
        // so the second holds the same. One more write adds that page.
        use std::os::unix::fs::MetadataExt;

        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// `hlt` in a loop, the guest writes no memory.
        const IDLE: [u8; 3] = [0xf4, 0xeb, 0xfd];
        const RAM: u64 = 16 << 20;

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&IDLE);
        let image = std::env::temp_dir().join(format!("lingcore-dirty-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");
        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            confine: None,
            memory: RAM,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");
        machine.start().expect("start the guest");
        machine.pause().expect("pause the guest");

        let capture = |tag: &str| {
            let path =
                std::env::temp_dir().join(format!("lingcore-delta-{tag}-{}", std::process::id()));
            let mut out = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .expect("open the delta");
            machine
                .write_dirty(&mut out)
                .expect("write the dirty pages");
            let held = out.metadata().expect("measure").blocks() * 512;
            assert_eq!(out.metadata().expect("measure").len(), RAM);
            std::fs::remove_file(&path).expect("remove the delta");
            held
        };
        let loaded = capture("loaded");
        assert!(loaded > 0, "loader wrote no page");
        assert_eq!(capture("again"), loaded, "log was emptied by a capture");
        machine.ram.write(RAM - 4096, &[1]).expect("write one page");
        let one = capture("one");
        assert!(
            (loaded + 4096..loaded + IMAGE_CHUNK as u64).contains(&one),
            "one page took {} bytes",
            one - loaded
        );

        machine.stop().expect("stop");
        machine.wait().expect("wait");
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_capture_restored_with_same_hyperv() {
        // A guest with the Hyper-V interface is captured, then restored onto
        // a guest with it and refused by one without it.
        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// `hlt` in a loop.
        const IDLE: [u8; 3] = [0xf4, 0xeb, 0xfd];

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&IDLE);
        let image =
            std::env::temp_dir().join(format!("lingcore-hyperv-restore-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");
        let config = |hyperv| Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            confine: None,
            memory: 16 << 20,
            hyperv,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config(true), Vec::new()).expect("assemble");
        machine.start().expect("start the guest");
        machine.pause().expect("pause the guest");
        let snapshot = machine.capture().expect("capture");
        machine.stop().expect("stop");
        machine.wait().expect("wait");

        let mut without = Machine::new(&hv, &config(false), Vec::new()).expect("assemble");
        assert!(matches!(
            without.restore(&snapshot),
            Err(Error::SnapshotShape)
        ));
        let mut with = Machine::new(&hv, &config(true), Vec::new()).expect("assemble");
        std::fs::remove_file(&image).expect("remove the kernel image");
        with.restore(&snapshot)
            .expect("restore onto a guest with it");
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_pause_and_resume() {
        // Output stops while paused, state is readable, and resume works.
        use std::io;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// Sink which counts the bytes written.
        #[derive(Clone)]
        struct Counter(Arc<Mutex<usize>>);

        impl Counter {
            fn sent(&self) -> usize {
                *self.0.lock().unwrap()
            }
        }

        impl Write for Counter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                *self.0.lock().unwrap() += buf.len();
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // Write a byte to the UART in a loop.
        let program = [
            0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
            0xb0, 0x78, // mov al, 'x'
            0xee, // out dx, al
            0xeb, 0xfb, // jmp back to the mov
        ];
        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&program);

        let image = std::env::temp_dir().join(format!("lingcore-hold-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let console = Counter(Arc::new(Mutex::new(0)));
        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: "console=ttyS0".to_string(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, console.clone()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        machine.start().expect("start the guest");
        assert_eq!(machine.state(), State::Running);

        // Wait for output before pausing, so that a count which stops moving
        // means the pause, not a slow start.
        let deadline = Instant::now() + Duration::from_secs(10);
        while console.sent() == 0 {
            assert!(
                Instant::now() < deadline,
                "guest produced no output in 10 s"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        machine.pause().expect("pause the guest");
        assert_eq!(machine.state(), State::Paused);

        // `pause` returns once each thread is parked, not before.
        assert_eq!(
            machine.orders.standing.lock().unwrap().parked,
            machine.threads.len() + machine.device_threads.len(),
            "pause returned with thread not parked yet"
        );

        // Running guest writes thousands of bytes in 100 ms.
        let held = console.sent();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(console.sent(), held, "paused guest kept writing");

        machine.resume().expect("resume the guest");
        assert_eq!(machine.state(), State::Running);
        let deadline = Instant::now() + Duration::from_secs(10);
        while console.sent() == held {
            assert!(Instant::now() < deadline, "resumed guest stayed still");
            std::thread::sleep(Duration::from_millis(5));
        }

        // Paused guest can be read, running one is refused.
        machine.pause().expect("pause the guest again");
        let (processors, devices) = machine.read_state().expect("read the paused guest");
        assert_eq!(processors.len(), usize::from(config.vcpus));
        assert!(
            !processors[0].data.is_empty(),
            "state blob of vCPU 0 is empty"
        );
        assert_eq!(
            devices.len(),
            4,
            "console, keyboard controller, shutdown device and entropy source"
        );
        assert!(
            devices
                .iter()
                .any(|blob| { blob.as_ref().is_some_and(|blob| blob.kind == "serial") }),
            "no blob of kind serial among them"
        );
        machine.resume().expect("resume the guest again");
        assert!(
            machine.read_state().is_err(),
            "read_state passed on a running guest"
        );

        machine.stop().expect("stop the guest");
        assert_eq!(machine.wait().expect("wait"), VmExit::Interrupted);
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_stop_spinning_guest() {
        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// `jmp` to itself, guest spins without any exit.
        const SPIN: [u8; 2] = [0xeb, 0xfe];

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&SPIN);
        let image = std::env::temp_dir().join(format!("lingcore-spin-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: "console=ttyS0".to_string(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        machine.start().expect("start the guest");
        // Guest spins inside `run`, so only a stop ends it. One `stop` is
        // enough, the `Stopper` covers a thread outside `run` and the signal
        // covers one inside.
        machine.stop().expect("stop the guest");
        assert_eq!(
            machine.wait().expect("wait"),
            VmExit::Interrupted,
            "run did not end on the kick"
        );
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_reject_bad_transition() {
        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// `ud2` triple faults with the empty IDT, run ends in `Shutdown`.
        const FAULT: [u8; 2] = [0x0f, 0x0b];

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&FAULT);
        let image = std::env::temp_dir().join(format!("lingcore-state-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        // Before `start` there is no thread to stop or to wait on.
        assert_eq!(machine.state(), State::Created);
        assert!(matches!(machine.wait(), Err(Error::BadTransition { .. })));
        assert!(matches!(machine.stop(), Err(Error::BadTransition { .. })));

        machine.start().expect("start");
        assert_eq!(machine.state(), State::Running);
        // Second `start` would drop the handles of the first threads.
        assert!(matches!(machine.start(), Err(Error::BadTransition { .. })));
        // `resume` of a running guest passes and changes nothing.
        machine.resume().expect("resume a running guest");
        assert_eq!(machine.state(), State::Running);

        assert_eq!(machine.wait().expect("wait"), VmExit::Shutdown);
        assert_eq!(machine.state(), State::Shutdown);
        assert!(matches!(machine.wait(), Err(Error::BadTransition { .. })));
        assert!(matches!(machine.stop(), Err(Error::BadTransition { .. })));
    }

    #[cfg(all(feature = "kvm", target_os = "linux"))]
    #[test]
    fn test_all_vcpus_exit_on_first_stop() {
        use crate::boot::bzimage::tests::bzimage;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        /// `ud2` triple faults with the empty IDT, run ends in `Shutdown`.
        const FAULT: [u8; 2] = [0x0f, 0x0b];
        const VCPUS: u16 = 4;

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&FAULT);
        let image = std::env::temp_dir().join(format!("lingcore-smp-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let config = Config {
            vcpus: VCPUS,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        let hv = KvmHv::new().expect("open /dev/kvm");
        let mut machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");

        machine.start().expect("start");
        assert_eq!(
            machine.threads.len(),
            usize::from(VCPUS),
            "vCPU left unstarted"
        );

        // Only vCPU 0 runs, the rest wait for an INIT which is not sent.
        // `wait` runs on its own thread so that a hang fails on the timeout
        // below.
        let reason = std::sync::Arc::new(std::sync::Mutex::new(None));
        let sink = std::sync::Arc::clone(&reason);
        let (sender, waited) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _sender = sender;
            let mut machine = machine;
            let exit = machine.wait();
            *sink.lock().unwrap() = Some((exit, machine.state()));
        });
        assert!(
            matches!(
                waited.recv_timeout(std::time::Duration::from_secs(20)),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
            ),
            "wait did not return in 20 s"
        );

        let (exit, state) = reason.lock().unwrap().take().expect("reason");
        assert_eq!(
            exit.expect("wait"),
            VmExit::Shutdown,
            "run did not end on the fault"
        );
        assert_eq!(state, State::Shutdown);
    }
}
