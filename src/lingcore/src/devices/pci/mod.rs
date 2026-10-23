// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! PCI bus of a guest booted through firmware. The configuration space of
//! a device is reached through the port pair at `0xcf8` or the ECAM window,
//! and the guest places its BARs in the windows of the bus.

pub mod msix;
#[cfg(all(feature = "vfio", target_os = "linux", target_arch = "x86_64"))]
pub mod vfio;

use std::io;

use crate::devices::bus::floating;
use crate::devices::{Blob, Device, Error, Result, Shared};
use crate::hv::vcpu::VmExit;

/// Bytes of the configuration space of a device. The extended space of
/// PCI Express reads as zero.
const CONFIGURATION_SIZE: usize = 0x100;

/// Devices on a bus, as the device number is five bits wide.
const DEVICES: usize = 32;

const VENDOR_ID: usize = 0x00;
const DEVICE_ID: usize = 0x02;
const COMMAND: usize = 0x04;
const STATUS: usize = 0x06;
const REVISION_ID: usize = 0x08;
const SUBCLASS: usize = 0x0a;
const CLASS: usize = 0x0b;
const CACHE_LINE_SIZE: usize = 0x0c;
const BAR0: usize = 0x10;
const SUBSYSTEM_VENDOR_ID: usize = 0x2c;
const SUBSYSTEM_ID: usize = 0x2e;
const CAPABILITIES_POINTER: usize = 0x34;
const INTERRUPT_LINE: usize = 0x3c;
const FIRST_CAPABILITY: usize = 0x40;

/// `Command` bit `Memory Space Enable`. A device decodes its BAR once the
/// guest sets it.
const COMMAND_MEMORY: u32 = 1 << 1;
/// `Command` bits a guest may write, the enables of I/O space, memory
/// space and bus master, and `Interrupt Disable`.
const COMMAND_WRITABLE: u16 = 0x0407;
/// `Status` bit `Capabilities List`, set when the pointer at `0x34` is
/// valid.
const STATUS_CAPABILITIES: u8 = 1 << 4;

/// Revision of each device. Windows names an installed device by its
/// revision as well, so it stays at 1.
const REVISION: u8 = 1;

/// Vendor ID of the host bridge, Intel.
const ROOT_VENDOR: u16 = 0x8086;
/// Device ID of the host bridge. `CLOUDHV.fd` identifies the platform
/// from this ID.
const ROOT_DEVICE: u16 = 0x0d57;
/// Class of a bridge, and subclass zero is a host bridge.
const ROOT_CLASS: u8 = 0x06;

/// `CONFIG_ADDRESS` bit `Enable`. `CONFIG_DATA` reaches the configuration
/// space only while it is set.
const ADDRESS_ENABLE: u32 = 1 << 31;
/// Offset of `CONFIG_DATA` from `CONFIG_ADDRESS`.
const CONFIG_DATA: u64 = 4;

const BUS_KIND: &str = "pci";
const ROOT_KIND: &str = "pci-root";
const IO_KIND: &str = "pci-config-io";
/// Layout version of the states in this file. A blob of another version is
/// reported as `WrongVersion`.
const STATE_VERSION: u32 = 1;

/// Device on the PCI bus. `read_bar` and `write_bar` reach the BARs that
/// `bars` names, at an offset from the start of the BAR. They default to
/// `Device::read` and `Device::write`, for a device with one BAR.
pub trait PciDevice: Device {
    /// Returns a read of `size` bytes at `offset` of the configuration space.
    fn read_config(&mut self, offset: u64, size: u8) -> u32;

    /// Handle a write of `size` bytes at `offset` of the configuration space.
    fn write_config(&mut self, offset: u64, size: u8, value: u32) -> io::Result<()>;

    /// Returns the BARs the device decodes, by default none.
    fn bars(&self) -> Vec<PciBar> {
        Vec::new()
    }

    /// Returns a read of `size` bytes at `offset` of BAR `bar`.
    fn read_bar(&mut self, _bar: u8, offset: u64, size: u8) -> u64 {
        self.read(offset, size)
    }

    /// Handle a write of `size` bytes at `offset` of BAR `bar`.
    fn write_bar(
        &mut self,
        _bar: u8,
        offset: u64,
        size: u8,
        value: u64,
    ) -> io::Result<Option<VmExit>> {
        self.write(offset, size, value)
    }
}

/// BAR a device decodes, a range of guest memory or of ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciBar {
    /// Index of the BAR register, 6 for the expansion ROM.
    pub index: u8,
    /// Base address in guest memory or port space.
    pub address: u64,
    /// Size of the range in bytes.
    pub size: u64,
    /// Set for a port range, clear for a memory range.
    pub io: bool,
}

impl<D: PciDevice> PciDevice for Shared<D> {
    fn read_config(&mut self, offset: u64, size: u8) -> u32 {
        self.with(|device| device.read_config(offset, size))
    }

    fn write_config(&mut self, offset: u64, size: u8, value: u32) -> io::Result<()> {
        self.with(|device| device.write_config(offset, size, value))
    }

    fn bars(&self) -> Vec<PciBar> {
        self.with(|device| device.bars())
    }

    fn read_bar(&mut self, bar: u8, offset: u64, size: u8) -> u64 {
        self.with(|device| device.read_bar(bar, offset, size))
    }

    fn write_bar(
        &mut self,
        bar: u8,
        offset: u64,
        size: u8,
        value: u64,
    ) -> io::Result<Option<VmExit>> {
        self.with(|device| device.write_bar(bar, offset, size, value))
    }
}

/// Configuration space of a device, the type 0 header with at most one
/// memory BAR and the capabilities behind it.
pub struct PciConfiguration {
    registers: [u8; CONFIGURATION_SIZE],
    writable_bits: [u8; CONFIGURATION_SIZE],
    /// Size of the BAR, zero without one.
    bar_size: u32,
    /// Offset of the capability added last.
    last_capability: Option<usize>,
    /// Offset at which the next capability is added.
    next_capability: usize,
}

impl PciConfiguration {
    /// Create the header of a device with these IDs and class code.
    pub fn new(
        vendor: u16,
        device: u16,
        class: u8,
        subclass: u8,
        subsystem_vendor: u16,
        subsystem: u16,
    ) -> Self {
        let mut configuration = PciConfiguration {
            registers: [0; CONFIGURATION_SIZE],
            writable_bits: [0; CONFIGURATION_SIZE],
            bar_size: 0,
            last_capability: None,
            next_capability: FIRST_CAPABILITY,
        };
        configuration.set_word(VENDOR_ID, vendor);
        configuration.set_word(DEVICE_ID, device);
        configuration.registers[REVISION_ID] = REVISION;
        configuration.registers[SUBCLASS] = subclass;
        configuration.registers[CLASS] = class;
        configuration.set_word(SUBSYSTEM_VENDOR_ID, subsystem_vendor);
        configuration.set_word(SUBSYSTEM_ID, subsystem);
        configuration.writable_bits[COMMAND..COMMAND + 2]
            .copy_from_slice(&COMMAND_WRITABLE.to_le_bytes());
        // The guest reads back what it writes to these two, and no device
        // reads them.
        configuration.writable_bits[CACHE_LINE_SIZE] = 0xff;
        configuration.writable_bits[INTERRUPT_LINE] = 0xff;
        configuration
    }

    /// Write `value` at `offset`, low byte first.
    fn set_word(&mut self, offset: usize, value: u16) {
        self.registers[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    /// Add a 32-bit memory BAR of `size` bytes, a power of two, as BAR 0.
    /// The guest reads the size back from the bits it can not write.
    pub fn add_memory_bar(&mut self, size: u32) {
        self.bar_size = size;
        self.writable_bits[BAR0..BAR0 + 4].copy_from_slice(&(!(size - 1)).to_le_bytes());
    }

    /// Add a capability with `id` after the ones added before, `body`
    /// holding the bytes after its next pointer. Returns its offset.
    pub fn add_capability(&mut self, id: u8, body: &[u8]) -> usize {
        let at = self.next_capability;
        match self.last_capability {
            Some(last) => self.registers[last + 1] = at as u8,
            None => {
                self.registers[CAPABILITIES_POINTER] = at as u8;
                self.registers[STATUS] |= STATUS_CAPABILITIES;
            }
        }
        self.registers[at] = id;
        self.registers[at + 2..at + 2 + body.len()].copy_from_slice(body);
        self.last_capability = Some(at);
        self.next_capability = (at + 2 + body.len()).next_multiple_of(4);
        at
    }

    /// Let the guest write `bits` of the byte at `offset`.
    pub fn set_writable(&mut self, offset: usize, bits: u8) {
        self.writable_bits[offset] = bits;
    }

    /// Returns a read of `size` bytes at `offset`. Bytes past the header
    /// and the capabilities read as zero.
    pub fn read(&self, offset: u64, size: u8) -> u32 {
        let mut value = 0u32;
        for index in 0..u64::from(size.min(4)) {
            let at = (offset + index) as usize;
            if at >= CONFIGURATION_SIZE {
                break;
            }
            value |= u32::from(self.registers[at]) << (index * 8);
        }
        value
    }

    /// Handle a write of `size` bytes at `offset`. Only the writable bits
    /// take the value.
    pub fn write(&mut self, offset: u64, size: u8, value: u32) {
        for index in 0..u64::from(size.min(4)) {
            let at = (offset + index) as usize;
            if at >= CONFIGURATION_SIZE {
                break;
            }
            let byte = (value >> (index * 8)) as u8;
            let writable = self.writable_bits[at];
            self.registers[at] = (self.registers[at] & !writable) | (byte & writable);
        }
    }

    /// Returns the BAR for `PciDevice::bars`, none without a BAR or with
    /// `Memory Space Enable` clear.
    pub fn bars(&self) -> Vec<PciBar> {
        if self.bar_size == 0 || self.read(COMMAND as u64, 2) & COMMAND_MEMORY == 0 {
            return Vec::new();
        }
        let at = self.read(BAR0 as u64, 4);
        vec![PciBar {
            index: 0,
            address: u64::from(at),
            size: u64::from(self.bar_size),
            io: false,
        }]
    }

    /// Returns the registers, for a capture.
    pub fn registers(&self) -> Vec<u8> {
        self.registers.to_vec()
    }

    /// Restore the bits a guest may write from `registers` of a capture.
    /// The rest is the same on each build of the device.
    pub fn restore(&mut self, registers: &[u8]) -> Result<()> {
        if registers.len() != CONFIGURATION_SIZE {
            return Err(Error::State);
        }
        for (at, saved) in registers.iter().enumerate() {
            let writable = self.writable_bits[at];
            self.registers[at] = (self.registers[at] & !writable) | (saved & writable);
        }
        Ok(())
    }
}

/// Registers of the host bridge, encoded as `Blob::data` through
/// serde_json.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct RootState {
    registers: Vec<u8>,
}

/// Host bridge, device 0 of the bus. The firmware reads the platform from
/// its IDs, and it decodes no memory.
pub struct PciRoot {
    configuration: PciConfiguration,
}

impl PciRoot {
    /// Create the host bridge.
    pub fn new() -> Self {
        PciRoot {
            configuration: PciConfiguration::new(ROOT_VENDOR, ROOT_DEVICE, ROOT_CLASS, 0, 0, 0),
        }
    }
}

impl Default for PciRoot {
    fn default() -> Self {
        PciRoot::new()
    }
}

impl Device for PciRoot {
    fn read(&mut self, _offset: u64, size: u8) -> u64 {
        floating(size)
    }

    fn write(&mut self, _offset: u64, _size: u8, _value: u64) -> io::Result<Option<VmExit>> {
        Ok(None)
    }

    fn capture(&self) -> Result<Option<Blob>> {
        let state = RootState {
            registers: self.configuration.registers(),
        };
        let data = serde_json::to_vec(&state).map_err(|_| Error::State)?;
        Ok(Some(Blob {
            kind: ROOT_KIND.to_string(),
            version: STATE_VERSION,
            data,
        }))
    }

    fn restore(&mut self, blob: &Blob) -> Result<()> {
        check(blob, ROOT_KIND)?;
        let state: RootState = serde_json::from_slice(&blob.data).map_err(|_| Error::State)?;
        self.configuration.restore(&state.registers)
    }
}

impl PciDevice for PciRoot {
    fn read_config(&mut self, offset: u64, size: u8) -> u32 {
        self.configuration.read(offset, size)
    }

    fn write_config(&mut self, offset: u64, size: u8, value: u32) -> io::Result<()> {
        self.configuration.write(offset, size, value);
        Ok(())
    }
}

/// Returns `WrongState` or `WrongVersion` unless `blob` is of `kind` and
/// of the layout version this file reads.
fn check(blob: &Blob, kind: &'static str) -> Result<()> {
    if blob.kind != kind {
        return Err(Error::WrongState {
            found: blob.kind.clone(),
            wanted: kind,
        });
    }
    if blob.version != STATE_VERSION {
        return Err(Error::WrongVersion {
            kind,
            version: blob.version,
        });
    }
    Ok(())
}

/// State of each device of the bus by device number, encoded as
/// `Blob::data` through serde_json.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct BusState {
    devices: Vec<Option<Blob>>,
}

/// PCI bus 0 of a guest, with one function per device number. As a
/// `Device` it covers the memory window of the bus, and an access goes to
/// the device whose BAR decodes its address.
pub struct PciBus {
    /// Guest address of the memory window.
    window: u64,
    /// Devices by device number, the host bridge first.
    devices: Vec<Box<dyn PciDevice>>,
    /// `PciDevice::bars` of each device, read again after each write to its
    /// configuration space. A read or write of the window then asks no
    /// device but the one decoding it.
    bars: Vec<Vec<PciBar>>,
}

impl PciBus {
    /// Create a bus with the host bridge on it. `window` is the guest
    /// address of the memory window of the bus.
    pub fn new(window: u64) -> Self {
        PciBus {
            window,
            devices: vec![Box::new(PciRoot::new())],
            bars: vec![Vec::new()],
        }
    }

    /// Add `device` at the next device number.
    pub fn add_device(&mut self, device: Box<dyn PciDevice>) -> Result<()> {
        if self.devices.len() == DEVICES {
            return Err(Error::BusFull);
        }
        self.bars.push(device.bars());
        self.devices.push(device);
        Ok(())
    }

    /// Returns a read of `size` bytes at `register` of configuration space
    /// of device number `device`. A number with no device reads as all
    /// ones.
    fn read_config(&mut self, device: usize, register: u64, size: u8) -> u64 {
        match self.devices.get_mut(device) {
            Some(device) => u64::from(device.read_config(register, size)),
            None => floating(size),
        }
    }

    /// Handle a write of `size` bytes at `register` of configuration space
    /// of device number `device`. A write to a number with no device is
    /// dropped.
    fn write_config(
        &mut self,
        device: usize,
        register: u64,
        size: u8,
        value: u32,
    ) -> io::Result<()> {
        let Some(found) = self.devices.get_mut(device) else {
            return Ok(());
        };
        found.write_config(register, size, value)?;
        // The write may have moved the BAR, or turned its decoding on or off.
        self.bars[device] = found.bars();
        Ok(())
    }

    /// Returns the device and BAR of space `io` decoding guest address `addr`,
    /// and the offset into the BAR.
    fn decoding(
        &mut self,
        addr: u64,
        size: u8,
        io: bool,
    ) -> Option<(&mut Box<dyn PciDevice>, u8, u64)> {
        for (device, bars) in self.bars.iter().enumerate() {
            for bar in bars {
                if bar.io == io
                    && addr >= bar.address
                    && (addr - bar.address)
                        .checked_add(u64::from(size))
                        .is_some_and(|end| end <= bar.size)
                {
                    return Some((&mut self.devices[device], bar.index, addr - bar.address));
                }
            }
        }
        None
    }

    fn read_address(&mut self, address: u64, size: u8, io: bool) -> u64 {
        match self.decoding(address, size, io) {
            Some((device, bar, offset)) => device.read_bar(bar, offset, size),
            None => floating(size),
        }
    }

    fn write_address(
        &mut self,
        address: u64,
        size: u8,
        value: u64,
        io: bool,
    ) -> io::Result<Option<VmExit>> {
        match self.decoding(address, size, io) {
            Some((device, bar, offset)) => device.write_bar(bar, offset, size, value),
            None => Ok(None),
        }
    }
}

/// Another window of memory or of ports of a PCI bus. It decodes
/// addresses, and it is not a function on the bus.
pub struct PciWindow {
    bus: Shared<PciBus>,
    base: u64,
    io: bool,
}

impl PciWindow {
    /// Create an address window of `bus` at `base`.
    pub fn new(bus: Shared<PciBus>, base: u64, io: bool) -> Self {
        Self { bus, base, io }
    }
}

impl Device for PciWindow {
    fn read(&mut self, offset: u64, size: u8) -> u64 {
        self.bus
            .with(|bus| bus.read_address(self.base + offset, size, self.io))
    }

    fn write(&mut self, offset: u64, size: u8, value: u64) -> io::Result<Option<VmExit>> {
        self.bus
            .with(|bus| bus.write_address(self.base + offset, size, value, self.io))
    }
}

/// Returns the device number `bus`, `device` and `function` name. `None`
/// unless the bus and the function are zero, as no device is on another.
fn device_number(bus: u64, device: u64, function: u64) -> Option<usize> {
    if bus != 0 || function != 0 {
        return None;
    }
    Some(device as usize)
}

impl Device for PciBus {
    fn read(&mut self, offset: u64, size: u8) -> u64 {
        self.read_address(self.window + offset, size, false)
    }

    fn write(&mut self, offset: u64, size: u8, value: u64) -> io::Result<Option<VmExit>> {
        self.write_address(self.window + offset, size, value, false)
    }

    fn capture(&self) -> Result<Option<Blob>> {
        let mut state = BusState::default();
        for device in &self.devices {
            state.devices.push(device.capture()?);
        }
        let data = serde_json::to_vec(&state).map_err(|_| Error::State)?;
        Ok(Some(Blob {
            kind: BUS_KIND.to_string(),
            version: STATE_VERSION,
            data,
        }))
    }

    /// Restore each device from the blob at its device number. A saved
    /// device absent from the bus is reported as `MissingDevice`; an
    /// extra device on the bus keeps its fresh state.
    fn restore(&mut self, blob: &Blob) -> Result<()> {
        check(blob, BUS_KIND)?;
        let state: BusState = serde_json::from_slice(&blob.data).map_err(|_| Error::State)?;
        if state.devices.len() > self.devices.len() {
            return match state.devices[self.devices.len()..].iter().flatten().next() {
                Some(saved) => Err(Error::MissingDevice {
                    kind: saved.kind.clone(),
                }),
                None => Err(Error::State),
            };
        }
        for (device, saved) in self.devices.iter_mut().zip(&state.devices) {
            if let Some(saved) = saved {
                device.restore(saved)?;
            }
        }
        for (bar, device) in self.bars.iter_mut().zip(&self.devices) {
            *bar = device.bars();
        }
        Ok(())
    }

    fn restored(&mut self) {
        for device in self.devices.iter_mut() {
            device.restored();
        }
    }
}

/// Address latch of the configuration ports, encoded as `Blob::data`
/// through serde_json.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct IoState {
    config_address: u32,
}

/// Configuration ports of the bus. `CONFIG_ADDRESS` at `0xcf8` names a
/// register, and `CONFIG_DATA` at `0xcfc` reads or writes it.
pub struct PciConfigIo {
    config_address: u32,
    pci_bus: Shared<PciBus>,
}

impl PciConfigIo {
    /// Create the configuration ports of `pci_bus`.
    pub fn new(pci_bus: Shared<PciBus>) -> Self {
        PciConfigIo {
            config_address: 0,
            pci_bus,
        }
    }

    /// Returns the device number and register the latch names, `None` with
    /// `Enable` clear or for a bus or function with no device.
    fn named(&self) -> Option<(usize, u64)> {
        if self.config_address & ADDRESS_ENABLE == 0 {
            return None;
        }
        let address = u64::from(self.config_address);
        let device = device_number(
            (address >> 16) & 0xff,
            (address >> 11) & 0x1f,
            (address >> 8) & 0x7,
        )?;
        Some((device, address & 0xfc))
    }
}

impl Device for PciConfigIo {
    fn read(&mut self, offset: u64, size: u8) -> u64 {
        if offset < CONFIG_DATA {
            return (u64::from(self.config_address) >> (offset * 8)) & floating(size);
        }
        let at = offset - CONFIG_DATA;
        let Some((device, register)) = self.named() else {
            return floating(size);
        };
        self.pci_bus
            .with(|pci_bus| pci_bus.read_config(device, register + at, size))
    }

    fn write(&mut self, offset: u64, size: u8, value: u64) -> io::Result<Option<VmExit>> {
        if offset < CONFIG_DATA {
            // A driver may write the latch one byte at a time. Bytes past
            // its end are dropped.
            for index in 0..u64::from(size.min(4)) {
                if offset + index >= CONFIG_DATA {
                    break;
                }
                let shift = (offset + index) * 8;
                let byte = ((value >> (index * 8)) & 0xff) as u32;
                self.config_address &= !(0xff << shift);
                self.config_address |= byte << shift;
            }
            return Ok(None);
        }
        let at = offset - CONFIG_DATA;
        let Some((device, register)) = self.named() else {
            return Ok(None);
        };
        self.pci_bus
            .with(|pci_bus| pci_bus.write_config(device, register + at, size, value as u32))?;
        Ok(None)
    }

    fn capture(&self) -> Result<Option<Blob>> {
        let state = IoState {
            config_address: self.config_address,
        };
        let data = serde_json::to_vec(&state).map_err(|_| Error::State)?;
        Ok(Some(Blob {
            kind: IO_KIND.to_string(),
            version: STATE_VERSION,
            data,
        }))
    }

    fn restore(&mut self, blob: &Blob) -> Result<()> {
        check(blob, IO_KIND)?;
        let state: IoState = serde_json::from_slice(&blob.data).map_err(|_| Error::State)?;
        self.config_address = state.config_address;
        Ok(())
    }
}

/// ECAM window of the bus, with 4 KiB of configuration space per function.
/// The bus, device and function are bits of the address.
pub struct PciConfigMmio {
    pci_bus: Shared<PciBus>,
}

impl PciConfigMmio {
    /// Create the ECAM window of `pci_bus`.
    pub fn new(pci_bus: Shared<PciBus>) -> Self {
        PciConfigMmio { pci_bus }
    }
}

/// Returns the device number and register of an ECAM offset, `None` for a
/// bus or function with no device.
fn ecam(offset: u64) -> Option<(usize, u64)> {
    let device = device_number(
        (offset >> 20) & 0xff,
        (offset >> 15) & 0x1f,
        (offset >> 12) & 0x7,
    )?;
    Some((device, offset & 0xfff))
}

impl Device for PciConfigMmio {
    fn read(&mut self, offset: u64, size: u8) -> u64 {
        let Some((device, register)) = ecam(offset) else {
            return floating(size);
        };
        self.pci_bus
            .with(|pci_bus| pci_bus.read_config(device, register, size))
    }

    fn write(&mut self, offset: u64, size: u8, value: u64) -> io::Result<Option<VmExit>> {
        let Some((device, register)) = ecam(offset) else {
            return Ok(None);
        };
        self.pci_bus
            .with(|pci_bus| pci_bus.write_config(device, register, size, value as u32))?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use crate::devices::pci::*;

    /// Guest address of the memory window in the tests.
    const WINDOW: u64 = 0xc000_0000;
    const BAR_SIZE: u32 = 0x1000;
    /// IDs of `Card`, with the vendor in the low word.
    const CARD_IDS: u32 = 0x1042_1af4;
    /// Vendor ID of Red Hat / Virtio devices.
    const VENDOR: u16 = 0x1af4;
    /// Virtio network device ID, also its subsystem ID.
    const DEVICE: u16 = 0x1042;
    /// Unclassified PCI class code.
    const CLASS_UNCLASSIFIED: u8 = 0xff;
    /// Vendor-specific PCI capability ID.
    const CAPABILITY_VENDOR: u8 = 0x09;
    /// MSI-X PCI capability ID.
    const CAPABILITY_MSIX: u8 = 0x11;

    /// Device with one BAR. A register behind it reads back the value
    /// written plus the offset of the read.
    struct Card {
        configuration: PciConfiguration,
        register: u64,
    }

    impl Card {
        fn new() -> Self {
            let mut configuration =
                PciConfiguration::new(VENDOR, DEVICE, CLASS_UNCLASSIFIED, 0, VENDOR, DEVICE);
            configuration.add_memory_bar(BAR_SIZE);
            Card {
                configuration,
                register: 0,
            }
        }
    }

    impl Device for Card {
        fn read(&mut self, offset: u64, _size: u8) -> u64 {
            self.register + offset
        }

        fn write(&mut self, _offset: u64, _size: u8, value: u64) -> io::Result<Option<VmExit>> {
            self.register = value;
            Ok(None)
        }

        fn capture(&self) -> Result<Option<Blob>> {
            Ok(Some(Blob {
                kind: "card".to_string(),
                version: 1,
                data: self.configuration.registers(),
            }))
        }

        fn restore(&mut self, blob: &Blob) -> Result<()> {
            self.configuration.restore(&blob.data)
        }
    }

    impl PciDevice for Card {
        fn read_config(&mut self, offset: u64, size: u8) -> u32 {
            self.configuration.read(offset, size)
        }

        fn write_config(&mut self, offset: u64, size: u8, value: u32) -> io::Result<()> {
            self.configuration.write(offset, size, value);
            Ok(())
        }

        fn bars(&self) -> Vec<PciBar> {
            self.configuration.bars()
        }
    }

    /// Bus with a `Card` as device 1, behind the host bridge.
    fn bus() -> Shared<PciBus> {
        let mut bus = PciBus::new(WINDOW);
        bus.add_device(Box::new(Card::new())).expect("device 1");
        Shared::new(bus)
    }

    /// ECAM offset of `register` of device `device` on bus 0.
    fn ecam_at(device: u64, register: u64) -> u64 {
        (device << 15) | register
    }

    /// Place the BAR of device 1 at `at` and let it decode memory, as the
    /// firmware does through the ECAM window.
    fn assign(ecam: &mut PciConfigMmio, at: u64) {
        ecam.write(ecam_at(1, BAR0 as u64), 4, at).expect("BAR");
        ecam.write(ecam_at(1, COMMAND as u64), 2, u64::from(COMMAND_MEMORY))
            .expect("command");
    }

    #[test]
    fn test_bar_reads_back_its_size() {
        let mut card = Card::new();
        // The firmware writes all ones and reads the size from the zero bits.
        card.write_config(BAR0 as u64, 4, u32::MAX).expect("BAR");
        assert_eq!(card.read_config(BAR0 as u64, 4), !(BAR_SIZE - 1));
        card.write_config(BAR0 as u64, 4, 0xc001_0000).expect("BAR");
        assert_eq!(card.read_config(BAR0 as u64, 4), 0xc001_0000);
    }

    #[test]
    fn test_bar_decoded_once_memory_space_enabled() {
        let mut card = Card::new();
        card.write_config(BAR0 as u64, 4, 0xc001_0000).expect("BAR");
        assert!(card.bars().is_empty(), "BAR decoded with memory space off");
        card.write_config(COMMAND as u64, 2, COMMAND_MEMORY)
            .expect("command");
        assert_eq!(
            card.bars(),
            [PciBar {
                index: 0,
                address: 0xc001_0000,
                size: u64::from(BAR_SIZE),
                io: false,
            }]
        );
    }

    #[test]
    fn test_read_only_registers_keep_value() {
        let mut card = Card::new();
        card.write_config(VENDOR_ID as u64, 4, 0).expect("IDs");
        assert_eq!(card.read_config(VENDOR_ID as u64, 4), CARD_IDS);
        // Of the command register only the bits of `COMMAND_WRITABLE` stay.
        card.write_config(COMMAND as u64, 2, 0xffff)
            .expect("command");
        assert_eq!(
            card.read_config(COMMAND as u64, 2),
            u32::from(COMMAND_WRITABLE)
        );
        // Bytes past the capabilities read as zero, as does the extended space.
        assert_eq!(card.read_config(0xf0, 4), 0);
        assert_eq!(card.read_config(0x100, 4), 0);
    }

    #[test]
    fn test_capabilities_linked_from_pointer() {
        let mut configuration =
            PciConfiguration::new(VENDOR, DEVICE, CLASS_UNCLASSIFIED, 0, VENDOR, DEVICE);
        assert_eq!(
            configuration.read(STATUS as u64, 1) & u32::from(STATUS_CAPABILITIES),
            0,
            "capability list reported with no capability"
        );
        let first = configuration.add_capability(CAPABILITY_VENDOR, &[5, 0xaa, 0xbb]);
        let second = configuration.add_capability(CAPABILITY_MSIX, &[1, 0]);
        assert_eq!(first, FIRST_CAPABILITY);
        // The second one starts on the next multiple of four bytes.
        assert_eq!(second, FIRST_CAPABILITY + 8);

        assert_ne!(
            configuration.read(STATUS as u64, 1) & u32::from(STATUS_CAPABILITIES),
            0
        );
        assert_eq!(
            configuration.read(CAPABILITIES_POINTER as u64, 1),
            first as u32
        );
        assert_eq!(configuration.read(first as u64, 1), 0x09);
        assert_eq!(configuration.read(first as u64 + 1, 1), second as u32);
        assert_eq!(configuration.read(first as u64 + 3, 2), 0xbbaa);
        assert_eq!(configuration.read(second as u64, 1), 0x11);
        assert_eq!(configuration.read(second as u64 + 1, 1), 0, "list goes on");
    }

    #[test]
    fn test_host_bridge_is_device_zero() {
        let mut ecam = PciConfigMmio::new(bus());
        let ids = u64::from(ROOT_DEVICE) << 16 | u64::from(ROOT_VENDOR);
        assert_eq!(ecam.read(ecam_at(0, 0), 4), ids);
        assert_eq!(
            ecam.read(ecam_at(0, CLASS as u64), 1),
            u64::from(ROOT_CLASS)
        );
    }

    #[test]
    fn test_ecam_reaches_function_zero_of_bus_zero() {
        let mut ecam = PciConfigMmio::new(bus());
        assert_eq!(ecam.read(ecam_at(1, 0), 4), u64::from(CARD_IDS));
        // A device number with no device, another function and another bus.
        assert_eq!(ecam.read(ecam_at(2, 0), 4), 0xffff_ffff);
        assert_eq!(ecam.read(ecam_at(1, 0) | (1 << 12), 4), 0xffff_ffff);
        assert_eq!(ecam.read(ecam_at(1, 0) | (1 << 20), 2), 0xffff);
        // A write to an absent device is dropped.
        ecam.write(ecam_at(2, COMMAND as u64), 2, 0x2)
            .expect("write to no device");
    }

    #[test]
    fn test_config_ports_reach_device() {
        let mut ports = PciConfigIo::new(bus());
        // Enable bit, bus 0, device 1, function 0, register 0.
        let address = u64::from(ADDRESS_ENABLE) | (1 << 11);
        ports.write(0, 4, address).expect("CONFIG_ADDRESS");
        assert_eq!(ports.read(0, 4), address, "latch does not read back");
        assert_eq!(ports.read(CONFIG_DATA, 4), u64::from(CARD_IDS));
        // One byte of the register, through an offset into `CONFIG_DATA`.
        assert_eq!(ports.read(CONFIG_DATA + 3, 1), u64::from(CARD_IDS >> 24));

        // The command register is named by one byte written to the latch.
        ports.write(0, 1, COMMAND as u64).expect("CONFIG_ADDRESS");
        ports
            .write(CONFIG_DATA, 2, u64::from(COMMAND_MEMORY))
            .expect("CONFIG_DATA");
        assert_eq!(ports.read(CONFIG_DATA, 2), u64::from(COMMAND_MEMORY));
    }

    #[test]
    fn test_config_ports_need_enable_bit() {
        let mut ports = PciConfigIo::new(bus());
        ports.write(0, 4, 1 << 11).expect("CONFIG_ADDRESS");
        assert_eq!(ports.read(CONFIG_DATA, 4), 0xffff_ffff);
        // A write does not reach the command register either.
        ports
            .write(0, 4, (1 << 11) | COMMAND as u64)
            .expect("latch");
        ports.write(CONFIG_DATA, 2, 0x2).expect("CONFIG_DATA");
        ports
            .write(0, 4, u64::from(ADDRESS_ENABLE) | (1 << 11) | COMMAND as u64)
            .expect("latch");
        assert_eq!(ports.read(CONFIG_DATA, 2), 0);
    }

    #[test]
    fn test_window_reaches_bar_of_device() {
        let pci = bus();
        let mut ecam = PciConfigMmio::new(pci.clone());
        let mut window = pci.clone();
        // No BAR is placed yet, so the window floats.
        assert_eq!(Device::read(&mut window, 0x1_0000, 4), 0xffff_ffff);

        assign(&mut ecam, WINDOW + 0x1_0000);
        Device::write(&mut window, 0x1_0000, 4, 0x55).expect("register");
        assert_eq!(Device::read(&mut window, 0x1_0008, 4), 0x55 + 8);
        // One byte past the BAR floats again.
        assert_eq!(
            Device::read(&mut window, 0x1_0000 + u64::from(BAR_SIZE), 1),
            0xff
        );

        // The guest moves the BAR, and the device follows it.
        ecam.write(ecam_at(1, BAR0 as u64), 4, WINDOW + 0x4_0000)
            .expect("BAR");
        assert_eq!(Device::read(&mut window, 0x1_0000, 4), 0xffff_ffff);
        assert_eq!(Device::read(&mut window, 0x4_0000, 4), 0x55);
    }

    #[test]
    fn test_capture_restore_bus_and_latch() {
        let pci = bus();
        let mut ecam = PciConfigMmio::new(pci.clone());
        assign(&mut ecam, WINDOW + 0x2_0000);
        let mut ports = PciConfigIo::new(pci.clone());
        ports.write(0, 4, 0x8000_0810).expect("CONFIG_ADDRESS");
        let devices = pci.capture().expect("capture").expect("blob");
        let latch = ports.capture().expect("capture").expect("blob");

        let mut fresh = bus();
        fresh.restore(&devices).expect("restore");
        let mut window = fresh.clone();
        Device::write(&mut window, 0x2_0000, 4, 7).expect("register");
        assert_eq!(
            Device::read(&mut window, 0x2_0000, 4),
            7,
            "BAR not restored"
        );
        let mut ports = PciConfigIo::new(fresh);
        ports.restore(&latch).expect("restore");
        assert_eq!(ports.read(0, 4), 0x8000_0810);
        // The latch names the BAR of device 1.
        assert_eq!(ports.read(CONFIG_DATA, 4), WINDOW + 0x2_0000);
    }

    #[test]
    fn test_restore_with_different_device_count() {
        let mut two_cards = PciBus::new(WINDOW);
        two_cards
            .add_device(Box::new(Card::new()))
            .expect("device 1");
        two_cards
            .add_device(Box::new(Card::new()))
            .expect("device 2");
        let devices = two_cards.capture().expect("capture").expect("blob");

        // A bus missing device 2 of the capture names the missing kind.
        let mut narrower = bus();
        assert!(matches!(
            narrower.restore(&devices),
            Err(Error::MissingDevice { kind }) if kind == "card"
        ));

        // An extra device on the bus keeps its fresh state.
        let captured = bus();
        let mut ecam = PciConfigMmio::new(captured.clone());
        assign(&mut ecam, WINDOW + 0x2_0000);
        let devices = captured.capture().expect("capture").expect("blob");
        let mut wider_bus = PciBus::new(WINDOW);
        wider_bus
            .add_device(Box::new(Card::new()))
            .expect("device 1");
        wider_bus
            .add_device(Box::new(Card::new()))
            .expect("device 2");
        let mut wider = Shared::new(wider_bus);
        wider.restore(&devices).expect("restore with extra device");
        let mut wider_ecam = PciConfigMmio::new(wider);
        assert_eq!(
            wider_ecam.read(ecam_at(1, BAR0 as u64), 4),
            WINDOW + 0x2_0000,
            "BAR of device 1 not restored"
        );
        assert_eq!(
            wider_ecam.read(ecam_at(2, BAR0 as u64), 4),
            0,
            "extra device did not keep its fresh BAR"
        );

        let pci = bus();
        let foreign = Blob {
            kind: "serial".to_string(),
            version: STATE_VERSION,
            data: Vec::new(),
        };
        let mut pci = pci;
        assert!(matches!(
            pci.restore(&foreign),
            Err(Error::WrongState { .. })
        ));
    }

    #[test]
    fn test_bus_takes_32_devices() {
        let mut bus = PciBus::new(WINDOW);
        for _ in 1..DEVICES {
            bus.add_device(Box::new(Card::new())).expect("device");
        }
        assert!(matches!(
            bus.add_device(Box::new(Card::new())),
            Err(Error::BusFull)
        ));
    }

    #[test]
    fn test_multiple_bars_route_memory_and_io() {
        // Each window keeps the BAR index and the address space.
        struct Multi;
        impl Device for Multi {
            fn read(&mut self, _: u64, _: u8) -> u64 {
                panic!("BAR index lost")
            }
            fn write(&mut self, _: u64, _: u8, _: u64) -> io::Result<Option<VmExit>> {
                panic!("BAR index lost")
            }
        }
        impl PciDevice for Multi {
            fn read_config(&mut self, _: u64, _: u8) -> u32 {
                0
            }
            fn write_config(&mut self, _: u64, _: u8, _: u32) -> io::Result<()> {
                Ok(())
            }
            fn bars(&self) -> Vec<PciBar> {
                vec![
                    PciBar {
                        index: 1,
                        address: 64 << 30,
                        size: 32 << 30,
                        io: false,
                    },
                    PciBar {
                        index: 5,
                        address: 0xc000,
                        size: 128,
                        io: true,
                    },
                ]
            }
            fn read_bar(&mut self, bar: u8, offset: u64, _: u8) -> u64 {
                u64::from(bar) * 256 + offset
            }
        }
        let mut pci = PciBus::new(WINDOW);
        pci.add_device(Box::new(Multi)).unwrap();
        let pci = Shared::new(pci);
        let mut high = PciWindow::new(pci.clone(), 64 << 30, false);
        let mut ports = PciWindow::new(pci.clone(), 0xc000, true);
        let mut wrong = PciWindow::new(pci, 0xc000, false);
        assert_eq!(high.read(16, 4), 0x110);
        assert_eq!(ports.read(16, 4), 0x510);
        assert_eq!(wrong.read(16, 4), 0xffff_ffff);
        assert_eq!(ports.read(127, 4), 0xffff_ffff);
        assert_eq!(high.read((32 << 30) - 1, 4), 0xffff_ffff);
    }

    #[test]
    fn test_bar_index_reaches_device() {
        // Each BAR of a device is reached with its own index, and the
        // memory window of the bus decodes no BAR of ports.
        struct Multi;
        impl Device for Multi {
            fn read(&mut self, _: u64, _: u8) -> u64 {
                panic!("BAR index lost")
            }
            fn write(&mut self, _: u64, _: u8, _: u64) -> io::Result<Option<VmExit>> {
                panic!("BAR index lost")
            }
        }
        impl PciDevice for Multi {
            fn read_config(&mut self, _: u64, _: u8) -> u32 {
                0
            }
            fn write_config(&mut self, _: u64, _: u8, _: u32) -> io::Result<()> {
                Ok(())
            }
            fn bars(&self) -> Vec<PciBar> {
                vec![
                    PciBar {
                        index: 1,
                        address: WINDOW,
                        size: 0x1000,
                        io: false,
                    },
                    PciBar {
                        index: 3,
                        address: WINDOW + 0x1000,
                        size: 0x100,
                        io: false,
                    },
                    PciBar {
                        index: 5,
                        address: WINDOW + 0x2000,
                        size: 0x100,
                        io: true,
                    },
                ]
            }
            fn read_bar(&mut self, bar: u8, offset: u64, _: u8) -> u64 {
                u64::from(bar) * 256 + offset
            }
        }
        let mut pci = PciBus::new(WINDOW);
        pci.add_device(Box::new(Multi)).unwrap();
        assert_eq!(pci.read(0x10, 4), 0x110);
        assert_eq!(pci.read(0x1010, 4), 0x310);
        // A read running past the end of a BAR floats, as does one of the
        // BAR of ports.
        assert_eq!(pci.read(0x10fe, 4), 0xffff_ffff);
        assert_eq!(pci.read(0x2010, 4), 0xffff_ffff);
    }
}
