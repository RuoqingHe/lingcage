// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Linux VFIO PCI assignment with shared DMA mappings and per-function
//! configuration, BARs and interrupts.

mod config;

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, IntoRawFd};
use std::path::Path;
use std::sync::{Arc, Mutex};

use log::{debug, error, info};
use vfio_bindings::bindings::vfio::*;
use vfio_ioctls::{VfioContainer, VfioDevice, VfioRegionInfoCap};
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::ioctl::ioctl_with_mut_ref;

use crate::devices::bus::floating;
use crate::devices::pci::msix::{self, ENTRY};
use crate::devices::pci::vfio::config::{CONFIG_SIZE, Config, ROM};
use crate::devices::pci::{COMMAND, PciBar, PciDevice};
use crate::devices::{Blob, Device};
use crate::hv::irq::MsiSender;
use crate::hv::memory::{MemMapOption, VmMemory};
use crate::hv::os::linux::irqfd::IrqFd;
use crate::hv::os::linux::vfio::Vfio;
use crate::hv::vcpu::VmExit;
use crate::mem::GuestRam;

/// `Command` bits of the enables of I/O space, memory space and bus master.
const COMMAND_ENABLES: u16 = 0x7;
/// `Command` bit `Interrupt Disable`.
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
/// Bits of `Table Offset/Table BIR` and `PBA Offset/PBA BIR` naming the BAR.
const BIR: u64 = 0x7;

/// Returns an error unless VFIO device `flags` name a PCI function.
fn require_pci(flags: u32) -> io::Result<()> {
    if flags & VFIO_DEVICE_FLAGS_PCI == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "VFIO device does not expose a PCI function",
        ));
    }
    Ok(())
}

/// Returns an error unless `device` is a PCI function, mediated or not.
fn check_device_type(device: &VfioDevice) -> io::Result<()> {
    // vfio-ioctls accepts non-PCI devices and keeps type flags private.
    // Query the UAPI to check the bus type, including mediated devices.
    vmm_sys_util::ioctl_io_nr!(VFIO_DEVICE_GET_INFO, VFIO_TYPE.into(), VFIO_BASE + 7);
    let mut info = vfio_device_info {
        argsz: std::mem::size_of::<vfio_device_info>() as u32,
        ..Default::default()
    };
    // SAFETY: device owns a VFIO fd; info is writable for its advertised
    // argsz. We only need the fixed header, not optional capabilities.
    if unsafe { ioctl_with_mut_ref(device, VFIO_DEVICE_GET_INFO(), &mut info) } < 0 {
        return Err(io::Error::last_os_error());
    }
    require_pci(info.flags)
}

/// DMA domain shared by every assigned device. Retains RAM until the final
/// device has closed and the IOMMU mappings have been removed.
/// It may span several host IOMMU groups; it is not a guest PCI function.
pub struct DmaDomain {
    container: Arc<VfioContainer>,
    /// Guest address and size of each range of RAM mapped for DMA.
    mapped: Mutex<Vec<(u64, usize)>>,
    /// Functions of the domain, kept open until DMA is unmapped.
    devices: Mutex<Vec<Arc<VfioDevice>>>,
    /// Guest RAM, retained while it is mapped for DMA.
    ram: GuestRam,
}

impl DmaDomain {
    /// Create a container retaining `ram` for DMA.
    pub fn new(device: Vfio, ram: GuestRam) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            container: Arc::new(
                VfioContainer::new(Some(Arc::new(device.0))).map_err(io::Error::other)?,
            ),
            mapped: Mutex::new(Vec::new()),
            devices: Mutex::new(Vec::new()),
            ram,
        }))
    }

    /// Map RAM after a group configures the container's IOMMU. On error,
    /// dropping the domain removes installed mappings. Do not start the guest.
    pub fn map_ram(&self) -> io::Result<()> {
        let mut mapped = self.mapped.lock().unwrap();
        if !mapped.is_empty() {
            return Err(io::Error::other("DMA memory already mapped"));
        }
        for region in self.ram.regions() {
            // SAFETY: this domain owns a GuestRam clone until after DMA is
            // unmapped. GuestRam uses volatile accesses, no borrowed slices.
            unsafe {
                self.container
                    .vfio_dma_map(region.gpa, region.size as usize, region.hva as *mut u8)
            }
            .map_err(io::Error::other)?;
            mapped.push((region.gpa, region.size as usize));
        }
        Ok(())
    }
}

impl Drop for DmaDomain {
    fn drop(&mut self) {
        for (gpa, size) in self.mapped.get_mut().unwrap().drain(..) {
            if let Err(error) = self.container.vfio_dma_unmap(gpa, size) {
                error!("VFIO DMA unmap {gpa:#x}: {error}");
            }
        }
        // The container field closes before the RAM field is dropped.
    }
}

/// Part of a BAR mapped from the function into the host, and into the
/// guest while the guest places the BAR in a window of the bus.
struct Mapping {
    index: u8,
    offset: u64,
    size: u64,
    host: usize,
    /// Guest address of the part, `None` while it is not mapped.
    guest: Option<u64>,
    memory: Arc<dyn VmMemory>,
    options: MemMapOption,
}

impl Mapping {
    /// Map the part at guest `address`, or unmap it with `None`.
    fn relocate(&mut self, address: Option<u64>) -> io::Result<()> {
        if address == self.guest {
            return Ok(());
        }
        if let Some(old) = self.guest {
            self.memory
                .unmap(old, self.size)
                .map_err(io::Error::other)?;
            self.guest = None;
        }
        if let Some(new) = address {
            self.memory
                .mem_map(new, self.size, self.host, self.options)
                .map_err(io::Error::other)?;
            self.guest = Some(new);
        }
        Ok(())
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        if let Err(error) = self.relocate(None) {
            // Keep the host mapping alive if KVM could still access it.
            error!("VFIO BAR unmap: {error}; retaining host mapping");
            return;
        }
        // SAFETY: this object uniquely owns this mmap, and its KVM slot
        // has been removed before the host address is unmapped.
        unsafe {
            libc::munmap(self.host as *mut libc::c_void, self.size as usize);
        }
    }
}

/// Interrupt vector of the function, an irqfd signalled by VFIO, routed to
/// the message the guest programmed.
struct Vector {
    route: Box<dyn IrqFd>,
    /// Eventfd of the irqfd, handed to VFIO.
    event: EventFd,
    address: u64,
    data: u32,
    masked: bool,
}

impl Vector {
    /// Create a masked vector on an irqfd of `sender`.
    fn new(sender: &impl MsiSender) -> io::Result<Self> {
        let route = sender.create_irqfd().map_err(io::Error::other)?;
        let fd = route.as_fd().try_clone_to_owned()?;
        // SAFETY: fd is a newly duplicated eventfd, transferred exactly once.
        let event = unsafe { EventFd::from_raw_fd(fd.into_raw_fd()) };
        Ok(Self {
            route: Box::new(route),
            event,
            address: 0,
            data: 0,
            masked: true,
        })
    }

    /// Route the vector to the message of `address` and `data`, masked with
    /// `masked` set.
    fn program(&mut self, address: u64, data: u32, masked: bool) -> io::Result<()> {
        if address != self.address || data != self.data {
            self.route.set_masked(true).map_err(io::Error::other)?;
            self.masked = true;
            self.route.set_addr(address).map_err(io::Error::other)?;
            self.route.set_data(data).map_err(io::Error::other)?;
            self.address = address;
            self.data = data;
        }
        if self.masked != masked {
            self.route.set_masked(masked).map_err(io::Error::other)?;
            self.masked = masked;
        }
        Ok(())
    }

    /// Returns whether the eventfd holds a signal not yet delivered.
    fn pending(&self) -> bool {
        let mut fd = libc::pollfd {
            fd: self.event.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, zero timeout; poll does not consume it.
        unsafe { libc::poll(&mut fd, 1, 0) > 0 && fd.revents & libc::POLLIN != 0 }
    }
}

/// Range of a BAR holding the MSI-X table or its pending bits, served here
/// instead of the host function.
#[derive(Clone, Copy)]
struct Table {
    bar: u8,
    offset: u64,
    length: u64,
}

impl Table {
    /// Create the range of `length` bytes that `Table Offset/Table BIR` or
    /// `PBA Offset/PBA BIR` `register` names.
    fn new(register: u64, length: u64) -> Self {
        Table {
            bar: (register & BIR) as u8,
            offset: register & !BIR,
            length,
        }
    }

    /// Returns whether an access of `size` bytes at `offset` of BAR `bar`
    /// touches the range.
    fn overlaps(self, bar: u8, offset: u64, size: u8) -> bool {
        bar == self.bar
            && offset < self.offset + self.length
            && offset.saturating_add(u64::from(size)) > self.offset
    }

    /// Returns the offset in the range of an access of `size` bytes at
    /// `offset` of BAR `bar`, `None` unless the range holds all of it.
    fn contains(self, bar: u8, offset: u64, size: u8) -> Option<usize> {
        if bar != self.bar || offset < self.offset {
            return None;
        }
        let at = offset - self.offset;
        (at.checked_add(u64::from(size))? <= self.length).then_some(at as usize)
    }
}

/// One assigned PCI function. The caller must already have bound every
/// relevant member of the IOMMU group to vfio-pci.
pub struct VfioPci {
    device: Arc<VfioDevice>,
    config: Config,
    mappings: Vec<Mapping>,
    /// Guest address and size of each window of the bus. A BAR outside of
    /// them is not mapped into the guest.
    windows: Vec<(u64, u64)>,
    msi: Vec<Vector>,
    msix: Vec<Vector>,
    /// MSI-X table, kept in `entries`.
    table: Option<Table>,
    /// MSI-X pending bits, read from the vectors.
    pending: Option<Table>,
    /// MSI-X table as the guest wrote it.
    entries: Vec<u8>,
    /// VFIO interrupt index and vectors enabled in the function.
    active: Option<(u32, usize)>,
    // Last, so physical devices and their mappings close before DMA RAM.
    _domain: Arc<DmaDomain>,
}

impl VfioPci {
    /// Open a function and prepare its BARs and interrupt routes.
    pub fn new(
        path: &Path,
        domain: Arc<DmaDomain>,
        memory: Arc<dyn VmMemory>,
        sender: impl MsiSender,
        windows: Vec<(u64, u64)>,
    ) -> io::Result<Self> {
        let device = Arc::new(
            VfioDevice::new(path, domain.container.clone(), true).map_err(io::Error::other)?,
        );
        check_device_type(device.as_ref())?;
        // Legacy VFIO resets on first open and final close. Additional FLRs
        // can leave an initialized GPU inaccessible after guest reboot.
        let mut bytes = vec![0; CONFIG_SIZE];
        let len = (device.get_region_size(VFIO_PCI_CONFIG_REGION_INDEX) as usize).min(CONFIG_SIZE);
        read_region(&device, VFIO_PCI_CONFIG_REGION_INDEX, 0, &mut bytes[..len])?;
        let sizes = std::array::from_fn(|i| device.get_region_size(i as u32));
        let config = Config::new(bytes, sizes)?;
        let msi_count = config.msi_vectors();
        let msix_count = config.msix_vectors();
        for (kind, count) in [
            (VFIO_PCI_MSI_IRQ_INDEX, msi_count),
            (VFIO_PCI_MSIX_IRQ_INDEX, msix_count),
        ] {
            if count > 0
                && device
                    .get_irq_info(kind)
                    .is_none_or(|irq| irq.count < count as u32)
            {
                return Err(io::Error::other(
                    "VFIO interrupt count does not match PCI capability",
                ));
            }
        }
        // `Table Offset/Table BIR` and `PBA Offset/PBA BIR` follow
        // `Message Control`. The pending bits are read in quadwords.
        let table = config
            .msix
            .map(|at| Table::new(config.read(at + 4, 4), (msix_count * ENTRY) as u64));
        let pending = config
            .msix
            .map(|at| Table::new(config.read(at + 8, 4), msix_count.div_ceil(64) as u64 * 8));
        for part in [table, pending].into_iter().flatten() {
            if part.bar >= ROM
                || !config.bars.iter().any(|bar| {
                    bar.index == part.bar
                        && !bar.io
                        && part
                            .offset
                            .checked_add(part.length)
                            .is_some_and(|end| end <= bar.size)
                })
            {
                return Err(io::Error::other("MSI-X table is outside its BAR"));
            }
        }
        let entries = msix::new_table(msix_count);
        let mut result = Self {
            device,
            config,
            mappings: Vec::new(),
            windows,
            msi: (0..msi_count)
                .map(|_| Vector::new(&sender))
                .collect::<io::Result<_>>()?,
            msix: (0..msix_count)
                .map(|_| Vector::new(&sender))
                .collect::<io::Result<_>>()?,
            table,
            pending,
            entries,
            active: None,
            _domain: domain,
        };
        result.write_command()?;
        result.map_bars(memory)?;
        // Keep group descriptors open until DMA is unmapped, even after
        // the final PCI function has stopped and released its BARs.
        result
            ._domain
            .devices
            .lock()
            .unwrap()
            .push(result.device.clone());
        info!(
            "VFIO {}: {} BARs, {msi_count} MSI / {msix_count} MSI-X vectors",
            path.display(),
            result.config.bars.len()
        );
        Ok(result)
    }

    /// Map into the host each part of a memory BAR that VFIO lets map, but
    /// the pages of the MSI-X table and its pending bits. `memory` takes
    /// each part once the guest places its BAR.
    fn map_bars(&mut self, memory: Arc<dyn VmMemory>) -> io::Result<()> {
        // mmap alignment is a property of the host, not the PCI device.
        // SAFETY: sysconf has no pointer arguments.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        if !page.is_power_of_two() {
            return Err(io::Error::other("invalid host page size"));
        }
        for bar in &self.config.bars {
            let index = u32::from(bar.index);
            let flags = self.device.get_region_flags(index);
            if bar.io || bar.index == ROM || flags & VFIO_REGION_INFO_FLAG_MMAP == 0 {
                continue;
            }
            let options = MemMapOption {
                read: flags & VFIO_REGION_INFO_FLAG_READ != 0,
                write: flags & VFIO_REGION_INFO_FLAG_WRITE != 0,
                ..MemMapOption::default()
            };
            let protection = if options.read { libc::PROT_READ } else { 0 }
                | if options.write { libc::PROT_WRITE } else { 0 };
            let caps = self.device.get_region_caps(index);
            let mut areas = caps
                .iter()
                .find_map(|cap| match cap {
                    VfioRegionInfoCap::SparseMmap(sparse) => Some(
                        sparse
                            .areas
                            .iter()
                            .map(|area| (area.offset, area.size))
                            .collect::<Vec<_>>(),
                    ),
                    _ => None,
                })
                .unwrap_or_else(|| vec![(0, bar.size)]);
            for table in [self.table, self.pending]
                .into_iter()
                .flatten()
                .filter(|table| table.bar == bar.index)
            {
                areas = exclude(
                    areas,
                    table.offset & !(page - 1),
                    (table.offset + table.length).next_multiple_of(page),
                );
            }
            for (offset, size) in whole_pages(areas, bar.size, page)? {
                // SAFETY: VFIO reports an aligned mmap-capable area. Mapping
                // removes its KVM slot before munmap.
                let host = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        size as usize,
                        protection,
                        libc::MAP_SHARED,
                        self.device.as_raw_fd(),
                        (self.device.get_region_offset(index) + offset) as libc::off_t,
                    )
                };
                if host == libc::MAP_FAILED {
                    return Err(io::Error::last_os_error());
                }
                self.mappings.push(Mapping {
                    index: bar.index,
                    offset,
                    size,
                    host: host as usize,
                    guest: None,
                    memory: memory.clone(),
                    options,
                });
            }
        }
        Ok(())
    }

    /// Map each part of a BAR at the address the guest placed it, or unmap
    /// it while the BAR is not decoded or lies outside of the windows.
    fn relocate(&mut self) -> io::Result<()> {
        let bars = self.config.decoded();
        for mapping in &mut self.mappings {
            let bar = bars.iter().find(|bar| {
                bar.index == mapping.index
                    && self.windows.iter().any(|&(start, length)| {
                        bar.address >= start
                            && (bar.address - start)
                                .checked_add(bar.size)
                                .is_some_and(|end| end <= length)
                    })
            });
            let address = bar.map(|bar| bar.address + mapping.offset);
            if address != mapping.guest {
                debug!(
                    "VFIO BAR{} + {:#x} mapped at {:?}",
                    mapping.index, mapping.offset, address
                );
                mapping.relocate(address)?;
            }
        }
        Ok(())
    }

    /// Write the enables the guest set to `Command` of the function, with
    /// `Interrupt Disable` set.
    fn write_command(&self) -> io::Result<()> {
        // No legacy interrupts, and no physical guest BAR relocation. VFIO
        // mediates bus mastering on this command write.
        let command =
            (self.config.read(COMMAND, 2) as u16 & COMMAND_ENABLES) | COMMAND_INTX_DISABLE;
        write_region(
            &self.device,
            VFIO_PCI_CONFIG_REGION_INDEX,
            COMMAND as u64,
            &command.to_le_bytes(),
        )
    }

    /// Enable in the function the interrupts the guest enabled, MSI-X before
    /// MSI, and route each vector to the message the guest programmed.
    fn interrupts(&mut self) -> io::Result<()> {
        let (msix_enabled, function_mask) = self.config.msix_control();
        let count = if msix_enabled {
            0
        } else {
            self.config.msi_enabled()
        };
        let next = if msix_enabled {
            Some((VFIO_PCI_MSIX_IRQ_INDEX, self.msix.len()))
        } else if count > 0 {
            Some((VFIO_PCI_MSI_IRQ_INDEX, count))
        } else {
            None
        };
        if next != self.active
            && let Some((kind, _)) = self.active
        {
            self.device.disable_irq(kind).map_err(io::Error::other)?;
            self.active = None;
        }
        for (vector, entry) in self
            .msix
            .iter_mut()
            .zip(self.entries.as_chunks::<ENTRY>().0)
        {
            let (address, data) = msix::message(entry);
            vector.program(
                address,
                data,
                !msix_enabled || function_mask || msix::masked(entry),
            )?;
        }
        if let Some(msi) = self.config.msi {
            let address = self
                .config
                .read(msi.address(), if msi.wide { 8 } else { 4 });
            let data = self.config.read(msi.data(), 2) as u32;
            let mask = msi.mask().map_or(0, |at| self.config.read(at, 4) as u32);
            for (i, vector) in self.msi.iter_mut().enumerate() {
                let (data, masked) = msi_route(i, count, data, mask);
                vector.program(address, data, masked)?;
            }
        }
        if next != self.active
            && let Some((kind, count)) = next
        {
            let vectors = if kind == VFIO_PCI_MSI_IRQ_INDEX {
                &self.msi
            } else {
                &self.msix
            };
            self.device
                .enable_irq(
                    kind,
                    vectors[..count]
                        .iter()
                        .map(|vector| &vector.event)
                        .collect(),
                )
                .map_err(io::Error::other)?;
            info!("VFIO interrupt mode {kind}, {count} vectors enabled");
            self.active = next;
        }
        Ok(())
    }
}

impl Drop for VfioPci {
    fn drop(&mut self) {
        if let Some((kind, _)) = self.active.take()
            && let Err(error) = self.device.disable_irq(kind)
        {
            error!("VFIO disable interrupts: {error}");
        }
        if let Err(error) = write_region(
            &self.device,
            VFIO_PCI_CONFIG_REGION_INDEX,
            COMMAND as u64,
            &COMMAND_INTX_DISABLE.to_le_bytes(),
        ) {
            error!("VFIO disable bus mastering: {error}");
        }
        // Unmap while the physical VFIO descriptor is still open.
        self.mappings.clear();
    }
}

// The bus reaches the BARs through `read_bar` and `write_bar`.
impl Device for VfioPci {
    fn read(&mut self, _offset: u64, size: u8) -> u64 {
        floating(size)
    }
    fn write(&mut self, _offset: u64, _size: u8, _value: u64) -> io::Result<Option<VmExit>> {
        Ok(None)
    }
    fn capture(&self) -> crate::devices::Result<Option<Blob>> {
        Err(crate::devices::Error::Unsupported("VFIO snapshot"))
    }
}

impl PciDevice for VfioPci {
    fn read_config(&mut self, offset: u64, size: u8) -> u32 {
        let at = offset as usize;
        let size = usize::from(size.min(4));
        if at.checked_add(size).is_none_or(|end| end > CONFIG_SIZE) {
            return u32::MAX;
        }
        let mut value = [0u8; 4];
        if let Err(error) = read_region(
            &self.device,
            VFIO_PCI_CONFIG_REGION_INDEX,
            offset,
            &mut value[..size],
        ) {
            error!("VFIO configuration read: {error}");
            return u32::MAX;
        }
        for (i, byte) in value[..size].iter_mut().enumerate() {
            if self.config.emulated[at + i] {
                *byte = self.config.bytes[at + i];
            }
        }
        // MSI pending bits are the signals the vectors hold.
        if let Some(pending) = self.config.msi.and_then(|msi| msi.pending())
            && overlaps(at, size, pending, 4)
        {
            let bits = self.msi.iter().enumerate().fold(0u32, |bits, (i, vector)| {
                bits | (u32::from(vector.pending()) << i)
            });
            for (i, byte) in value[..size].iter_mut().enumerate() {
                if (pending..pending + 4).contains(&(at + i)) {
                    *byte = bits.to_le_bytes()[at + i - pending];
                }
            }
        }
        u32::from_le_bytes(value)
    }

    fn write_config(&mut self, offset: u64, size: u8, value: u32) -> io::Result<()> {
        let at = offset as usize;
        let size = usize::from(size.min(4));
        if at.checked_add(size).is_none_or(|end| end > CONFIG_SIZE) {
            return Ok(());
        }
        let bytes = value.to_le_bytes();
        for (i, byte) in bytes[..size].iter().enumerate() {
            if self.config.emulated[at + i] {
                self.config.write_byte(at + i, *byte);
            }
        }
        // Preserve the width of physical configuration accesses. In particular,
        // vendor-specific registers need not accept a word write split into
        // independent byte transactions.
        let mut i = 0;
        while i < size {
            if self.config.emulated[at + i] {
                i += 1;
                continue;
            }
            let start = i;
            while i < size && !self.config.emulated[at + i] {
                i += 1;
            }
            write_region(
                &self.device,
                VFIO_PCI_CONFIG_REGION_INDEX,
                offset + start as u64,
                &bytes[start..i],
            )?;
        }
        if overlaps(at, size, COMMAND, 2) {
            self.write_command()?;
        }
        self.interrupts()?;
        if let Some(msi) = self.config.msi
            && overlaps(at, size, msi.control(), 2)
        {
            // VFIO allocates MSI vectors with MSI Enable clear. Write the
            // control word after VFIO_DEVICE_SET_IRQS.
            write_region(
                &self.device,
                VFIO_PCI_CONFIG_REGION_INDEX,
                msi.control() as u64,
                &(self.config.read(msi.control(), 2) as u16).to_le_bytes(),
            )?;
        }
        self.relocate()
    }

    fn bars(&self) -> Vec<PciBar> {
        self.config.decoded()
    }

    fn read_bar(&mut self, bar: u8, offset: u64, size: u8) -> u64 {
        if !matches!(size, 1 | 2 | 4 | 8) {
            return floating(size);
        }
        if let Some(at) = self
            .table
            .and_then(|table| table.contains(bar, offset, size))
        {
            return msix::read_bytes(&self.entries, at as u64, size);
        }
        if let Some(at) = self
            .pending
            .and_then(|table| table.contains(bar, offset, size))
        {
            let mut value = 0u64;
            for bit in 0..usize::from(size) * 8 {
                if self.msix.get(at * 8 + bit).is_some_and(Vector::pending) {
                    value |= 1 << bit;
                }
            }
            return value;
        }
        if [self.table, self.pending]
            .into_iter()
            .flatten()
            .any(|table| table.overlaps(bar, offset, size))
        {
            return floating(size);
        }
        let mut value = [0; 8];
        if let Err(error) = read_region(
            &self.device,
            u32::from(bar),
            offset,
            &mut value[..size as usize],
        ) {
            error!("VFIO BAR{bar} read at {offset:#x}: {error}");
            return floating(size);
        }
        u64::from_le_bytes(value)
    }

    fn write_bar(
        &mut self,
        bar: u8,
        offset: u64,
        size: u8,
        value: u64,
    ) -> io::Result<Option<VmExit>> {
        if !matches!(size, 1 | 2 | 4 | 8) {
            return Ok(None);
        }
        if let Some(at) = self
            .table
            .and_then(|table| table.contains(bar, offset, size))
        {
            msix::write_table(&mut self.entries, at as u64, size, value);
            self.interrupts()?;
        } else if ![self.table, self.pending]
            .into_iter()
            .flatten()
            .any(|table| table.overlaps(bar, offset, size))
            && bar != ROM
        {
            write_region(
                &self.device,
                u32::from(bar),
                offset,
                &value.to_le_bytes()[..size as usize],
            )?;
        }
        Ok(None)
    }
}

/// Returns whether an access of `size` bytes at `at` touches the `length`
/// bytes at `register`.
fn overlaps(at: usize, size: usize, register: usize, length: usize) -> bool {
    at < register + length && at + size > register
}

/// Read `bytes` at `offset` of region `index` of `device`. A read past the
/// end of the region reads zeros.
fn read_region(device: &VfioDevice, index: u32, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
    if offset
        .checked_add(bytes.len() as u64)
        .is_none_or(|end| end > device.get_region_size(index))
    {
        bytes.fill(0);
        return Ok(());
    }
    // SAFETY: the output slice is writable for exactly len bytes. Offset
    // is relative to a region returned by VFIO for this descriptor.
    let count = unsafe {
        libc::pread(
            device.as_raw_fd(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            (device.get_region_offset(index) + offset) as libc::off_t,
        )
    };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if count as usize != bytes.len() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok(())
}

/// Write `bytes` at `offset` of region `index` of `device`. A write past
/// the end of the region is dropped.
fn write_region(device: &VfioDevice, index: u32, offset: u64, bytes: &[u8]) -> io::Result<()> {
    if offset
        .checked_add(bytes.len() as u64)
        .is_none_or(|end| end > device.get_region_size(index))
    {
        return Ok(());
    }
    // SAFETY: the input slice holds exactly len initialized bytes; the
    // kernel validates this write against the VFIO region's permissions.
    let count = unsafe {
        libc::pwrite(
            device.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            (device.get_region_offset(index) + offset) as libc::off_t,
        )
    };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if count as usize != bytes.len() {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    Ok(())
}

/// Returns `areas`, each an offset and a size, without the range from
/// `start` to `end`.
fn exclude(areas: Vec<(u64, u64)>, start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut result = Vec::new();
    for (at, size) in areas {
        let limit = at + size;
        if end <= at || start >= limit {
            result.push((at, size));
            continue;
        }
        if start > at {
            result.push((at, start - at));
        }
        if end < limit {
            result.push((end, limit - end));
        }
    }
    result
}

/// Keep whole host pages of `areas`, each an offset and a size, within
/// `bar_size`. Smaller or unaligned parts stay trapped and run in software.
fn whole_pages(areas: Vec<(u64, u64)>, bar_size: u64, page: u64) -> io::Result<Vec<(u64, u64)>> {
    let mut result = Vec::new();
    for (offset, size) in areas {
        if size == 0 {
            continue;
        }
        if offset.checked_add(size).is_none_or(|end| end > bar_size) {
            return Err(io::Error::other("invalid VFIO sparse mmap area"));
        }
        if offset.is_multiple_of(page) && size.is_multiple_of(page) {
            result.push((offset, size));
        }
    }
    Ok(result)
}

/// Message data and masked state of MSI vector `vector`, when the guest
/// enabled `count` vectors of base `data` and `mask`.
fn msi_route(vector: usize, count: usize, data: u32, mask: u32) -> (u32, bool) {
    // Vector `vector` of several carries `vector` in the low bits of the data.
    let data = (data & !(count.saturating_sub(1) as u32)) | vector as u32;
    let masked = vector >= count || mask & (1 << vector) != 0;
    (data, masked)
}

#[cfg(test)]
mod tests {
    use crate::devices::pci::vfio::*;

    #[test]
    fn test_require_pci_device_type() {
        // Reset support is independent of bus type. Both resettable and
        // non-resettable PCI devices are valid, including mediated devices.
        for flags in [
            VFIO_DEVICE_FLAGS_PCI,
            VFIO_DEVICE_FLAGS_PCI | VFIO_DEVICE_FLAGS_RESET,
        ] {
            require_pci(flags).unwrap();
        }
        for flags in [
            0,
            VFIO_DEVICE_FLAGS_RESET,
            VFIO_DEVICE_FLAGS_PLATFORM | VFIO_DEVICE_FLAGS_RESET,
            VFIO_DEVICE_FLAGS_AMBA,
            VFIO_DEVICE_FLAGS_CCW,
            VFIO_DEVICE_FLAGS_AP,
        ] {
            assert_eq!(
                require_pci(flags).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn test_trap_unaligned_msix_access() {
        // BAR 0, the table of nine vectors at 0x2000.
        let table = Table::new(0x2000, 9 * 16);
        assert!(table.overlaps(0, 0x1fff, 8));
        assert_eq!(table.contains(0, 0x1fff, 8), None);
        assert!(table.overlaps(0, 0x208f, 8));
        assert_eq!(table.contains(0, 0x208f, 8), None);
        assert!(!table.overlaps(1, 0x2000, 4));
        assert!(!table.overlaps(0, 0x2090, 4));
        // The register names the BAR in its low bits.
        let table = Table::new(0x2003, 9 * 16);
        assert_eq!((table.bar, table.offset), (3, 0x2000));
    }

    #[test]
    fn test_route_msi_vectors() {
        const DATA: u32 = 0x0043;
        const MASK: u32 = 0b0101;
        // Four vectors replace the low two bits of the data with the index,
        // and a mask bit or an index past the enabled count masks a vector.
        assert_eq!(msi_route(0, 4, DATA, MASK), (0x0040, true));
        assert_eq!(msi_route(1, 4, DATA, MASK), (0x0041, false));
        assert_eq!(msi_route(2, 4, DATA, MASK), (0x0042, true));
        assert_eq!(msi_route(3, 4, DATA, MASK), (0x0043, false));
        assert_eq!(msi_route(4, 4, DATA, 0), (0x0044, true));
        // A single vector keeps all bits of the data.
        assert_eq!(msi_route(0, 1, DATA, 0), (DATA, false));
        assert_eq!(msi_route(0, 1, DATA, 1), (DATA, true));
        // With MSI disabled, each vector is masked.
        assert_eq!(msi_route(0, 0, DATA, 0), (DATA, true));
    }

    #[test]
    fn test_trap_sub_page_bars() {
        const PAGE: u64 = 0x1000;
        // VFIO offers mmap on sub-page BARs too; trapping keeps them
        // usable wherever the guest places them.
        assert_eq!(
            whole_pages(vec![(0, PAGE / 2)], PAGE / 2, PAGE).unwrap(),
            vec![]
        );
        assert_eq!(
            whole_pages(
                vec![(0, PAGE / 2), (PAGE, PAGE), (2 * PAGE, PAGE / 2)],
                3 * PAGE,
                PAGE,
            )
            .unwrap(),
            vec![(PAGE, PAGE)]
        );
        assert_eq!(
            whole_pages(vec![(PAGE / 2, PAGE)], 2 * PAGE, PAGE).unwrap(),
            vec![]
        );
        assert_eq!(
            whole_pages(vec![(0, 2 * PAGE)], 2 * PAGE, PAGE).unwrap(),
            vec![(0, 2 * PAGE)]
        );
        assert!(whole_pages(vec![(0, 2 * PAGE)], PAGE, PAGE).is_err());
        assert!(whole_pages(vec![(PAGE, u64::MAX)], u64::MAX, PAGE).is_err());
    }

    #[test]
    fn test_trap_msix_pages_in_sparse_bars() {
        let areas = vec![(0, 0x8000), (0x1_0000, 0x2000)];
        let areas = exclude(areas, 0x2000, 0x3000);
        assert_eq!(
            areas,
            vec![(0, 0x2000), (0x3000, 0x5000), (0x1_0000, 0x2000)]
        );
        assert_eq!(
            exclude(areas, 0x7000, 0x1_1000),
            vec![(0, 0x2000), (0x3000, 0x4000), (0x1_1000, 0x1000)]
        );
    }
}
