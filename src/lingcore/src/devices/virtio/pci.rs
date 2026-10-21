// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Virtio PCI transport, with the capabilities and register blocks of
//! section 4.1 of virtio 1.2 behind one memory BAR. Interrupts are MSI-X
//! messages sent by the device thread.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use log::warn;

use crate::devices::pci::msix::Msix;
use crate::devices::pci::{PciBar, PciConfiguration, PciDevice};
use crate::devices::virtio::Device;
use crate::devices::virtio::transport::{Core, QueueRegister, SlotState};
use crate::devices::{Blob, Device as BusDevice, Error as BusError, Result as BusResult};
use crate::hv::os::linux::ioeventfd::IoeventFd;
use crate::hv::vcpu::VmExit;
use crate::mem::GuestRam;

/// Size of the BAR, with a block of `BLOCK` bytes per capability.
const BAR_SIZE: u32 = 0x8000;
const BLOCK: u64 = 0x1000;
// The blocks of the BAR: common configuration, ISR status, device
// configuration, the notify registers, then the MSI-X table and its
// pending bits.
const COMMON: u64 = 0x0000;
const ISR: u64 = 0x1000;
const CONFIG: u64 = 0x2000;
const NOTIFY: u64 = 0x3000;
const MSIX_TABLE: u64 = 0x4000;
const MSIX_PBA: u64 = 0x5000;

/// Bytes between the notify registers of two queues, the
/// `notify_off_multiplier` of the notify capability.
const NOTIFY_STRIDE: u64 = 4;

const VENDOR: u16 = 0x1af4;
/// A modern device has this plus its virtio device ID as its device ID.
const DEVICE_BASE: u16 = 0x1040;
/// The subsystem ID is this plus the virtio device ID. A firmware driver
/// takes a subsystem ID from `0x40` up as a modern device.
const SUBSYSTEM_BASE: u16 = 0x40;

/// Each virtio capability is a vendor-specific one.
const CAPABILITY_VENDOR: u8 = 0x09;
// `cfg_type` of the capabilities naming the common configuration, the
// notify registers, the ISR status and the device configuration.
const CAP_COMMON: u8 = 1;
const CAP_NOTIFY: u8 = 2;
const CAP_ISR: u8 = 3;
const CAP_DEVICE: u8 = 4;
// TODO: Offer `VIRTIO_PCI_CAP_PCI_CFG`, the window into the BAR through
// the configuration space.

const DEVICE_FEATURE_SELECT: u64 = 0x00;
const DEVICE_FEATURE: u64 = 0x04;
const DRIVER_FEATURE_SELECT: u64 = 0x08;
const DRIVER_FEATURE: u64 = 0x0c;
const CONFIG_MSIX_VECTOR: u64 = 0x10;
const NUM_QUEUES: u64 = 0x12;
const DEVICE_STATUS: u64 = 0x14;
const CONFIG_GENERATION: u64 = 0x15;
const QUEUE_SELECT: u64 = 0x16;
const QUEUE_SIZE: u64 = 0x18;
const QUEUE_MSIX_VECTOR: u64 = 0x1a;
const QUEUE_ENABLE: u64 = 0x1c;
const QUEUE_NOTIFY_OFF: u64 = 0x1e;
const QUEUE_DESC_LOW: u64 = 0x20;
const QUEUE_DESC_HIGH: u64 = 0x24;
const QUEUE_DRIVER_LOW: u64 = 0x28;
const QUEUE_DRIVER_HIGH: u64 = 0x2c;
const QUEUE_DEVICE_LOW: u64 = 0x30;
const QUEUE_DEVICE_HIGH: u64 = 0x34;
/// Bytes of the common configuration, the `length` of its capability.
const COMMON_SIZE: u64 = 0x38;

/// `VIRTIO_MSI_NO_VECTOR`, a queue or a configuration change with no
/// vector.
const NO_VECTOR: u16 = 0xffff;

const KIND: &str = "virtio-pci";
/// Layout version of `TransportState`. A blob of another version is
/// reported as `WrongVersion`.
const STATE_VERSION: u32 = 1;

/// Registers, queues and MSI-X table of a transport, encoded as
/// `Blob::data` through serde_json. The rings stay in guest RAM.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct TransportState {
    registers: Vec<u8>,
    status: u32,
    device_feature_select: u32,
    driver_features: u64,
    driver_feature_select: u32,
    config_vector: u16,
    queue_select: u16,
    config_generation: u32,
    configuration: Option<u64>,
    queues: Vec<SlotState>,
    vectors: Vec<u16>,
    table: Vec<u8>,
    pending: Vec<bool>,
}

/// Returns the class and subclass of the function of virtio device
/// `device_id`. A disk is mass storage, and a network device a network
/// controller.
fn class_of(device_id: u32) -> (u8, u8) {
    match device_id {
        1 => (0x02, 0x00),
        2 => (0x01, 0x00),
        // The class of a device fitting no defined class.
        _ => (0xff, 0x00),
    }
}

/// Returns the body of a virtio capability of `kind` naming `length` bytes
/// at `offset` of BAR 0, with the extra bytes `more` of the kind.
fn capability(kind: u8, offset: u64, length: u64, more: &[u8]) -> Vec<u8> {
    // `cap_len` counts the ID and the next pointer ahead of the body.
    let mut body = vec![0, kind, 0, 0, 0, 0];
    body.extend_from_slice(&(offset as u32).to_le_bytes());
    body.extend_from_slice(&(length as u32).to_le_bytes());
    body.extend_from_slice(more);
    body[0] = (body.len() + 2) as u8;
    body
}

/// PCI transport placing a virtio [`Device`] on the PCI bus.
pub struct Transport {
    core: Core,
    pci: PciConfiguration,
    /// MSI-X capability, with a vector per queue and one for a change of the
    /// configuration.
    msix: Msix,
    /// One ioeventfd per queue, signalled by a write to its notify
    /// register. The device thread waits on them and serves the queue.
    ioeventfds: Vec<Arc<dyn IoeventFd>>,
    device_feature_select: u32,
    driver_feature_select: u32,
    /// MSI-X vector raised when the configuration changes.
    config_vector: u16,
    queue_select: u16,
    /// MSI-X vector raised for used buffers of each queue.
    vectors: Vec<u16>,
}

impl Transport {
    /// Create a transport for `device` over `ram`. `ioeventfds` holds one
    /// per queue, in queue order.
    pub fn new(
        device: Box<dyn Device>,
        ram: GuestRam,
        ioeventfds: Vec<Arc<dyn IoeventFd>>,
    ) -> Self {
        let id = device.device_id() as u16;
        let (class, subclass) = class_of(device.device_id());
        let mut pci = PciConfiguration::new(
            VENDOR,
            DEVICE_BASE + id,
            class,
            subclass,
            VENDOR,
            SUBSYSTEM_BASE + id,
        );
        pci.add_memory_bar(BAR_SIZE);
        pci.add_capability(
            CAPABILITY_VENDOR,
            &capability(CAP_COMMON, COMMON, COMMON_SIZE, &[]),
        );
        let notify = u64::from(device.queue_count()) * NOTIFY_STRIDE;
        pci.add_capability(
            CAPABILITY_VENDOR,
            &capability(
                CAP_NOTIFY,
                NOTIFY,
                notify,
                &(NOTIFY_STRIDE as u32).to_le_bytes(),
            ),
        );
        pci.add_capability(CAPABILITY_VENDOR, &capability(CAP_ISR, ISR, 1, &[]));
        pci.add_capability(
            CAPABILITY_VENDOR,
            &capability(CAP_DEVICE, CONFIG, BLOCK, &[]),
        );
        let queues = usize::from(device.queue_count());
        let msix = Msix::new(&mut pci, queues + 1, MSIX_TABLE, MSIX_PBA);
        // `queue_size` of a queue reads the largest size until the driver
        // writes its own.
        let size = device.queue_size_max();
        Transport {
            core: Core::new(device, ram, size),
            pci,
            msix,
            ioeventfds,
            device_feature_select: 0,
            driver_feature_select: 0,
            config_vector: NO_VECTOR,
            queue_select: 0,
            vectors: vec![NO_VECTOR; queues],
        }
    }

    /// Returns device ID of the device behind transport.
    pub fn device_id(&self) -> u32 {
        self.core.device.device_id()
    }

    /// Returns counts of the transport, then those of the device.
    pub fn counts(&self) -> Vec<(&'static str, u64)> {
        self.core.counts()
    }

    fn read_common(&mut self, offset: u64) -> u32 {
        match offset {
            DEVICE_FEATURE_SELECT => self.device_feature_select,
            // Feature bits end at 63, so a select past one names none.
            DEVICE_FEATURE => match self.device_feature_select {
                0 => self.core.offered() as u32,
                1 => (self.core.offered() >> 32) as u32,
                _ => 0,
            },
            DRIVER_FEATURE_SELECT => self.driver_feature_select,
            DRIVER_FEATURE => match self.driver_feature_select {
                0 => self.core.driver_features as u32,
                1 => (self.core.driver_features >> 32) as u32,
                _ => 0,
            },
            CONFIG_MSIX_VECTOR => u32::from(self.config_vector),
            NUM_QUEUES => u32::from(self.core.device.queue_count()),
            DEVICE_STATUS => self.core.status,
            // Bumped by a restore changing configuration, so generation read
            // before and after a read of configuration differs.
            CONFIG_GENERATION => self.core.config_generation,
            QUEUE_SELECT => u32::from(self.queue_select),
            // Notify register of a queue sits at its index times the stride.
            QUEUE_NOTIFY_OFF => u32::from(self.queue_select),
            _ => self.read_queue_register(offset),
        }
    }

    fn read_queue_register(&mut self, offset: u64) -> u32 {
        let index = usize::from(self.queue_select);
        // A queue the device does not have reads as size zero with no vector.
        if index >= self.core.queues.len() {
            return match offset {
                QUEUE_MSIX_VECTOR => u32::from(NO_VECTOR),
                _ => 0,
            };
        }
        let register = match offset {
            QUEUE_SIZE => QueueRegister::Size,
            QUEUE_MSIX_VECTOR => return u32::from(self.vectors[index]),
            QUEUE_ENABLE => QueueRegister::Enable,
            QUEUE_DESC_LOW => QueueRegister::DescLow,
            QUEUE_DESC_HIGH => QueueRegister::DescHigh,
            QUEUE_DRIVER_LOW => QueueRegister::AvailLow,
            QUEUE_DRIVER_HIGH => QueueRegister::AvailHigh,
            QUEUE_DEVICE_LOW => QueueRegister::UsedLow,
            QUEUE_DEVICE_HIGH => QueueRegister::UsedHigh,
            _ => return 0,
        };
        self.core.read_queue(index, register).unwrap_or(0)
    }

    fn write_common(&mut self, offset: u64, value: u32) {
        let index = usize::from(self.queue_select);
        let register = match offset {
            DEVICE_FEATURE_SELECT => {
                self.device_feature_select = value;
                return;
            }
            DRIVER_FEATURE_SELECT => {
                self.driver_feature_select = value;
                return;
            }
            DRIVER_FEATURE => {
                if self.driver_feature_select <= 1 {
                    self.core
                        .set_driver_features(self.driver_feature_select == 1, value);
                }
                return;
            }
            CONFIG_MSIX_VECTOR => {
                self.config_vector = self.vector(value);
                return;
            }
            DEVICE_STATUS => {
                self.set_status(value as u8);
                return;
            }
            QUEUE_SELECT => {
                self.queue_select = value as u16;
                return;
            }
            QUEUE_MSIX_VECTOR => {
                let vector = self.vector(value);
                if let Some(slot) = self.vectors.get_mut(index) {
                    *slot = vector;
                }
                return;
            }
            QUEUE_SIZE => QueueRegister::Size,
            QUEUE_DESC_LOW => QueueRegister::DescLow,
            QUEUE_DESC_HIGH => QueueRegister::DescHigh,
            QUEUE_DRIVER_LOW => QueueRegister::AvailLow,
            QUEUE_DRIVER_HIGH => QueueRegister::AvailHigh,
            QUEUE_DEVICE_LOW => QueueRegister::UsedLow,
            QUEUE_DEVICE_HIGH => QueueRegister::UsedHigh,
            QUEUE_ENABLE => QueueRegister::Enable,
            _ => return,
        };
        self.core.write_queue(index, register, value);
    }

    /// Handle a `device_status` write. Writing zero resets the device.
    fn set_status(&mut self, value: u8) {
        if value == 0 {
            self.reset();
            return;
        }
        self.core.set_status(u32::from(value));
    }

    /// Clear registers and drop the queues, with the vectors raised for
    /// them. The MSI-X table belongs to the PCI device and stays.
    fn reset(&mut self) {
        let size = self.core.device.queue_size_max();
        self.core.reset(size);
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.config_vector = NO_VECTOR;
        self.queue_select = 0;
        self.vectors.fill(NO_VECTOR);
        self.msix.clear_pending();
    }

    /// Returns the vector a driver wrote as `value`. One past the MSI-X
    /// table becomes `NO_VECTOR`, and the driver reads that back.
    fn vector(&self, value: u32) -> u16 {
        if (value as usize) < self.msix.vectors() {
            value as u16
        } else {
            NO_VECTOR
        }
    }

    /// Returns address and data of the message of each pending vector the
    /// guest has unmasked, and clears its pending bit. The device thread
    /// sends them, as `KVM_SIGNAL_MSI` is not on the allowlist of a vCPU
    /// thread.
    pub fn due(&mut self) -> Vec<(u64, u32)> {
        self.msix.due(&self.pci)
    }

    /// Signal the first ioeventfd if `due` has a message to return, so the
    /// device thread wakes up and sends it.
    fn wake_if_due(&self) -> io::Result<()> {
        if !self.msix.any_due(&self.pci) {
            return Ok(());
        }
        match self.ioeventfds.first() {
            Some(ioeventfd) => ioeventfd.signal().map_err(io::Error::other),
            None => Ok(()),
        }
    }

    /// Serve queue `index`, and mark its vector pending if the device used a
    /// chain. The device thread signals the ioeventfd and sends the messages
    /// of `due` afterwards.
    pub fn notify(&mut self, index: u16) {
        if self.core.serve(index) {
            self.msix.raise(self.vectors[usize::from(index)]);
        }
    }

    fn built(&self) -> bool {
        self.core.queues.iter().all(|slot| slot.queue.is_some())
    }

    /// Returns the host descriptors of the device, see `Device::outside`.
    /// There are none until each queue is built, since `notify` could not
    /// serve a ready one.
    pub fn outside(&self) -> Vec<(std::os::fd::RawFd, crate::hv::Interest)> {
        if !self.built() {
            return Vec::new();
        }
        self.core.device.outside()
    }

    /// Returns the longest time the device can wait, see `Device::wake_after`.
    /// `None` until each queue is built, since `notify` could not serve it.
    pub fn wake_after(&self) -> Option<Duration> {
        if !self.built() {
            return None;
        }
        self.core.device.wake_after()
    }

    fn state(&self) -> TransportState {
        TransportState {
            registers: self.pci.registers(),
            status: self.core.status,
            device_feature_select: self.device_feature_select,
            driver_features: self.core.driver_features,
            driver_feature_select: self.driver_feature_select,
            config_vector: self.config_vector,
            queue_select: self.queue_select,
            config_generation: self.core.config_generation,
            configuration: self.core.device.configuration(),
            queues: self.core.slots(),
            vectors: self.vectors.clone(),
            table: self.msix.table(),
            pending: self.msix.pending(),
        }
    }

    /// Restore `state`. A queue count other than the device's means the blob
    /// came from another type of device, and is reported as `WrongQueues`.
    /// A ring marked ready is rebuilt with its cursors.
    fn take_up(&mut self, state: TransportState) -> BusResult<()> {
        if state.vectors.len() != self.vectors.len() {
            return Err(BusError::WrongQueues {
                found: state.vectors.len(),
                wanted: self.vectors.len(),
            });
        }
        self.core.take_up_slots(state.queues)?;
        self.pci.restore(&state.registers)?;
        self.msix.restore(state.table, state.pending)?;
        self.core.status = state.status;
        self.device_feature_select = state.device_feature_select;
        self.core.driver_features = state.driver_features;
        self.driver_feature_select = state.driver_feature_select;
        self.config_vector = state.config_vector;
        self.queue_select = state.queue_select;
        self.core.config_generation = state.config_generation;
        self.core.configuration = state.configuration;
        self.vectors = state.vectors;
        Ok(())
    }
}

impl BusDevice for Transport {
    fn read(&mut self, offset: u64, size: u8) -> u64 {
        let at = offset % BLOCK;
        match offset - at {
            COMMON => u64::from(self.read_common(at)),
            CONFIG => self.core.device.read_config(at, size),
            MSIX_TABLE => self.msix.read_table(at, size),
            MSIX_PBA => self.msix.read_pending(at, size),
            // No line is raised, so the ISR status holds no bit, and a
            // notify register reads as zero.
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, size: u8, value: u64) -> io::Result<Option<VmExit>> {
        let at = offset % BLOCK;
        match offset - at {
            // Registers are at most 32 bits wide, so a wider write carries its
            // low word.
            COMMON => self.write_common(at, value as u32),
            CONFIG => self.core.device.write_config(at, size, value),
            // The write lands on a vCPU thread, and its allowlist refuses the
            // calls serving a queue needs. The device thread serves the
            // ioeventfd.
            NOTIFY => {
                if let Some(ioeventfd) = self.ioeventfds.get((at / NOTIFY_STRIDE) as usize) {
                    ioeventfd.signal().map_err(io::Error::other)?;
                }
            }
            MSIX_TABLE => {
                self.msix.write_table(at, size, value);
                self.wake_if_due()?;
            }
            _ => {}
        }
        Ok(None)
    }

    fn capture(&self) -> BusResult<Option<Blob>> {
        let data = serde_json::to_vec(&self.state()).map_err(|_| BusError::State)?;
        Ok(Some(Blob {
            kind: KIND.to_string(),
            version: STATE_VERSION,
            data,
        }))
    }

    fn restore(&mut self, blob: &Blob) -> BusResult<()> {
        if blob.kind != KIND {
            return Err(BusError::WrongState {
                found: blob.kind.clone(),
                wanted: KIND,
            });
        }
        if blob.version != STATE_VERSION {
            return Err(BusError::WrongVersion {
                kind: KIND,
                version: blob.version,
            });
        }
        let state: TransportState =
            serde_json::from_slice(&blob.data).map_err(|_| BusError::State)?;
        self.take_up(state)
    }

    fn restored(&mut self) {
        // Raise the vector of a change if the configuration no longer reads
        // as the capture kept it.
        if self.core.configuration_moved() {
            self.msix.raise(self.config_vector);
        }
        for index in self.core.restored() {
            self.msix.raise(self.vectors[usize::from(index)]);
        }
        // A failed signal leaves the vector pending, and the device thread
        // sends it after the next notification.
        if let Err(err) = self.wake_if_due() {
            warn!("device thread was not woken for a restore: {err}");
        }
    }
}

impl PciDevice for Transport {
    fn read_config(&mut self, offset: u64, size: u8) -> u32 {
        self.pci.read(offset, size)
    }

    fn write_config(&mut self, offset: u64, size: u8, value: u32) -> io::Result<()> {
        self.pci.write(offset, size, value);
        // The write may have enabled MSI-X or lifted the function mask.
        self.wake_if_due()
    }

    fn bars(&self) -> Vec<PciBar> {
        self.pci.bars()
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, RawFd};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::devices::pci::msix::{
        CAPABILITY_MSIX, ENTRY, ENTRY_CONTROL, MSIX_ENABLE, MSIX_FUNCTION_MASK,
    };
    use crate::devices::virtio::pci::*;
    use crate::devices::virtio::queue::Queue;
    use crate::devices::virtio::transport::{
        STATUS_FAILED, STATUS_FEATURES_OK, STATUS_NEEDS_RESET, VERSION_1,
    };
    use crate::devices::virtio::{Error, Result};

    const RAM_SIZE: u64 = 0x10000;
    const DESC_TABLE: u64 = 0x1000;
    const AVAIL_RING: u64 = 0x2000;
    const USED_RING: u64 = 0x3000;
    const BUFFER: u64 = 0x4000;
    /// Device ID of the entropy device, section 5.4.
    const ENTROPY: u32 = 4;
    /// Address and data the tests write to the entry of vector 1.
    const MESSAGE: (u64, u32) = (0xfee0_1000, 0x41);
    /// Offset of the entry of vector 1 in the BAR.
    const VECTOR_1: u64 = MSIX_TABLE + ENTRY as u64;

    /// Ioeventfd counting its signals, with no eventfd behind it.
    #[derive(Default)]
    struct Signalled(AtomicUsize);

    impl Signalled {
        fn signals(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl AsRawFd for Signalled {
        fn as_raw_fd(&self) -> RawFd {
            -1
        }
    }

    impl IoeventFd for Signalled {
        fn wait(&self, _within: Duration) -> crate::hv::Result<Option<u64>> {
            Ok(None)
        }

        fn signal(&self) -> crate::hv::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Backend filling each writable buffer with `0xa5`. With `fails`
    /// set, it refuses the chain after that many.
    #[derive(Default)]
    struct Filler {
        queues: u16,
        fails: Option<usize>,
        served: usize,
        /// Reported through `configuration`.
        configuration: Option<u64>,
        /// Reported through `outside`.
        host: Option<RawFd>,
        /// Used ring flags read at the last `notify`.
        flags: Arc<AtomicUsize>,
    }

    impl Device for Filler {
        fn device_id(&self) -> u32 {
            ENTROPY
        }

        fn queue_count(&self) -> u16 {
            self.queues.max(1)
        }

        fn queue_size_max(&self) -> u16 {
            8
        }

        fn read_config(&mut self, offset: u64, _size: u8) -> u64 {
            0xc0 + offset
        }

        fn notify(&mut self, _index: u16, queue: &mut Queue, ram: &GuestRam) -> Result<()> {
            let mut flags = [0u8; 2];
            ram.read(USED_RING, &mut flags)
                .map_err(|_| Error::Ring { gpa: USED_RING })?;
            self.flags
                .store(usize::from(u16::from_le_bytes(flags)), Ordering::SeqCst);
            while let Some(chain) = queue.pop(ram)? {
                if self.fails == Some(self.served) {
                    return Err(Error::Indirect);
                }
                self.served += 1;
                let mut written = 0;
                for descriptor in &chain.descriptors {
                    if descriptor.writable() {
                        let filling = vec![0xa5u8; descriptor.len as usize];
                        ram.write(descriptor.addr, &filling)
                            .map_err(|_| Error::Ring {
                                gpa: descriptor.addr,
                            })?;
                        written += descriptor.len;
                    }
                }
                queue.add_used(ram, chain.head, written)?;
            }
            Ok(())
        }

        fn restored(&mut self, index: u16, queue: &mut Queue, ram: &GuestRam) -> Result<()> {
            self.notify(index, queue, ram)
        }

        fn configuration(&self) -> Option<u64> {
            self.configuration
        }

        fn outside(&self) -> Vec<(RawFd, crate::hv::Interest)> {
            match self.host {
                Some(fd) => vec![(fd, crate::hv::Interest::Read)],
                None => Vec::new(),
            }
        }

        fn wake_after(&self) -> Option<Duration> {
            self.host.map(|_| Duration::ZERO)
        }
    }

    /// Returns a transport over `device`, with the ioeventfd of each queue.
    fn transport(device: Filler) -> (Transport, Vec<Arc<Signalled>>) {
        let ram = GuestRam::new(&[(0, RAM_SIZE)]).expect("host pages");
        let mut fds = Vec::new();
        let mut ioeventfds: Vec<Arc<dyn IoeventFd>> = Vec::new();
        for _ in 0..device.queue_count() {
            let fd = Arc::new(Signalled::default());
            ioeventfds.push(fd.clone());
            fds.push(fd);
        }
        (Transport::new(Box::new(device), ram, ioeventfds), fds)
    }

    fn reg(pci: &mut Transport, offset: u64, size: u8) -> u64 {
        BusDevice::read(pci, offset, size)
    }

    fn set(pci: &mut Transport, offset: u64, size: u8, value: u64) {
        BusDevice::write(pci, offset, size, value).expect("register write");
    }

    /// Run the handshake of a driver, then build queue `index` on vector 1
    /// with the rings of the tests.
    fn bring_up(pci: &mut Transport, index: u16) {
        set(pci, COMMON + DRIVER_FEATURE_SELECT, 4, 1);
        set(pci, COMMON + DRIVER_FEATURE, 4, VERSION_1 >> 32);
        set(
            pci,
            COMMON + DEVICE_STATUS,
            1,
            u64::from(STATUS_FEATURES_OK),
        );
        set(pci, COMMON + QUEUE_SELECT, 2, u64::from(index));
        set(pci, COMMON + QUEUE_SIZE, 2, 8);
        set(pci, COMMON + QUEUE_MSIX_VECTOR, 2, 1);
        set(pci, COMMON + QUEUE_DESC_LOW, 4, DESC_TABLE);
        set(pci, COMMON + QUEUE_DRIVER_LOW, 4, AVAIL_RING);
        set(pci, COMMON + QUEUE_DEVICE_LOW, 4, USED_RING);
        set(pci, COMMON + QUEUE_ENABLE, 2, 1);
    }

    /// Write `MESSAGE` to the entry of vector 1, with its mask bit as given.
    fn program_vector(pci: &mut Transport, masked: bool) {
        set(pci, VECTOR_1, 4, MESSAGE.0 & 0xffff_ffff);
        set(pci, VECTOR_1 + 4, 4, MESSAGE.0 >> 32);
        set(pci, VECTOR_1 + 8, 4, u64::from(MESSAGE.1));
        set(pci, VECTOR_1 + ENTRY_CONTROL as u64, 4, u64::from(masked));
    }

    /// Write the upper byte of `Message Control` of the MSI-X capability.
    fn message_control(pci: &mut Transport, bits: u8) {
        // Find the capability the way a driver does.
        let mut at = u64::from(pci.read_config(0x34, 1));
        while pci.read_config(at, 1) as u8 != CAPABILITY_MSIX {
            at = u64::from(pci.read_config(at + 1, 1));
            assert_ne!(at, 0, "no MSI-X capability");
        }
        pci.write_config(at + 3, 1, u32::from(bits))
            .expect("message control");
    }

    /// Publish writable buffer number `count` of 16 bytes in the available
    /// ring, counted from zero.
    fn publish(ram: &GuestRam, count: u16) {
        let mut descriptor = [0u8; 16];
        let at = BUFFER + u64::from(count) * 16;
        descriptor[0..8].copy_from_slice(&at.to_le_bytes());
        descriptor[8..12].copy_from_slice(&16u32.to_le_bytes());
        descriptor[12..14].copy_from_slice(&2u16.to_le_bytes());
        ram.write(DESC_TABLE + u64::from(count) * 16, &descriptor)
            .expect("descriptor");
        ram.write(AVAIL_RING + 4 + u64::from(count) * 2, &count.to_le_bytes())
            .expect("head");
        ram.write(AVAIL_RING + 2, &(count + 1).to_le_bytes())
            .expect("index");
    }

    /// Read `idx` of the used ring.
    fn used_index(ram: &GuestRam) -> u16 {
        let mut bytes = [0u8; 2];
        ram.read(USED_RING + 2, &mut bytes).expect("used index");
        u16::from_le_bytes(bytes)
    }

    #[test]
    fn test_identity_of_modern_device() {
        let (mut pci, _fds) = transport(Filler::default());
        // Vendor of virtio, device `0x1040` plus the entropy ID.
        assert_eq!(pci.read_config(0x00, 4), 0x1044_1af4);
        // Subsystem vendor, and a subsystem ID from `0x40` up.
        assert_eq!(pci.read_config(0x2c, 4), 0x0044_1af4);
        assert_eq!(pci.read_config(0x08, 1), 1, "revision is not 1");
        // No line is raised, so no interrupt pin is named.
        assert_eq!(pci.read_config(0x3d, 1), 0);
        assert_eq!(class_of(1), (0x02, 0x00));
        assert_eq!(class_of(2), (0x01, 0x00));
    }

    #[test]
    fn test_capabilities_name_blocks_of_bar() {
        // Walk the capability list the way a driver does.
        let (mut pci, _fds) = transport(Filler {
            queues: 2,
            ..Default::default()
        });
        // Each virtio capability as `cfg_type`, offset and length, in the
        // order of the list. Each names BAR 0.
        let mut found = Vec::new();
        let mut msix = None;
        let mut at = u64::from(pci.read_config(0x34, 1));
        while at != 0 {
            match pci.read_config(at, 1) as u8 {
                CAPABILITY_VENDOR => {
                    assert_eq!(pci.read_config(at + 4, 1), 0, "not in BAR 0");
                    found.push((
                        pci.read_config(at + 3, 1) as u8,
                        u64::from(pci.read_config(at + 8, 4)),
                        u64::from(pci.read_config(at + 12, 4)),
                    ));
                    if pci.read_config(at + 3, 1) as u8 == CAP_NOTIFY {
                        assert_eq!(pci.read_config(at + 2, 1), 20, "no room for a multiplier");
                        assert_eq!(u64::from(pci.read_config(at + 16, 4)), NOTIFY_STRIDE);
                    }
                }
                CAPABILITY_MSIX => msix = Some(at),
                other => panic!("capability {other:#x} is not expected"),
            }
            at = u64::from(pci.read_config(at + 1, 1));
        }
        assert_eq!(
            found,
            [
                (CAP_COMMON, COMMON, COMMON_SIZE),
                (CAP_NOTIFY, NOTIFY, 2 * NOTIFY_STRIDE),
                (CAP_ISR, ISR, 1),
                (CAP_DEVICE, CONFIG, BLOCK),
            ]
        );
        // A vector per queue and one for configuration, so the table size
        // field reads two. The table and the pending bits are in BAR 0 too.
        let msix = msix.expect("no MSI-X capability");
        assert_eq!(pci.read_config(msix + 2, 2), 2);
        assert_eq!(u64::from(pci.read_config(msix + 4, 4)), MSIX_TABLE);
        assert_eq!(u64::from(pci.read_config(msix + 8, 4)), MSIX_PBA);
    }

    #[test]
    fn test_common_registers_read_back() {
        // A driver reads back each register it wrote before `queue_enable`.
        let (mut pci, _fds) = transport(Filler::default());
        assert_eq!(reg(&mut pci, COMMON + NUM_QUEUES, 2), 1);
        // `queue_size` reads the largest size out of reset.
        assert_eq!(reg(&mut pci, COMMON + QUEUE_SIZE, 2), 8);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_NOTIFY_OFF, 2), 0);
        assert_eq!(
            reg(&mut pci, COMMON + QUEUE_MSIX_VECTOR, 2),
            u64::from(NO_VECTOR)
        );
        set(&mut pci, COMMON + DEVICE_FEATURE_SELECT, 4, 1);
        assert_eq!(reg(&mut pci, COMMON + DEVICE_FEATURE_SELECT, 4), 1);
        assert_eq!(reg(&mut pci, COMMON + DEVICE_FEATURE, 4), VERSION_1 >> 32);
        set(&mut pci, COMMON + DEVICE_FEATURE_SELECT, 4, 2);
        assert_eq!(reg(&mut pci, COMMON + DEVICE_FEATURE, 4), 0);
        set(&mut pci, COMMON + DEVICE_FEATURE_SELECT, 4, 0);
        assert_eq!(reg(&mut pci, COMMON + DEVICE_FEATURE, 4), 0);

        // Both halves of the ring addresses read as written.
        set(&mut pci, COMMON + QUEUE_DESC_LOW, 4, 0x1111_1000);
        set(&mut pci, COMMON + QUEUE_DESC_HIGH, 4, 0x2);
        set(&mut pci, COMMON + QUEUE_DRIVER_HIGH, 4, 0x3);
        set(&mut pci, COMMON + QUEUE_DEVICE_HIGH, 4, 0x4);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_DESC_LOW, 4), 0x1111_1000);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_DESC_HIGH, 4), 0x2);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_DRIVER_HIGH, 4), 0x3);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_DEVICE_HIGH, 4), 0x4);
        // A queue the device does not have reads as size zero.
        set(&mut pci, COMMON + QUEUE_SELECT, 2, 5);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_SIZE, 2), 0);
        // Device configuration space starts at `CONFIG`.
        assert_eq!(reg(&mut pci, CONFIG + 3, 1), 0xc3);
    }

    #[test]
    fn test_reject_legacy_driver() {
        let (mut pci, _fds) = transport(Filler::default());
        // The lower half alone leaves out feature bit 32.
        set(&mut pci, COMMON + DRIVER_FEATURE_SELECT, 4, 0);
        set(&mut pci, COMMON + DRIVER_FEATURE, 4, 0);
        set(
            &mut pci,
            COMMON + DEVICE_STATUS,
            1,
            u64::from(STATUS_FEATURES_OK),
        );
        assert_ne!(
            reg(&mut pci, COMMON + DEVICE_STATUS, 1) & u64::from(STATUS_FAILED),
            0,
            "FEATURES_OK accepted without VERSION_1"
        );
    }

    #[test]
    fn test_vector_past_table_reads_no_vector() {
        let (mut pci, _fds) = transport(Filler::default());
        // One queue, so the table has vectors 0 and 1.
        set(&mut pci, COMMON + QUEUE_MSIX_VECTOR, 2, 1);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_MSIX_VECTOR, 2), 1);
        set(&mut pci, COMMON + QUEUE_MSIX_VECTOR, 2, 2);
        assert_eq!(
            reg(&mut pci, COMMON + QUEUE_MSIX_VECTOR, 2),
            u64::from(NO_VECTOR)
        );
        set(&mut pci, COMMON + CONFIG_MSIX_VECTOR, 2, 9);
        assert_eq!(
            reg(&mut pci, COMMON + CONFIG_MSIX_VECTOR, 2),
            u64::from(NO_VECTOR)
        );
    }

    #[test]
    fn test_notify_write_signals_ioeventfd_of_queue() {
        let (mut pci, fds) = transport(Filler {
            queues: 2,
            ..Default::default()
        });
        // The write serves no queue here, as the device thread does that.
        set(&mut pci, NOTIFY + NOTIFY_STRIDE, 2, 1);
        assert_eq!(fds[0].signals(), 0);
        assert_eq!(fds[1].signals(), 1);
        set(&mut pci, NOTIFY, 4, 0);
        assert_eq!(fds[0].signals(), 1);
        // A notify register of no queue is dropped.
        set(&mut pci, NOTIFY + 2 * NOTIFY_STRIDE, 2, 2);
        assert_eq!((fds[0].signals(), fds[1].signals()), (1, 1));
    }

    #[test]
    fn test_used_chain_sends_message_of_its_vector() {
        let (mut pci, _fds) = transport(Filler::default());
        let ram = pci.core.ram.clone();
        bring_up(&mut pci, 0);
        program_vector(&mut pci, false);
        message_control(&mut pci, MSIX_ENABLE);

        publish(&ram, 0);
        pci.notify(0);
        assert_eq!(used_index(&ram), 1, "chain not served");
        assert_eq!(pci.due(), [MESSAGE]);
        // The message is sent once.
        assert!(pci.due().is_empty());
        // No chain was used, so no message is due.
        pci.notify(0);
        assert!(pci.due().is_empty());
    }

    #[test]
    fn test_masked_vector_stays_pending() {
        let (mut pci, fds) = transport(Filler::default());
        let ram = pci.core.ram.clone();
        bring_up(&mut pci, 0);
        // Each entry is masked out of reset.
        assert_eq!(reg(&mut pci, VECTOR_1 + ENTRY_CONTROL as u64, 4), 1);
        program_vector(&mut pci, true);
        message_control(&mut pci, MSIX_ENABLE);

        publish(&ram, 0);
        pci.notify(0);
        assert!(pci.due().is_empty(), "message of a masked vector is due");
        // Bit 1 of the pending bits is the one of vector 1.
        assert_eq!(reg(&mut pci, MSIX_PBA, 8), 0b10);

        // The unmask wakes the device thread, and it sends the message.
        let woken = fds[0].signals();
        set(&mut pci, VECTOR_1 + ENTRY_CONTROL as u64, 4, 0);
        assert_eq!(fds[0].signals(), woken + 1, "device thread not woken");
        assert_eq!(pci.due(), [MESSAGE]);
        assert_eq!(reg(&mut pci, MSIX_PBA, 8), 0);
    }

    #[test]
    fn test_function_mask_holds_messages() {
        let (mut pci, fds) = transport(Filler::default());
        let ram = pci.core.ram.clone();
        bring_up(&mut pci, 0);
        program_vector(&mut pci, false);

        // MSI-X is not enabled yet, then enabled with the function mask.
        publish(&ram, 0);
        pci.notify(0);
        assert!(pci.due().is_empty(), "message sent with MSI-X off");
        message_control(&mut pci, MSIX_ENABLE | MSIX_FUNCTION_MASK);
        assert!(pci.due().is_empty(), "message sent past the function mask");
        assert_eq!(fds[0].signals(), 0);

        message_control(&mut pci, MSIX_ENABLE);
        assert_eq!(fds[0].signals(), 1, "device thread not woken");
        assert_eq!(pci.due(), [MESSAGE]);
    }

    #[test]
    fn test_refused_chain_needs_reset() {
        // The device uses the first chain and refuses the second. The refusal
        // sets `DEVICE_NEEDS_RESET` and sends no message.
        let (mut pci, _fds) = transport(Filler {
            fails: Some(1),
            ..Default::default()
        });
        let ram = pci.core.ram.clone();
        bring_up(&mut pci, 0);
        program_vector(&mut pci, false);
        message_control(&mut pci, MSIX_ENABLE);

        publish(&ram, 0);
        publish(&ram, 1);
        pci.notify(0);
        assert_eq!(used_index(&ram), 1);
        assert_ne!(
            reg(&mut pci, COMMON + DEVICE_STATUS, 1) & u64::from(STATUS_NEEDS_RESET),
            0,
            "DEVICE_NEEDS_RESET not set"
        );
        assert!(pci.due().is_empty(), "message sent for a refused queue");
        assert_eq!(pci.counts()[1], ("faults", 1));
    }

    #[test]
    fn test_reset_drops_queues_and_pending_vectors() {
        let (mut pci, _fds) = transport(Filler::default());
        let ram = pci.core.ram.clone();
        bring_up(&mut pci, 0);
        program_vector(&mut pci, true);
        message_control(&mut pci, MSIX_ENABLE);
        publish(&ram, 0);
        pci.notify(0);
        assert_eq!(reg(&mut pci, MSIX_PBA, 8), 0b10);

        set(&mut pci, COMMON + DEVICE_STATUS, 1, 0);
        assert_eq!(reg(&mut pci, COMMON + DEVICE_STATUS, 1), 0);
        assert_eq!(reg(&mut pci, COMMON + QUEUE_ENABLE, 2), 0);
        assert_eq!(
            reg(&mut pci, COMMON + QUEUE_MSIX_VECTOR, 2),
            u64::from(NO_VECTOR)
        );
        assert_eq!(reg(&mut pci, MSIX_PBA, 8), 0, "vector pending past a reset");
        // The table belongs to the PCI device, so the reset leaves it.
        assert_eq!(reg(&mut pci, VECTOR_1 + 8, 4), u64::from(MESSAGE.1));
    }

    #[test]
    fn test_capture_restore_queue_and_vectors() {
        // A pending vector and the cursors of a queue are kept by a capture.
        let (mut pci, _fds) = transport(Filler::default());
        let ram = pci.core.ram.clone();
        bring_up(&mut pci, 0);
        program_vector(&mut pci, false);
        message_control(&mut pci, MSIX_ENABLE);
        pci.write_config(0x10, 4, 0xc001_0000).expect("BAR");
        pci.write_config(0x04, 2, 0x2).expect("command");
        publish(&ram, 0);
        pci.notify(0);
        assert_eq!(pci.due(), [MESSAGE]);
        // One more chain is published and not notified before the capture.
        publish(&ram, 1);
        let blob = pci.capture().expect("capture").expect("blob");

        let fds = [Arc::new(Signalled::default())];
        let mut taken_up = Transport::new(
            Box::new(Filler::default()),
            ram.clone(),
            vec![fds[0].clone()],
        );
        taken_up.restore(&blob).expect("restore");
        assert_eq!(
            taken_up.bars(),
            [PciBar {
                index: 0,
                address: 0xc001_0000,
                size: u64::from(BAR_SIZE),
                io: false,
            }]
        );
        assert_eq!(reg(&mut taken_up, COMMON + QUEUE_ENABLE, 2), 1);
        assert_eq!(reg(&mut taken_up, COMMON + QUEUE_MSIX_VECTOR, 2), 1);

        // `restored` serves the chain left in the ring, from the cursors of
        // the capture, and wakes the device thread for its message.
        BusDevice::restored(&mut taken_up);
        assert_eq!(used_index(&ram), 2, "chain served twice or not at all");
        assert_eq!(fds[0].signals(), 1, "device thread not woken");
        assert_eq!(taken_up.due(), [MESSAGE]);
    }

    #[test]
    fn test_restore_reports_changed_configuration() {
        let (mut pci, _fds) = transport(Filler {
            configuration: Some(1),
            ..Default::default()
        });
        bring_up(&mut pci, 0);
        // Vector 1 for a change of configuration as well.
        set(&mut pci, COMMON + CONFIG_MSIX_VECTOR, 2, 1);
        program_vector(&mut pci, false);
        message_control(&mut pci, MSIX_ENABLE);
        let blob = pci.capture().expect("capture").expect("blob");

        let changed = Filler {
            configuration: Some(2),
            ..Default::default()
        };
        let (mut taken_up, _fds) = transport(changed);
        taken_up.restore(&blob).expect("restore");
        BusDevice::restored(&mut taken_up);
        assert_eq!(reg(&mut taken_up, COMMON + CONFIG_GENERATION, 1), 1);
        assert_eq!(taken_up.due(), [MESSAGE]);
    }

    #[test]
    fn test_reject_state_of_another_device() {
        let (pci, _fds) = transport(Filler::default());
        let blob = pci.capture().expect("capture").expect("blob");
        let (mut wider, _fds) = transport(Filler {
            queues: 2,
            ..Default::default()
        });
        assert!(matches!(
            wider.restore(&blob),
            Err(BusError::WrongQueues {
                found: 1,
                wanted: 2
            })
        ));
        let foreign = Blob {
            kind: "virtio-mmio".to_string(),
            version: STATE_VERSION,
            data: Vec::new(),
        };
        assert!(matches!(
            wider.restore(&foreign),
            Err(BusError::WrongState { .. })
        ));
    }

    #[test]
    fn test_host_end_waits_for_each_queue() {
        // Two queues with a host descriptor and a deadline. Neither is
        // reported until the driver has built both.
        let (mut pci, _fds) = transport(Filler {
            queues: 2,
            host: Some(7),
            ..Default::default()
        });
        bring_up(&mut pci, 0);
        assert!(pci.outside().is_empty(), "descriptor offered early");
        assert_eq!(pci.wake_after(), None, "deadline reported early");

        set(&mut pci, COMMON + QUEUE_SELECT, 2, 1);
        set(&mut pci, COMMON + QUEUE_DESC_LOW, 4, DESC_TABLE + 0x4000);
        set(&mut pci, COMMON + QUEUE_DRIVER_LOW, 4, AVAIL_RING + 0x4000);
        set(&mut pci, COMMON + QUEUE_DEVICE_LOW, 4, USED_RING + 0x4000);
        set(&mut pci, COMMON + QUEUE_ENABLE, 2, 1);
        assert_eq!(pci.outside(), [(7, crate::hv::Interest::Read)]);
        assert_eq!(pci.wake_after(), Some(Duration::ZERO));
    }
}
