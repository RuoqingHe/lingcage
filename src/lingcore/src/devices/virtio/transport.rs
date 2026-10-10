// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Bus-independent state and queue handling of a virtio transport:
//! device status, feature negotiation and queue serving.

use log::{debug, warn};

use crate::devices::virtio::Device;
use crate::devices::virtio::queue::Queue;
use crate::devices::{Error as BusError, Result as BusResult};
use crate::mem::GuestRam;

/// Status bit `FEATURES_OK`, driver accepted the features.
pub(in crate::devices::virtio) const STATUS_FEATURES_OK: u32 = 0x08;
/// Status bit `DEVICE_NEEDS_RESET`, device hit an error which it can not
/// recover from.
pub(in crate::devices::virtio) const STATUS_NEEDS_RESET: u32 = 0x40;
/// Status bit `FAILED`, driver gave up on the device.
pub(in crate::devices::virtio) const STATUS_FAILED: u32 = 0x80;

/// `VIRTIO_F_VERSION_1`, feature bit 32. Driver which does not accept it
/// is a legacy driver, which is not supported.
pub(in crate::devices::virtio) const VERSION_1: u64 = 1 << 32;

/// Register of the queue a transport selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::devices::virtio) enum QueueRegister {
    Size,
    DescLow,
    DescHigh,
    AvailLow,
    AvailHigh,
    UsedLow,
    UsedHigh,
    Enable,
}

/// Ring addresses, size and readiness of one queue, plus its cursors.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(in crate::devices::virtio) struct SlotState {
    size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    ready: bool,
    next_avail: u16,
    next_used: u16,
}

/// Ring addresses of one queue, written one register at a time.
#[derive(Default)]
pub(in crate::devices::virtio) struct Slot {
    size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    /// Queue built once the driver enables it.
    pub(in crate::devices::virtio) queue: Option<Queue>,
}

/// Status, features and queues of the device behind a transport.
pub(in crate::devices::virtio) struct Core {
    pub(in crate::devices::virtio) device: Box<dyn Device>,
    pub(in crate::devices::virtio) ram: GuestRam,
    pub(in crate::devices::virtio) status: u32,
    pub(in crate::devices::virtio) driver_features: u64,
    /// Generation of configuration space, bumped once configuration changes.
    /// Guest reads generation before and after reading configuration; a change
    /// between the two means configuration changed under the read.
    pub(in crate::devices::virtio) config_generation: u32,
    /// `Device::configuration` kept by the capture, `None` unless restored.
    /// `restored` compares it with the device.
    pub(in crate::devices::virtio) configuration: Option<u64>,
    pub(in crate::devices::virtio) queues: Vec<Slot>,
    /// Notifications served, from the ioeventfd or a restore.
    notified: u64,
    /// Writes of the driver refused by the transport, a legacy handshake,
    /// a queue it can not index, a notify of wrong width or a chain the
    /// device rejected. Each one is logged at debug, since the driver can
    /// repeat it as fast as it likes.
    pub(in crate::devices::virtio) faults: u64,
}

impl Core {
    /// Create the core of a transport for `device` over `ram`. Each queue
    /// has `size` until the driver writes its own.
    pub(in crate::devices::virtio) fn new(
        device: Box<dyn Device>,
        ram: GuestRam,
        size: u16,
    ) -> Self {
        let queues = (0..device.queue_count())
            .map(|_| Slot {
                size,
                ..Slot::default()
            })
            .collect();
        Core {
            device,
            ram,
            status: 0,
            driver_features: 0,
            config_generation: 0,
            configuration: None,
            queues,
            notified: 0,
            faults: 0,
        }
    }

    /// Returns counts of the transport, then those of the device.
    pub(in crate::devices::virtio) fn counts(&self) -> Vec<(&'static str, u64)> {
        let mut counts = vec![("notified", self.notified), ("faults", self.faults)];
        counts.extend(self.device.counts());
        counts
    }

    /// Returns the features of the device with `VIRTIO_F_VERSION_1` added.
    pub(in crate::devices::virtio) fn offered(&self) -> u64 {
        self.device.features() | VERSION_1
    }

    /// Set the low word of the driver features to `value`, or the high one
    /// with `high` set.
    pub(in crate::devices::virtio) fn set_driver_features(&mut self, high: bool, value: u32) {
        let half = if high { 32 } else { 0 };
        self.driver_features &= !(0xffff_ffffu64 << half);
        self.driver_features |= u64::from(value) << half;
    }

    /// Take a non-zero status write. A write of zero resets the device through
    /// `reset` instead. `FEATURES_OK` without `VIRTIO_F_VERSION_1` means a legacy
    /// driver, and the handshake fails here, before it lays out legacy rings.
    pub(in crate::devices::virtio) fn set_status(&mut self, value: u32) {
        if value & STATUS_FEATURES_OK != 0 && self.driver_features & VERSION_1 == 0 {
            debug!("FEATURES_OK without VIRTIO_F_VERSION_1, status set to FAILED");
            self.faults += 1;
            self.status = value | STATUS_FAILED;
            return;
        }
        self.status = value;
    }

    /// Clear the status and the driver features, and drop the queues, each
    /// of `size` until the driver writes its own.
    pub(in crate::devices::virtio) fn reset(&mut self, size: u16) {
        self.status = 0;
        self.driver_features = 0;
        for slot in &mut self.queues {
            *slot = Slot {
                size,
                ..Slot::default()
            };
        }
    }

    /// Write `value` to `register` of queue `index`. A queue the device does
    /// not have takes no write. Enabling a queue builds it, and a queue which
    /// can not be indexed at its size sets `DEVICE_NEEDS_RESET`.
    pub(in crate::devices::virtio) fn write_queue(
        &mut self,
        index: usize,
        register: QueueRegister,
        value: u32,
    ) {
        let max = self.device.queue_size_max();
        let Some(slot) = self.queues.get_mut(index) else {
            return;
        };
        let value = u64::from(value);
        match register {
            QueueRegister::Size => slot.size = (value as u16).min(max),
            QueueRegister::DescLow => slot.desc = high(slot.desc) | value,
            QueueRegister::DescHigh => slot.desc = low(slot.desc) | (value << 32),
            QueueRegister::AvailLow => slot.avail = high(slot.avail) | value,
            QueueRegister::AvailHigh => slot.avail = low(slot.avail) | (value << 32),
            QueueRegister::UsedLow => slot.used = high(slot.used) | value,
            QueueRegister::UsedHigh => slot.used = low(slot.used) | (value << 32),
            QueueRegister::Enable if value & 0x1 == 0 => slot.queue = None,
            QueueRegister::Enable => {
                match Queue::new(slot.size, slot.desc, slot.avail, slot.used) {
                    Ok(queue) => slot.queue = Some(queue),
                    // Ring can not be indexed at that size, so it is not read
                    // and `DEVICE_NEEDS_RESET` is set.
                    Err(refused) => {
                        debug!("failed to build queue, DEVICE_NEEDS_RESET set: {refused}");
                        self.faults += 1;
                        self.status |= STATUS_NEEDS_RESET;
                    }
                }
            }
        }
    }

    /// Read `register` of queue `index`, or `None` if the device has no
    /// such queue.
    pub(in crate::devices::virtio) fn read_queue(
        &self,
        index: usize,
        register: QueueRegister,
    ) -> Option<u32> {
        let slot = self.queues.get(index)?;
        let value = match register {
            QueueRegister::Size => u32::from(slot.size),
            QueueRegister::DescLow => slot.desc as u32,
            QueueRegister::DescHigh => (slot.desc >> 32) as u32,
            QueueRegister::AvailLow => slot.avail as u32,
            QueueRegister::AvailHigh => (slot.avail >> 32) as u32,
            QueueRegister::UsedLow => slot.used as u32,
            QueueRegister::UsedHigh => (slot.used >> 32) as u32,
            QueueRegister::Enable => u32::from(slot.queue.is_some()),
        };
        Some(value)
    }

    /// Serve queue `index` once the driver notified it, and returns whether
    /// the device used a chain, so the guest is interrupted. A malformed
    /// chain sets `DEVICE_NEEDS_RESET`, it does not end the run.
    pub(in crate::devices::virtio) fn serve(&mut self, index: u16) -> bool {
        let Some(queue) = self
            .queues
            .get_mut(usize::from(index))
            .and_then(|slot| slot.queue.as_mut())
        else {
            return false;
        };
        let (_, answered) = queue.cursors();
        self.notified += 1;
        if let Err(refused) = self.device.notify(index, queue, &self.ram) {
            debug!("queue {index} not served, DEVICE_NEEDS_RESET set: {refused}");
            self.faults += 1;
            self.status |= STATUS_NEEDS_RESET;
            return false;
        }
        // Used index did not move, no chain for the guest to read. Device
        // served on a timer meets empty rings.
        queue.cursors().1 != answered
    }

    /// Returns whether the configuration no longer reads as the capture kept
    /// it, and bumps its generation if so. The guest then reads the
    /// configuration again, and a read across the restore shows as changed.
    pub(in crate::devices::virtio) fn configuration_moved(&mut self) -> bool {
        if self.configuration.is_none() || self.configuration == self.device.configuration() {
            return false;
        }
        self.config_generation = self.config_generation.wrapping_add(1);
        true
    }

    /// Serve each built queue once after a restore, and returns the ones the
    /// device used a chain of. A malformed chain sets `DEVICE_NEEDS_RESET` as
    /// in `serve`, and does not fail the restore.
    pub(in crate::devices::virtio) fn restored(&mut self) -> Vec<u16> {
        let mut used = Vec::new();
        for (index, slot) in self.queues.iter_mut().enumerate() {
            let Some(queue) = slot.queue.as_mut() else {
                continue;
            };
            let index = index as u16;
            let (_, answered) = queue.cursors();
            self.notified += 1;
            if let Err(refused) = self.device.restored(index, queue, &self.ram) {
                self.faults += 1;
                warn!(
                    "queue {index} not served after a restore, DEVICE_NEEDS_RESET set: {refused}"
                );
                self.status |= STATUS_NEEDS_RESET;
                continue;
            }
            if queue.cursors().1 != answered {
                used.push(index);
            }
        }
        used
    }

    /// Returns the state of the queues, for a capture.
    pub(in crate::devices::virtio) fn slots(&self) -> Vec<SlotState> {
        self.queues
            .iter()
            .map(|slot| {
                let (next_avail, next_used) = slot.queue.as_ref().map_or((0, 0), Queue::cursors);
                SlotState {
                    size: slot.size,
                    desc: slot.desc,
                    avail: slot.avail,
                    used: slot.used,
                    ready: slot.queue.is_some(),
                    next_avail,
                    next_used,
                }
            })
            .collect()
    }

    /// Restore the queues of a capture. A count other than the queues of the
    /// device is reported as `WrongQueues`, which means the blob came from
    /// another type of device. A queue marked ready is rebuilt with its
    /// cursors.
    pub(in crate::devices::virtio) fn take_up_slots(
        &mut self,
        slots: Vec<SlotState>,
    ) -> BusResult<()> {
        if slots.len() != self.queues.len() {
            return Err(BusError::WrongQueues {
                found: slots.len(),
                wanted: self.queues.len(),
            });
        }
        for (slot, taken) in self.queues.iter_mut().zip(slots) {
            slot.size = taken.size;
            slot.desc = taken.desc;
            slot.avail = taken.avail;
            slot.used = taken.used;
            slot.queue = None;
            if !taken.ready {
                continue;
            }
            let mut queue = Queue::new(taken.size, taken.desc, taken.avail, taken.used)
                .map_err(|_| BusError::State)?;
            queue.set_cursors(taken.next_avail, taken.next_used);
            slot.queue = Some(queue);
        }
        Ok(())
    }
}

/// Upper 32 bits of `value`.
fn high(value: u64) -> u64 {
    value & 0xffff_ffff_0000_0000
}

/// Lower 32 bits of `value`.
fn low(value: u64) -> u64 {
    value & 0x0000_0000_ffff_ffff
}
