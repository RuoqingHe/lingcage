// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Virtio block device, section 5.2 of virtio 1.2.
//!
//! A request chain is made of a 16-byte header, data buffers and one
//! writable status byte. The driver can split the fields at any byte
//! boundary (section 2.7.4.1).

use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::time::{Duration, Instant};

use crate::devices::virtio::queue::{Descriptor, Queue};
use crate::devices::virtio::{Device, Error, Result};
use crate::mem::GuestRam;

/// Device ID of block device, section 5.2.
const DEVICE_ID: u32 = 2;
/// Sector size in bytes. Offsets and lengths are counted in sectors.
const SECTOR: u64 = 512;
/// Size of request header in bytes.
const HEADER_SIZE: usize = 16;

/// `VIRTIO_BLK_F_RO`, feature bit 5, the disk takes no writes.
const FEATURE_RO: u64 = 1 << 5;
/// `VIRTIO_BLK_F_FLUSH`, feature bit 9, flush requests are accepted.
const FEATURE_FLUSH: u64 = 1 << 9;

/// `VIRTIO_BLK_T_IN`, read sectors.
const REQUEST_IN: u32 = 0;
/// `VIRTIO_BLK_T_OUT`, write sectors.
const REQUEST_OUT: u32 = 1;
/// `VIRTIO_BLK_T_FLUSH`, flush written data to the disk.
const REQUEST_FLUSH: u32 = 4;

/// `VIRTIO_BLK_S_OK`.
const OK: u8 = 0;
/// `VIRTIO_BLK_S_IOERR`, disk failed the request.
const IOERR: u8 = 1;
/// `VIRTIO_BLK_S_UNSUPP`, request type or shape is not supported.
const UNSUPPORTED: u8 = 2;

/// Rate limit of a disk, in bytes and in requests per second, with a burst
/// of one second's worth. A field of zero is not limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rate {
    /// Bytes moved a second.
    pub bytes: u64,
    /// Requests served a second.
    pub requests: u64,
}

/// Token bucket used to limit bytes or requests of a disk. It is refilled
/// at `rate` tokens per second and holds at most one second's worth.
struct Bucket {
    /// Tokens refilled per second.
    rate: u64,
    /// Tokens held. Below zero while the bucket is in debt.
    held: f64,
    /// Time `held` was last refilled.
    filled: Instant,
}

impl Bucket {
    /// Create a full bucket for `rate` tokens per second.
    fn new(rate: u64) -> Self {
        Bucket {
            rate,
            held: rate as f64,
            filled: Instant::now(),
        }
    }

    /// Take `cost` tokens, or return time to wait for them. Cost over one
    /// second's worth is taken from a full bucket and leaves it in debt.
    fn take(&mut self, cost: u64) -> Option<Duration> {
        let now = Instant::now();
        let rate = self.rate as f64;
        let earned = now.duration_since(self.filled).as_secs_f64() * rate;
        self.held = (self.held + earned).min(rate);
        self.filled = now;
        let want = (cost as f64).min(rate);
        if want > self.held {
            return Some(Duration::from_secs_f64((want - self.held) / rate));
        }
        self.held -= cost as f64;
        None
    }

    /// Put `cost` tokens back, since the other bucket is short.
    fn refund(&mut self, cost: u64) {
        self.held = (self.held + cost as f64).min(self.rate as f64);
    }
}

/// Rate limiter of a disk, with one bucket for bytes and one for requests.
/// A bucket is `None` if its field of `Rate` is zero.
struct Throttle {
    bytes: Option<Bucket>,
    requests: Option<Bucket>,
}

impl Throttle {
    /// Create the buckets of a disk served at `rate`.
    fn new(rate: Rate) -> Self {
        Throttle {
            bytes: (rate.bytes > 0).then(|| Bucket::new(rate.bytes)),
            requests: (rate.requests > 0).then(|| Bucket::new(rate.requests)),
        }
    }

    /// Take the cost of one request moving `bytes`. If either bucket is
    /// short, no token is taken and time to wait is returned.
    fn take(&mut self, bytes: u64) -> Option<Duration> {
        if let Some(wait) = self.requests.as_mut().and_then(|bucket| bucket.take(1)) {
            return Some(wait);
        }
        if let Some(wait) = self.bytes.as_mut().and_then(|bucket| bucket.take(bytes)) {
            if let Some(requests) = &mut self.requests {
                requests.refund(1);
            }
            return Some(wait);
        }
        None
    }
}

/// Block device backed by a file.
pub struct Block {
    disk: File,
    sectors: u64,
    writable: bool,
    /// Rate limit of the disk. `None` serves it as fast as the host reads.
    throttle: Option<Throttle>,
    /// Next time a held request is served.
    due: Option<Instant>,
    /// Requests held back by the rate.
    deferred: u64,
}

impl Block {
    /// Create a block device over `disk`. Its length is only read once here,
    /// a file which grows later is not read beyond the capacity reported.
    ///
    /// A disk which is not `writable` is offered with `VIRTIO_BLK_F_RO`
    /// and refuses a write, so several guests read one file and none of
    /// them writes it.
    pub fn new(mut disk: File, writable: bool) -> io::Result<Self> {
        let bytes = disk.seek(SeekFrom::End(0))?;
        Ok(Block {
            disk,
            sectors: bytes / SECTOR,
            writable,
            throttle: None,
            due: None,
            deferred: 0,
        })
    }

    /// Serve the disk at `rate`.
    pub fn at_rate(mut self, rate: Rate) -> Self {
        self.throttle = Some(Throttle::new(rate));
        self
    }
}

/// Request header, `type` and `sector` fields of `virtio_blk_req`.
struct Header {
    kind: u32,
    sector: u64,
}

impl Device for Block {
    fn device_id(&self) -> u32 {
        DEVICE_ID
    }

    fn features(&self) -> u64 {
        match self.writable {
            true => FEATURE_FLUSH,
            false => FEATURE_FLUSH | FEATURE_RO,
        }
    }

    /// Returns the capacity, sole field of configuration space and length of
    /// the disk file. Clone may be given a file of another length, so restore
    /// compares it.
    fn configuration(&self) -> Option<u64> {
        Some(self.sectors)
    }

    /// Returns bytes of the capacity field, which is the only field in the
    /// configuration space. Read past it returns zero.
    fn read_config(&mut self, offset: u64, size: u8) -> u64 {
        let capacity = self.sectors.to_le_bytes();
        let mut answer = [0u8; 8];
        for (index, byte) in answer.iter_mut().enumerate().take(usize::from(size).min(8)) {
            let at = usize::try_from(offset.saturating_add(index as u64));
            *byte = at
                .ok()
                .and_then(|at| capacity.get(at))
                .copied()
                .unwrap_or(0);
        }
        u64::from_le_bytes(answer)
    }

    /// Returns time until a held request is served.
    fn wake_after(&self) -> Option<Duration> {
        self.due
            .map(|due| due.saturating_duration_since(Instant::now()))
    }

    /// Returns requests held back by the rate.
    fn counts(&self) -> Vec<(&'static str, u64)> {
        vec![("deferred", self.deferred)]
    }

    /// Serve each request in `queue`. Chain without status byte is reported
    /// as `Error::Request`, any other fault is reported in the status byte.
    fn notify(&mut self, _index: u16, queue: &mut Queue, ram: &GuestRam) -> Result<()> {
        // Deadline is set again below if a request is held.
        self.due = None;
        while let Some(mut chain) = queue.pop(ram)? {
            // Trim our copy. A deferred request is read again from the ring.
            let buffers = &mut chain.descriptors;
            let answer = take_status(buffers).ok_or(Error::Request)?;
            // Request past the rate returns to the ring. Device wakes once
            // the bucket holds its cost.
            if let Some(throttle) = &mut self.throttle
                && let Some(wait) = throttle.take(payload(buffers))
            {
                queue.undo_pop();
                self.due = Some(Instant::now() + wait);
                self.deferred += 1;
                return Ok(());
            }
            let (status, written) = self.serve(buffers, ram);
            ram.write(answer, &[status])
                .map_err(|_| Error::Ring { gpa: answer })?;
            // The used length covers a contiguous prefix (virtio 1.2,
            // 2.7.8.2). A failed read can leave a gap before the status.
            let used = if status != OK && buffers.iter().any(|d| d.writable() && d.len != 0) {
                written
            } else {
                written + 1
            };
            queue.add_used(ram, chain.head, used)?;
        }
        Ok(())
    }

    /// Serve requests held at capture time, as a notify does.
    fn restored(&mut self, index: u16, queue: &mut Queue, ram: &GuestRam) -> Result<()> {
        self.notify(index, queue, ram)
    }
}

impl Block {
    /// Serve one request. Returns the status byte and bytes written into
    /// guest RAM.
    fn serve(&mut self, data: &mut [Descriptor], ram: &GuestRam) -> (u8, u32) {
        let Some(header) = take_header(data, ram) else {
            return (UNSUPPORTED, 0);
        };
        match header.kind {
            REQUEST_IN => self.transfer(header.sector, data, ram, true),
            // A driver which took `F_RO` sends no write, and a write
            // which arrives anyway is refused.
            REQUEST_OUT if !self.writable => (IOERR, 0),
            REQUEST_OUT => self.transfer(header.sector, data, ram, false),
            // `Write::flush` on a `File` returns `Ok(())` without syscall,
            // `sync_data` is `fdatasync`.
            REQUEST_FLUSH => match self.disk.sync_data() {
                Ok(()) => (OK, 0),
                Err(_) => (IOERR, 0),
            },
            // TODO: `VIRTIO_BLK_T_GET_ID` is not yet served.
            _ => (UNSUPPORTED, 0),
        }
    }

    /// Move `data` between disk and guest RAM starting from `sector`.
    fn transfer(
        &mut self,
        sector: u64,
        data: &[Descriptor],
        ram: &GuestRam,
        into_guest: bool,
    ) -> (u8, u32) {
        // Skip buffers consumed by the header or status.
        let data = data.iter().filter(|d| d.len != 0);
        let mut length = 0u64;
        for buffer in data.clone() {
            if buffer.writable() != into_guest {
                return (UNSUPPORTED, 0);
            }
            length += u64::from(buffer.len);
        }
        // The used length must fit the data and its status in a u32.
        if length >= u64::from(u32::MAX) || !length.is_multiple_of(SECTOR) {
            return (UNSUPPORTED, 0);
        }
        let Some(end) = sector.checked_add(length / SECTOR) else {
            return (IOERR, 0);
        };
        if end > self.sectors {
            return (IOERR, 0);
        }
        if self.disk.seek(SeekFrom::Start(sector * SECTOR)).is_err() {
            return (IOERR, 0);
        }

        // Bytes move between the file and guest RAM directly, so
        // `descriptor.len` does not decide any host allocation.
        let mut moved = 0u32;
        for descriptor in data {
            let want = descriptor.len as usize;
            if into_guest {
                match ram.fill_from(descriptor.addr, &mut self.disk, want) {
                    Ok(taken) if taken == want => moved += descriptor.len,
                    Ok(taken) => return (IOERR, moved + taken as u32),
                    Err(_) => return (IOERR, moved),
                }
            } else if ram.drain_to(descriptor.addr, &mut self.disk, want).is_err() {
                return (IOERR, moved);
            }
        }
        (OK, moved)
    }
}

/// Bytes to charge after reserving the status byte, before the header.
fn payload(buffers: &[Descriptor]) -> u64 {
    let bytes: u64 = buffers.iter().map(|d| u64::from(d.len)).sum();
    bytes.saturating_sub(HEADER_SIZE as u64)
}

/// Reserve the final writable byte even if the transfer later fails.
fn take_status(buffers: &mut [Descriptor]) -> Option<u64> {
    let last = buffers.iter_mut().rfind(|d| d.len != 0)?;
    if !last.writable() {
        return None;
    }
    last.len -= 1;
    Some(last.addr + u64::from(last.len))
}

/// Read the first 16 bytes, leaving just the data in the descriptors.
fn take_header(buffers: &mut [Descriptor], ram: &GuestRam) -> Option<Header> {
    let mut bytes = [0; HEADER_SIZE];
    let mut filled = 0;
    for buffer in buffers.iter_mut().filter(|d| d.len != 0) {
        if buffer.writable() {
            return None;
        }
        let n = (buffer.len as usize).min(HEADER_SIZE - filled);
        ram.read(buffer.addr, &mut bytes[filled..filled + n]).ok()?;
        buffer.addr += n as u64;
        buffer.len -= n as u32;
        filled += n;
        if filled == HEADER_SIZE {
            return Some(Header {
                kind: u32::from_le_bytes(bytes[0..4].try_into().expect("four bytes")),
                sector: u64::from_le_bytes(bytes[8..16].try_into().expect("eight bytes")),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {

    use crate::devices::virtio::block::*;

    const RAM_SIZE: u64 = 0x10000;
    const DESC_TABLE: u64 = 0x1000;
    const AVAIL_RING: u64 = 0x2000;
    const USED_RING: u64 = 0x3000;
    const HEADER_AT: u64 = 0x4000;
    const DATA_AT: u64 = 0x5000;
    const STATUS_AT: u64 = 0x6000;
    /// `VIRTQ_DESC_F_NEXT` and `VIRTQ_DESC_F_WRITE`.
    const NEXT: u16 = 0x1;
    const WRITE: u16 = 0x2;
    /// Capacity of test disk in sectors.
    const SECTORS: u64 = 8;

    fn ram() -> GuestRam {
        GuestRam::new(&[(0, RAM_SIZE)]).expect("host pages")
    }

    /// Disk of `SECTORS` sectors, sector `n` filled with byte `n`. File is
    /// unlinked once opened.
    fn disk() -> Block {
        let path = std::env::temp_dir().join(format!(
            "lingcore-disk-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let mut bytes = Vec::new();
        for sector in 0..SECTORS {
            bytes.extend(std::iter::repeat_n(sector as u8, SECTOR as usize));
        }
        std::fs::write(&path, &bytes).expect("write the disk");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open the disk");
        std::fs::remove_file(&path).expect("remove the disk");
        Block::new(file, true).expect("measure the disk")
    }

    /// Read sector `index` from the file behind `block`.
    fn sector_of(block: &mut Block, index: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; SECTOR as usize];
        block
            .disk
            .seek(SeekFrom::Start(index * SECTOR))
            .expect("seek");
        std::io::Read::read_exact(&mut block.disk, &mut bytes).expect("read the sector back");
        bytes
    }

    fn describe(ram: &GuestRam, index: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&addr.to_le_bytes());
        bytes[8..12].copy_from_slice(&len.to_le_bytes());
        bytes[12..14].copy_from_slice(&flags.to_le_bytes());
        bytes[14..16].copy_from_slice(&next.to_le_bytes());
        ram.write(DESC_TABLE + u64::from(index) * 16, &bytes)
            .expect("descriptor");
    }

    /// Post a `kind` request at `sector` with one buffer per `(len,
    /// writable)` in `data`, as available entry `slot`.
    fn request(ram: &GuestRam, kind: u32, sector: u64, data: &[(u32, bool)], slot: u16) {
        let mut header = [0u8; 16];
        header[0..4].copy_from_slice(&kind.to_le_bytes());
        header[8..16].copy_from_slice(&sector.to_le_bytes());
        ram.write(HEADER_AT, &header).expect("header");

        let last = data.len() as u16 + 1;
        describe(ram, 0, HEADER_AT, 16, NEXT, 1);
        let mut at = DATA_AT;
        for (index, &(len, writable)) in data.iter().enumerate() {
            let flags = NEXT | if writable { WRITE } else { 0 };
            describe(ram, index as u16 + 1, at, len, flags, index as u16 + 2);
            at += u64::from(len);
        }
        describe(ram, last, STATUS_AT, 1, WRITE, 0);

        ram.write(AVAIL_RING + 4 + u64::from(slot) * 2, &0u16.to_le_bytes())
            .expect("head");
        ram.write(AVAIL_RING + 2, &(slot + 1).to_le_bytes())
            .expect("index");
    }

    fn status(ram: &GuestRam) -> u8 {
        let mut byte = [0u8; 1];
        ram.read(STATUS_AT, &mut byte).expect("status byte");
        byte[0]
    }

    /// Returns `len` field of used ring element `slot`.
    fn reported(ram: &GuestRam, slot: u64) -> u32 {
        let mut bytes = [0u8; 4];
        ram.read(USED_RING + 8 + slot * 8, &mut bytes)
            .expect("used ring");
        u32::from_le_bytes(bytes)
    }

    fn queue() -> Queue {
        Queue::new(8, DESC_TABLE, AVAIL_RING, USED_RING).expect("ring")
    }

    /// Let `by` pass for each bucket of `block`.
    fn pass(block: &mut Block, by: Duration) {
        let throttle = block.throttle.as_mut().expect("a rate");
        for bucket in [&mut throttle.bytes, &mut throttle.requests]
            .into_iter()
            .flatten()
        {
            bucket.filled -= by;
        }
    }

    #[test]
    fn test_rate_holds_request_past_bytes() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk().at_rate(Rate {
            bytes: SECTOR,
            requests: 0,
        });
        request(&ram, REQUEST_IN, 1, &[(SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), OK);
        // Another sector within the same second waits for the bucket.
        request(&ram, REQUEST_IN, 2, &[(SECTOR as u32, true)], 1);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(queue.cursors(), (1, 1), "held request was used");
        let wait = block.wake_after().expect("a deadline");
        assert!(wait <= Duration::from_secs(1), "wait of {wait:?}");
        assert_eq!(block.counts(), vec![("deferred", 1)]);
        pass(&mut block, Duration::from_secs(2));
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(queue.cursors(), (2, 2));
        assert_eq!(status(&ram), OK);
        assert!(block.wake_after().is_none());
    }

    #[test]
    fn test_rate_holds_request_past_count() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk().at_rate(Rate {
            bytes: 0,
            requests: 1,
        });
        request(&ram, REQUEST_FLUSH, 0, &[], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), OK);
        request(&ram, REQUEST_FLUSH, 0, &[], 1);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(queue.cursors(), (1, 1), "held request was used");
        pass(&mut block, Duration::from_secs(1));
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(queue.cursors(), (2, 2));
    }

    #[test]
    fn test_rate_takes_oversize_request_from_full_bucket() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk().at_rate(Rate {
            bytes: SECTOR,
            requests: 0,
        });
        // Two sectors at a rate of one are served at once from a full bucket.
        request(&ram, REQUEST_IN, 1, &[(2 * SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), OK);
        assert_eq!(queue.cursors(), (1, 1));
        // The bucket owes one sector after it, so one sector waits two seconds.
        request(&ram, REQUEST_IN, 3, &[(SECTOR as u32, true)], 1);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(queue.cursors(), (1, 1));
        let wait = block.wake_after().expect("a deadline");
        assert!(wait > Duration::from_millis(1900), "wait of {wait:?}");
    }

    #[test]
    fn test_restored_serves_held_request() {
        // Capture keeps no deadline, so `restored` serves the held request.
        let ram = ram();
        let mut queue = queue();
        let rate = Rate {
            bytes: SECTOR,
            requests: 0,
        };
        let mut block = disk().at_rate(rate);
        request(&ram, REQUEST_IN, 1, &[(SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        request(&ram, REQUEST_IN, 2, &[(SECTOR as u32, true)], 1);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(queue.cursors(), (1, 1), "held request was used");
        let mut restored = disk().at_rate(rate);
        restored.restored(0, &mut queue, &ram).expect("restored");
        assert_eq!(queue.cursors(), (2, 2), "held request was left");
        assert_eq!(status(&ram), OK);
    }

    #[test]
    fn test_notify_drops_stale_deadline() {
        // Next notify drops the deadline of a request held before a reset.
        let ram = ram();
        let mut queue = queue();
        let mut block = disk().at_rate(Rate {
            bytes: SECTOR,
            requests: 0,
        });
        request(&ram, REQUEST_IN, 1, &[(SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        request(&ram, REQUEST_IN, 2, &[(SECTOR as u32, true)], 1);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert!(block.wake_after().is_some());
        ram.write(AVAIL_RING + 2, &0u16.to_le_bytes())
            .expect("index");
        block.notify(0, &mut self::queue(), &ram).expect("notify");
        assert!(
            block.wake_after().is_none(),
            "deadline outlived its request"
        );
    }

    #[test]
    fn test_capacity_config() {
        let mut block = disk();
        assert_eq!(block.read_config(0, 8), SECTORS);
        // Two 4-byte reads give the same capacity.
        assert_eq!(block.read_config(0, 4), SECTORS);
        assert_eq!(block.read_config(4, 4), 0);
        // Read past the field returns zero.
        assert_eq!(block.read_config(64, 4), 0);
    }

    #[test]
    fn test_read_sector() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        request(&ram, REQUEST_IN, 3, &[(SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");

        let mut read = vec![0u8; SECTOR as usize];
        ram.read(DATA_AT, &mut read).expect("buffer");
        assert_eq!(read, vec![3u8; SECTOR as usize], "wrong sector read");
        assert_eq!(status(&ram), OK);
        assert_eq!(
            reported(&ram, 0),
            SECTOR as u32 + 1,
            "status byte not counted"
        );
    }

    #[test]
    fn test_read_across_buffers() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        // Three sectors in three buffers.
        request(
            &ram,
            REQUEST_IN,
            1,
            &[
                (SECTOR as u32, true),
                (SECTOR as u32, true),
                (SECTOR as u32, true),
            ],
            0,
        );
        block.notify(0, &mut queue, &ram).expect("notify");

        let mut read = vec![0u8; 3 * SECTOR as usize];
        ram.read(DATA_AT, &mut read).expect("buffers");
        assert_eq!(&read[..512], &[1u8; 512]);
        assert_eq!(&read[512..1024], &[2u8; 512]);
        assert_eq!(&read[1024..], &[3u8; 512]);
        assert_eq!(status(&ram), OK);
        assert_eq!(reported(&ram, 0), 3 * SECTOR as u32 + 1);
    }

    #[test]
    fn test_write_sector() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        ram.write(DATA_AT, &[0xa5u8; SECTOR as usize])
            .expect("fill the buffer");
        request(&ram, REQUEST_OUT, 5, &[(SECTOR as u32, false)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");

        assert_eq!(status(&ram), OK);
        // Write leaves guest RAM untouched, used length is the status byte.
        assert_eq!(reported(&ram, 0), 1);
        assert_eq!(sector_of(&mut block, 5), vec![0xa5u8; SECTOR as usize]);
    }

    #[test]
    fn test_write_header_and_sector_in_one_buffer() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk().at_rate(Rate {
            bytes: SECTOR,
            requests: 0,
        });
        request(&ram, REQUEST_OUT, 4, &[], 0);
        ram.write(HEADER_AT + 16, &[0x5a; SECTOR as usize]).unwrap();
        ram.write(STATUS_AT, &[0xff]).unwrap();
        describe(&ram, 0, HEADER_AT, 16 + SECTOR as u32, NEXT, 1);

        block.notify(0, &mut queue, &ram).expect("write");

        assert_eq!(status(&ram), OK);
        assert_eq!(reported(&ram, 0), 1);
        assert_eq!(sector_of(&mut block, 4), [0x5a; SECTOR as usize]);
        assert_eq!(sector_of(&mut block, 3), [3; SECTOR as usize]);
        assert_eq!(sector_of(&mut block, 5), [5; SECTOR as usize]);

        // The shared buffer used the whole bucket.
        request(&ram, REQUEST_IN, 4, &[(SECTOR as u32, true)], 1);
        block.notify(0, &mut queue, &ram).expect("read");
        assert_eq!(queue.cursors(), (1, 1));
    }

    #[test]
    fn test_read_split_header_and_status_after_data() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        // Put the sector field in a separate buffer. The status byte
        // shares the final buffer with the data.
        request(&ram, REQUEST_IN, 6, &[], 0);
        ram.write(HEADER_AT + 64, &6u64.to_le_bytes()).unwrap();
        ram.write(HEADER_AT + 8, &[0xff; 8]).unwrap();
        describe(&ram, 0, HEADER_AT, 8, NEXT, 1);
        describe(&ram, 1, HEADER_AT + 64, 8, NEXT, 2);
        describe(&ram, 2, DATA_AT, SECTOR as u32 + 1, WRITE, 0);
        ram.write(DATA_AT + SECTOR, &[0xff]).unwrap();

        block.notify(0, &mut queue, &ram).expect("read");

        let mut data = [0; SECTOR as usize + 1];
        ram.read(DATA_AT, &mut data).unwrap();
        assert_eq!(reported(&ram, 0), SECTOR as u32 + 1);
        assert_eq!(&data[..SECTOR as usize], &[6; SECTOR as usize]);
        assert_eq!(data[SECTOR as usize], OK);
    }

    #[test]
    fn test_refused_read_leaves_data_before_status_intact() {
        let ram = ram();
        let mut block = disk();
        request(&ram, REQUEST_IN, SECTORS, &[], 0);
        describe(&ram, 1, DATA_AT, SECTOR as u32 + 1, WRITE, 0);
        let mut bytes = [0xa5; SECTOR as usize + 1];
        ram.write(DATA_AT, &bytes).unwrap();

        block.notify(0, &mut queue(), &ram).expect("read");

        ram.read(DATA_AT, &mut bytes).unwrap();
        assert_eq!(bytes[SECTOR as usize], IOERR);
        assert_eq!(&bytes[..SECTOR as usize], &[0xa5; SECTOR as usize]);
        assert_eq!(reported(&ram, 0), 0);
    }

    #[test]
    fn test_read_only_disk_refuses_writes() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();
        block.writable = false;

        assert_eq!(block.features() & FEATURE_RO, FEATURE_RO);
        ram.write(DATA_AT, &[0xa5u8; SECTOR as usize])
            .expect("fill the buffer");
        request(&ram, REQUEST_OUT, 5, &[(SECTOR as u32, false)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");

        assert_eq!(status(&ram), IOERR);
        assert_eq!(reported(&ram, 0), 1);
        // Sector 5 still holds what the disk was filled with.
        assert_eq!(sector_of(&mut block, 5), vec![5u8; SECTOR as usize]);
    }

    #[test]
    fn test_read_only_disk_still_reads() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();
        block.writable = false;

        request(&ram, REQUEST_IN, 3, &[(SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");

        assert_eq!(status(&ram), OK);
        let mut landed = vec![0u8; SECTOR as usize];
        ram.read(DATA_AT, &mut landed).expect("read the buffer");
        assert_eq!(landed, vec![3u8; SECTOR as usize]);
    }

    #[test]
    fn test_reject_read_past_end() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        // Two sectors from `SECTORS - 1` end one past the disk.
        request(
            &ram,
            REQUEST_IN,
            SECTORS - 1,
            &[(2 * SECTOR as u32, true)],
            0,
        );
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), IOERR);

        // Start of `u64::MAX` overflows the end computation.
        request(&ram, REQUEST_IN, u64::MAX, &[(SECTOR as u32, true)], 1);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), IOERR, "sector past the end was read");
    }

    #[test]
    fn test_reject_write_past_end() {
        // A refused write does not grow the backing file.
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();
        let before = block.disk.metadata().expect("measure").len();

        // Write past the end would grow the backing file, so range check
        // refuses it before the seek.
        request(&ram, REQUEST_OUT, SECTORS, &[(SECTOR as u32, false)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), IOERR);
        assert_eq!(
            block.disk.metadata().expect("measure").len(),
            before,
            "write past the end grew the backing file"
        );

        // Write starting inside the disk but ending past it is refused too.
        request(
            &ram,
            REQUEST_OUT,
            SECTORS - 1,
            &[(2 * SECTOR as u32, false)],
            1,
        );
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), IOERR);
        assert_eq!(block.disk.metadata().expect("measure").len(), before);
    }

    #[test]
    fn test_short_read_reported_ioerr() {
        let ram = ram();
        let mut queue = queue();

        // Capacity was read once. A file shrunk afterwards has sectors inside
        // the capacity but no bytes behind them.
        let mut block = disk();
        block
            .disk
            .set_len(4 * SECTOR)
            .expect("shrink the disk after measuring");

        request(&ram, REQUEST_IN, 6, &[(SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("serve");
        assert_eq!(status(&ram), IOERR, "short read from disk reported as OK");
    }

    #[test]
    fn test_partial_read_reports_written_prefix() {
        let ram = ram();
        let mut block = disk();
        block.disk.set_len(3 * SECTOR + 42).unwrap();
        ram.write(DATA_AT, &[0xa5; SECTOR as usize]).unwrap();
        request(&ram, REQUEST_IN, 3, &[(SECTOR as u32, true)], 0);

        block.notify(0, &mut queue(), &ram).expect("read");

        let mut bytes = [0; 43];
        ram.read(DATA_AT, &mut bytes).unwrap();
        assert_eq!(&bytes[..42], &[3; 42]);
        assert_eq!(bytes[42], 0xa5);
        assert_eq!(status(&ram), IOERR);
        assert_eq!(reported(&ram, 0), 42);
    }

    #[test]
    fn test_reject_partial_sector() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        request(&ram, REQUEST_IN, 0, &[(100, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), UNSUPPORTED);
    }

    #[test]
    fn test_reject_wrong_direction() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        // Read into a device-readable buffer is refused.
        request(&ram, REQUEST_IN, 0, &[(SECTOR as u32, false)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), UNSUPPORTED);

        // Write out of a device-writable buffer is refused.
        request(&ram, REQUEST_OUT, 0, &[(SECTOR as u32, true)], 1);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), UNSUPPORTED);
    }

    #[test]
    fn test_unsupported_request_type() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        request(&ram, 0xdead, 0, &[(SECTOR as u32, true)], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), UNSUPPORTED);
        assert_eq!(reported(&ram, 0), 0, "unsupported request moved bytes");
    }

    #[test]
    fn test_flush_without_data() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        request(&ram, REQUEST_FLUSH, 0, &[], 0);
        block.notify(0, &mut queue, &ram).expect("notify");
        assert_eq!(status(&ram), OK);
    }

    #[test]
    fn test_chain_without_status_byte() {
        let ram = ram();
        let mut queue = queue();
        let mut block = disk();

        // Single read-only descriptor leaves no status byte to write.
        describe(&ram, 0, HEADER_AT, 16, 0, 0);
        ram.write(AVAIL_RING + 4, &0u16.to_le_bytes())
            .expect("head");
        ram.write(AVAIL_RING + 2, &1u16.to_le_bytes())
            .expect("index");

        assert_eq!(
            block.notify(0, &mut queue, &ram).unwrap_err(),
            Error::Request
        );
    }
}
