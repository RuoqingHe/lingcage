// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! CMOS real-time clock behind an index port and a data port. The
//! firmware and the guest read the date and time of the host from it, in
//! UTC. Alarms and periodic interrupts are not supported.

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::devices::{Blob, Device, Error, Result};
use crate::hv::vcpu::VmExit;

/// Ports the clock takes, the index port and the data port behind it.
pub const SIZE: u16 = 2;

const INDEX: u64 = 0;
/// Bit 7 of the index port masks NMIs and the others name a register.
const INDEX_MASK: u8 = 0x7f;

const SECONDS: u8 = 0x00;
const MINUTES: u8 = 0x02;
const HOURS: u8 = 0x04;
const WEEKDAY: u8 = 0x06;
const DAY: u8 = 0x07;
const MONTH: u8 = 0x08;
const YEAR: u8 = 0x09;
const STATUS_A: u8 = 0x0a;
const STATUS_B: u8 = 0x0b;
const STATUS_D: u8 = 0x0d;
/// CMOS register holding the century in BCD.
pub const CENTURY: u8 = 0x32;

/// Status register A `UIP`, set while the time updates.
const UPDATE_IN_PROGRESS: u8 = 1 << 7;
/// Status register A bits selecting the 32.768 kHz time base.
const TIME_BASE: u8 = 1 << 5;
/// Status register B bit for 24-hour mode. With bit 2 clear the time is
/// in BCD.
const HOURS_24: u8 = 1 << 1;
/// Status register D `VRT`, set when the clock kept power and its time is
/// valid.
const VALID: u8 = 1 << 7;

/// Duration `UIP` reads as set before each second, 244 us on a real
/// clock. A guest reading it clear has that long to read the time.
const UPDATE: Duration = Duration::from_micros(244);

const DAY_SECONDS: u64 = 86_400;
/// Days of each month in a year without a leap day.
const MONTH_DAYS: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

const KIND: &str = "cmos";
/// Layout version of `CmosState`. A blob of another version is
/// reported as `WrongVersion`.
const STATE_VERSION: u32 = 1;

fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

/// Returns the year, month and day of the month `days` after 1970-01-01.
fn date(mut days: u64) -> (u64, u64, u64) {
    let mut year = 1970;
    loop {
        let length = if leap(year) { 366 } else { 365 };
        if days < length {
            break;
        }
        days -= length;
        year += 1;
    }
    let mut month = 0;
    loop {
        let mut length = MONTH_DAYS[month];
        if month == 1 && leap(year) {
            length += 1;
        }
        if days < length {
            break;
        }
        days -= length;
        month += 1;
    }
    (year, month as u64 + 1, days + 1)
}

/// Returns `value` below 100 in BCD.
fn bcd(value: u64) -> u8 {
    ((value / 10) << 4 | (value % 10)) as u8
}

/// Returns register `index` of a clock reading `now` since the epoch. The
/// time is in BCD and 24-hour mode, as status register B says.
fn register(index: u8, now: Duration) -> u8 {
    let days = now.as_secs() / DAY_SECONDS;
    let seconds = now.as_secs() % DAY_SECONDS;
    let (year, month, day) = date(days);
    match index {
        SECONDS => bcd(seconds % 60),
        MINUTES => bcd(seconds / 60 % 60),
        HOURS => bcd(seconds / 3600),
        // Sunday is day 1, and 1970-01-01 was a Thursday.
        WEEKDAY => bcd((days + 4) % 7 + 1),
        DAY => bcd(day),
        MONTH => bcd(month),
        YEAR => bcd(year % 100),
        CENTURY => bcd(year / 100),
        STATUS_A => {
            let left = Duration::from_secs(1) - Duration::from_nanos(u64::from(now.subsec_nanos()));
            if left <= UPDATE {
                TIME_BASE | UPDATE_IN_PROGRESS
            } else {
                TIME_BASE
            }
        }
        STATUS_B => HOURS_24,
        STATUS_D => VALID,
        _ => 0,
    }
}

/// CMOS real-time clock of a guest. It reads the time of the host and
/// drops writes to registers.
#[derive(Default)]
pub struct Cmos {
    index: u8,
}

/// Index port of the clock, encoded as `Blob::data` through serde_json.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct CmosState {
    index: u8,
}

impl Device for Cmos {
    fn read(&mut self, offset: u64, _size: u8) -> u64 {
        if offset == INDEX {
            return u64::from(self.index);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        u64::from(register(self.index & INDEX_MASK, now))
    }

    // The ports are one byte wide, so a wider write counts its low byte.
    fn write(&mut self, offset: u64, _size: u8, value: u64) -> io::Result<Option<VmExit>> {
        if offset == INDEX {
            self.index = value as u8;
        }
        Ok(None)
    }

    fn capture(&self) -> Result<Option<Blob>> {
        let state = CmosState { index: self.index };
        let data = serde_json::to_vec(&state).map_err(|_| Error::State)?;
        Ok(Some(Blob {
            kind: KIND.to_string(),
            version: STATE_VERSION,
            data,
        }))
    }

    fn restore(&mut self, blob: &Blob) -> Result<()> {
        if blob.kind != KIND {
            return Err(Error::WrongState {
                found: blob.kind.clone(),
                wanted: KIND,
            });
        }
        if blob.version != STATE_VERSION {
            return Err(Error::WrongVersion {
                kind: KIND,
                version: blob.version,
            });
        }
        let state: CmosState = serde_json::from_slice(&blob.data).map_err(|_| Error::State)?;
        self.index = state.index;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::devices::cmos::*;

    /// 2024-02-29 23:59:58 UTC, a Thursday, in seconds since the epoch.
    const LEAP_DAY: u64 = 1_709_251_198;

    #[test]
    fn test_date_and_time_in_bcd() {
        let now = Duration::from_secs(LEAP_DAY);
        assert_eq!(register(SECONDS, now), 0x58);
        assert_eq!(register(MINUTES, now), 0x59);
        assert_eq!(register(HOURS, now), 0x23);
        assert_eq!(register(WEEKDAY, now), 0x05);
        assert_eq!(register(DAY, now), 0x29);
        assert_eq!(register(MONTH, now), 0x02);
        assert_eq!(register(YEAR, now), 0x24);
        assert_eq!(register(CENTURY, now), 0x20);
    }

    #[test]
    fn test_date_after_leap_day() {
        // Two seconds later it is the first of March.
        let now = Duration::from_secs(LEAP_DAY + 2);
        assert_eq!(register(HOURS, now), 0x00);
        assert_eq!(register(WEEKDAY, now), 0x06);
        assert_eq!(register(DAY, now), 0x01);
        assert_eq!(register(MONTH, now), 0x03);
        assert_eq!(date(0), (1970, 1, 1));
        assert_eq!(date(365), (1971, 1, 1));
    }

    #[test]
    fn test_update_in_progress_ahead_of_second() {
        let idle = Duration::new(LEAP_DAY, 500_000_000);
        assert_eq!(register(STATUS_A, idle) & UPDATE_IN_PROGRESS, 0);
        let updating = Duration::new(LEAP_DAY, 999_900_000);
        assert_eq!(
            register(STATUS_A, updating) & UPDATE_IN_PROGRESS,
            UPDATE_IN_PROGRESS
        );
    }

    #[test]
    fn test_status_registers() {
        let now = Duration::from_secs(LEAP_DAY);
        // The time is in BCD and 24-hour mode, and the clock kept power.
        assert_eq!(register(STATUS_B, now), HOURS_24);
        assert_eq!(register(STATUS_D, now), VALID);
    }

    #[test]
    fn test_index_port_keeps_nmi_mask() {
        let mut clock = Cmos::default();
        // Bit 7 masks NMIs and the register is still status D.
        clock.write(INDEX, 1, 0x8d).expect("index port");
        assert_eq!(clock.read(INDEX, 1), 0x8d);
        assert_eq!(clock.read(1, 1), u64::from(VALID));
    }

    #[test]
    fn test_capture_restore_index() {
        let mut clock = Cmos::default();
        clock
            .write(INDEX, 1, u64::from(STATUS_D))
            .expect("index port");
        let blob = clock.capture().expect("capture").expect("blob");

        let mut taken_up = Cmos::default();
        taken_up.restore(&blob).expect("restore");
        assert_eq!(taken_up.read(1, 1), u64::from(VALID));
    }
}
