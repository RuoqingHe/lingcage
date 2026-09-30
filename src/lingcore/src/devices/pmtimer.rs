// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! 32-bit ACPI PM timer named by `X_PM_TMR_BLK` in the FADT (ACPI 6.5,
//! section 4.8.3.3). Firmware uses it to time its delays.

use std::io;
use std::time::{Duration, Instant};

use crate::devices::{Blob, Device, Error, Result};
use crate::hv::vcpu::VmExit;

/// Ports the counter takes. The counter is 32 bits wide, which the FADT
/// reports with `TMR_VAL_EXT`.
pub const SIZE: u16 = 4;

/// Timer frequency in Hz (ACPI 6.5, section 4.8.3.3).
const FREQUENCY: u128 = 3_579_545;
const NANOS: u128 = 1_000_000_000;

const KIND: &str = "pmtimer";
/// Layout version of `PmTimerState`. A blob of another version is
/// reported as `WrongVersion`.
const STATE_VERSION: u32 = 1;

/// ACPI PM timer of a guest.
pub struct PmTimer {
    /// Instant the timer was created or restored.
    since: Instant,
    /// Time counted before `since`.
    counted: Duration,
}

/// Time the timer has counted, encoded as `Blob::data` through
/// serde_json.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct PmTimerState {
    nanos: u64,
}

impl PmTimer {
    /// Create a timer counting from zero.
    pub fn new() -> Self {
        PmTimer {
            since: Instant::now(),
            counted: Duration::ZERO,
        }
    }

    fn counted(&self) -> Duration {
        self.counted + self.since.elapsed()
    }
}

impl Default for PmTimer {
    fn default() -> Self {
        PmTimer::new()
    }
}

/// Returns the counter value after `counted`, which wraps at 32 bits.
fn ticks(counted: Duration) -> u32 {
    (counted.as_nanos() * FREQUENCY / NANOS) as u32
}

impl Device for PmTimer {
    fn read(&mut self, offset: u64, size: u8) -> u64 {
        let value = u64::from(ticks(self.counted())) >> (offset * 8);
        match size {
            1 => value & 0xff,
            2 => value & 0xffff,
            _ => value,
        }
    }

    // The counter is read-only.
    fn write(&mut self, _offset: u64, _size: u8, _value: u64) -> io::Result<Option<VmExit>> {
        Ok(None)
    }

    fn capture(&self) -> Result<Option<Blob>> {
        let state = PmTimerState {
            nanos: self.counted().as_nanos() as u64,
        };
        let data = serde_json::to_vec(&state).map_err(|_| Error::State)?;
        Ok(Some(Blob {
            kind: KIND.to_string(),
            version: STATE_VERSION,
            data,
        }))
    }

    // The counter carries on from the capture, so the time the guest spent
    // stopped is not counted.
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
        let state: PmTimerState = serde_json::from_slice(&blob.data).map_err(|_| Error::State)?;
        self.since = Instant::now();
        self.counted = Duration::from_nanos(state.nanos);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::devices::pmtimer::*;

    #[test]
    fn test_counter_runs_at_timer_frequency() {
        assert_eq!(ticks(Duration::ZERO), 0);
        assert_eq!(ticks(Duration::from_secs(1)), FREQUENCY as u32);
        assert_eq!(ticks(Duration::from_millis(500)), (FREQUENCY / 2) as u32);
    }

    #[test]
    fn test_counter_wraps_at_32_bits() {
        // One second past the wrap of 2^32 ticks.
        let seconds = ((1u128 << 32) / FREQUENCY + 1) as u64;
        let wrapped = ticks(Duration::from_secs(seconds));
        assert_eq!(
            u64::from(wrapped),
            (u128::from(seconds) * FREQUENCY - (1u128 << 32)) as u64
        );
    }

    #[test]
    fn test_counter_moves_forward() {
        let mut timer = PmTimer::new();
        let first = timer.read(0, 4);
        std::thread::sleep(Duration::from_millis(2));
        assert!(timer.read(0, 4) > first, "counter did not move");
    }

    #[test]
    fn test_capture_restore_carries_on() {
        let mut timer = PmTimer::new();
        timer.counted = Duration::from_secs(100);
        let blob = timer.capture().expect("capture").expect("blob");

        let mut taken_up = PmTimer::new();
        taken_up.restore(&blob).expect("restore");
        assert!(
            taken_up.read(0, 4) >= u64::from(ticks(Duration::from_secs(100))),
            "counter went back over a restore"
        );
    }
}
