// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! ACPI shutdown device of a hardware-reduced machine. The FADT names its
//! port as the sleep control and sleep status registers (ACPI 6.5,
//! sections 4.8.3.6 and 4.8.3.7). Writing 1 to the port requests a reset.

use std::io;

use crate::devices::Device;
use crate::hv::vcpu::VmExit;

/// Value written to the port for a reset.
pub const RESET: u8 = 1;

/// `SLP_TYP` of soft off, the value `\_S5` carries in the namespace.
pub const SOFT_OFF: u8 = 5;

// The sleep control register holds `SLP_TYP` in bits 4:2 and `SLP_EN` in
// bit 5. Setting `SLP_EN` enters the state `SLP_TYP` names.
const SLEEP_TYPE_SHIFT: u32 = 2;
const SLEEP_ENABLE: u8 = 1 << 5;
const POWER_OFF: u8 = (SOFT_OFF << SLEEP_TYPE_SHIFT) | SLEEP_ENABLE;

/// Reset and sleep control of a guest. A reset ends the run with
/// `VmExit::Reboot` and soft off with `VmExit::Shutdown`.
pub struct Shutdown;

impl Device for Shutdown {
    // The sleep status register reports no wake event.
    fn read(&mut self, _offset: u64, _size: u8) -> u64 {
        0
    }

    // The register is one byte wide, so a wider write counts its low byte.
    fn write(&mut self, _offset: u64, _size: u8, value: u64) -> io::Result<Option<VmExit>> {
        match value as u8 {
            RESET => Ok(Some(VmExit::Reboot)),
            POWER_OFF => Ok(Some(VmExit::Shutdown)),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::devices::shutdown::*;

    #[test]
    fn test_reset_value_exits_reboot() {
        let mut device = Shutdown;
        assert_eq!(
            device
                .write(0, 1, u64::from(RESET))
                .expect("reset register"),
            Some(VmExit::Reboot)
        );
    }

    #[test]
    fn test_soft_off_exits_shutdown() {
        let mut device = Shutdown;
        // The value the firmware writes for a power-off.
        assert_eq!(POWER_OFF, 0x34);
        assert_eq!(
            device.write(0, 1, 0x34).expect("sleep control register"),
            Some(VmExit::Shutdown)
        );
    }

    #[test]
    fn test_other_sleep_states_ignored() {
        let mut device = Shutdown;
        for state in [0u8, 1, 2, 3, 4] {
            let asked = u64::from((state << SLEEP_TYPE_SHIFT) | SLEEP_ENABLE);
            assert_eq!(
                device.write(0, 1, asked).expect("sleep control register"),
                None,
                "sleep state {state} is taken as soft off"
            );
        }
        // `SLP_TYP` of soft off without `SLP_EN` enters no state.
        let asked = u64::from(SOFT_OFF << SLEEP_TYPE_SHIFT);
        assert_eq!(
            device.write(0, 1, asked).expect("sleep control register"),
            None
        );
    }
}
