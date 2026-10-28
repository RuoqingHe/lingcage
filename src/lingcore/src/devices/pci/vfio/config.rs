// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Configuration space of an assigned function as its guest sees it. The
//! BARs and the interrupt capabilities are kept here, so a guest write
//! never moves host resources.

use std::io;

use crate::devices::pci::msix::{self, CAPABILITY_MSIX, MSIX_ENABLE, MSIX_FUNCTION_MASK};
use crate::devices::pci::{
    BAR0, CAPABILITIES_POINTER, COMMAND, COMMAND_MEMORY, COMMAND_WRITABLE, FIRST_CAPABILITY,
    INTERRUPT_LINE, PciBar,
};

/// Bytes of the configuration space of a PCI Express function.
pub(in crate::devices::pci::vfio) const CONFIG_SIZE: usize = 0x1000;
/// The extended capabilities of PCI Express start past the configuration
/// space of a conventional function.
const EXTENDED: usize = 0x100;

const HEADER_TYPE: usize = 0x0e;
const MULTI_FUNCTION: u8 = 1 << 7;
const ROM_ADDRESS: usize = 0x30;
const BARS: u8 = 6;
/// Region index of the expansion ROM, after the BARs.
pub(in crate::devices::pci::vfio) const ROM: u8 = BARS;

const COMMAND_IO: u32 = 1 << 0;

// A BAR of ports sets bit 0, and a BAR of memory holds its type in bits
// 2:1, where 64 bits take the next register as well. The bits below the
// address are flags.
const BAR_IO: u32 = 1 << 0;
const BAR_TYPE: u32 = 0x6;
const BAR_64: u32 = 0x4;
const BAR_IO_FLAGS: u32 = 0x3;
const BAR_MEMORY_FLAGS: u32 = 0xf;
const ROM_ENABLE: u64 = 1 << 0;

const CAPABILITY_MSI: u8 = 0x05;
// MSI `Message Control` holds `MSI Enable` in bit 0, and the vectors the
// function has and the driver enabled, as powers of two, in bits 3:1 and
// 6:4.
const MSI_ENABLE: u8 = 1 << 0;
const MSI_CAPABLE: u8 = 0x7 << 1;
const MSI_ENABLED: u8 = 0x7 << 4;
const MSI_WRITABLE: u8 = MSI_ENABLE | MSI_ENABLED;
/// Largest power of two of MSI vectors, 32 vectors.
const MSI_POWER: u8 = 5;
const MSI_64: u16 = 1 << 7;
const MSI_MASKABLE: u16 = 1 << 8;

const MSIX_LENGTH: usize = 12;
/// MSI-X `Message Control` field `Table Size`, the vectors minus one.
const MSIX_TABLE_SIZE: u16 = 0x7ff;

// IDs of the extended capabilities hidden from the guest.
const ARI: u32 = 0x0e;
const ATS: u32 = 0x0f;
const SRIOV: u32 = 0x10;
const PRI: u32 = 0x13;
const REBAR: u32 = 0x15;
const PASID: u32 = 0x1b;
/// Bits of an extended capability header which hold the offset of the
/// next one.
const NEXT: u32 = 0xfff0_0000;

/// BAR of the function, or its expansion ROM.
#[derive(Clone, Debug)]
pub(in crate::devices::pci::vfio) struct Bar {
    /// Region index, `ROM` for the expansion ROM.
    pub index: u8,
    pub size: u64,
    pub io: bool,
    /// Set if the BAR takes the next register as well.
    wide: bool,
}

/// MSI capability of the function. Its `Message Control` places the
/// registers behind it.
#[derive(Clone, Copy, Debug)]
pub(in crate::devices::pci::vfio) struct Msi {
    at: usize,
    pub wide: bool,
    /// Set if the function masks each vector, with mask and pending bits.
    maskable: bool,
}

impl Msi {
    /// Offset of `Message Control`.
    pub fn control(self) -> usize {
        self.at + 2
    }

    /// Offset of `Message Address`, with `Message Upper Address` behind it
    /// if wide.
    pub fn address(self) -> usize {
        self.at + 4
    }

    /// Offset of `Message Data`.
    pub fn data(self) -> usize {
        self.address() + if self.wide { 8 } else { 4 }
    }

    /// Offset of `Mask Bits`, if the function masks each vector.
    pub fn mask(self) -> Option<usize> {
        self.maskable.then_some(self.data() + 4)
    }

    /// Offset of `Pending Bits`, if the function masks each vector.
    pub fn pending(self) -> Option<usize> {
        self.maskable.then_some(self.data() + 8)
    }

    /// Offset past the end of the capability.
    fn end(self) -> usize {
        self.pending()
            .map_or(self.data() + 2, |pending| pending + 4)
    }
}

/// Returns the offset of the register of BAR `index`, or of the expansion
/// ROM.
fn register(index: u8) -> usize {
    if index == ROM {
        ROM_ADDRESS
    } else {
        BAR0 + usize::from(index) * 4
    }
}

/// Returns the power of two of the MSI vectors the function has, as
/// `Message Control` `control` names it.
fn capable(control: u8) -> u8 {
    ((control & MSI_CAPABLE) >> 1).min(MSI_POWER)
}

/// Configuration space of the function as its guest sees it.
pub(in crate::devices::pci::vfio) struct Config {
    /// Bytes of the function served here at offsets with `emulated` set.
    pub bytes: Vec<u8>,
    /// Bytes served here instead of being read from the host function.
    pub emulated: Vec<bool>,
    /// Bits of each emulated byte the guest may write.
    writable: Vec<u8>,
    pub bars: Vec<Bar>,
    pub msi: Option<Msi>,
    /// Offset of the MSI-X capability.
    pub msix: Option<usize>,
}

impl Config {
    /// Create the configuration space of a function from `bytes` read from
    /// it, and `sizes` of its BARs and its expansion ROM. A function without
    /// MSI or MSI-X is refused, as INTx is not offered.
    pub fn new(mut bytes: Vec<u8>, sizes: [u64; 7]) -> io::Result<Self> {
        bytes.resize(CONFIG_SIZE, 0);
        let mut config = Self {
            bytes,
            emulated: vec![false; CONFIG_SIZE],
            writable: vec![0; CONFIG_SIZE],
            bars: Vec::new(),
            msi: None,
            msix: None,
        };
        // INTx and legacy VGA routing are not offered. GPU drivers use MSI
        // or MSI-X. The host command register is handled separately.
        config.shadow(COMMAND, 2);
        config.bytes[COMMAND..COMMAND + 2].fill(0);
        config.writable[COMMAND..COMMAND + 2].copy_from_slice(&COMMAND_WRITABLE.to_le_bytes());
        // `Interrupt Line`, and `Interrupt Pin` naming no pin.
        config.shadow(INTERRUPT_LINE, 2);
        config.bytes[INTERRUPT_LINE..INTERRUPT_LINE + 2].fill(0);
        config.writable[INTERRUPT_LINE] = 0xff;
        // Each assigned function has its own guest slot.
        config.shadow(HEADER_TYPE, 1);
        config.bytes[HEADER_TYPE] &= !MULTI_FUNCTION;
        config.take_bars(sizes)?;
        config.capabilities()?;
        config.extended_capabilities()?;
        Ok(config)
    }

    /// Keep here the BARs and the expansion ROM, each of the size of its
    /// region of `sizes` and at address zero.
    fn take_bars(&mut self, sizes: [u64; 7]) -> io::Result<()> {
        self.shadow(BAR0, usize::from(BARS) * 4);
        self.shadow(ROM_ADDRESS, 4);
        let mut index = 0;
        while index <= ROM {
            let at = register(index);
            let original = self.read(at, 4) as u32;
            let io = index != ROM && original & BAR_IO != 0;
            let wide = index != ROM && !io && original & BAR_TYPE == BAR_64;
            if wide && index == BARS - 1 {
                return Err(io::Error::other("64-bit BAR in the last BAR register"));
            }
            let size = sizes[usize::from(index)];
            let width = if wide { 8 } else { 4 };
            self.bytes[at..at + width].fill(0);
            if size != 0 {
                if !size.is_power_of_two() || (!wide && size > (1u64 << 32)) {
                    return Err(io::Error::other("invalid VFIO BAR size"));
                }
                let flags = if index == ROM {
                    0
                } else if io {
                    original & BAR_IO_FLAGS
                } else {
                    original & BAR_MEMORY_FLAGS
                };
                self.bytes[at] = flags as u8;
                // The guest writes the address, and `Enable` of the ROM.
                let mask = !(size - 1) | if index == ROM { ROM_ENABLE } else { 0 };
                self.writable[at..at + width].copy_from_slice(&mask.to_le_bytes()[..width]);
                self.bars.push(Bar {
                    index,
                    size,
                    io,
                    wide,
                });
            }
            index += if wide { 2 } else { 1 };
        }
        Ok(())
    }

    /// Keep `length` bytes at `at` here.
    fn shadow(&mut self, at: usize, length: usize) {
        self.emulated[at..at + length].fill(true);
    }

    /// Walk the capabilities, keeping here each header, and the MSI and
    /// MSI-X capabilities.
    fn capabilities(&mut self) -> io::Result<()> {
        self.shadow(CAPABILITIES_POINTER, 1);
        let mut at = usize::from(self.bytes[CAPABILITIES_POINTER]);
        let mut seen = [false; EXTENDED];
        while at != 0 {
            if !(FIRST_CAPABILITY..=EXTENDED - 4).contains(&at) || !at.is_multiple_of(4) || seen[at]
            {
                return Err(io::Error::other("invalid PCI capability chain"));
            }
            seen[at] = true;
            self.shadow(at, 2);
            match self.bytes[at] {
                CAPABILITY_MSI => self.take_msi(at)?,
                CAPABILITY_MSIX => self.take_msix(at)?,
                _ => {}
            }
            at = usize::from(self.bytes[at + 1]);
        }
        if self.msi.is_none() && self.msix.is_none() {
            return Err(io::Error::other(
                "VFIO device needs MSI or MSI-X; INTx is unsupported",
            ));
        }
        Ok(())
    }

    /// Keep here the MSI capability at `at`, with `MSI Enable` and
    /// `Multiple Message Enable` clear.
    fn take_msi(&mut self, at: usize) -> io::Result<()> {
        let control = self.read(at + 2, 2) as u16;
        let msi = Msi {
            at,
            wide: control & MSI_64 != 0,
            maskable: control & MSI_MASKABLE != 0,
        };
        if msi.end() > EXTENDED {
            return Err(io::Error::other("truncated MSI capability"));
        }
        self.shadow(at, msi.end() - at);
        self.bytes[msi.control()] &= !MSI_WRITABLE;
        self.writable[msi.control()] = MSI_WRITABLE;
        // The message address is aligned to four bytes.
        self.writable[msi.address()..msi.data() + 2].fill(0xff);
        self.writable[msi.address()] = 0xfc;
        if let Some(mask) = msi.mask() {
            self.writable[mask..mask + 4].fill(0xff);
        }
        self.msi = Some(msi);
        Ok(())
    }

    /// Keep here the MSI-X capability at `at`, with `MSI-X Enable` and
    /// `Function Mask` clear.
    fn take_msix(&mut self, at: usize) -> io::Result<()> {
        if at + MSIX_LENGTH > EXTENDED {
            return Err(io::Error::other("truncated MSI-X capability"));
        }
        self.shadow(at, MSIX_LENGTH);
        self.bytes[at + 3] &= !(MSIX_ENABLE | MSIX_FUNCTION_MASK);
        self.writable[at + 3] = MSIX_ENABLE | MSIX_FUNCTION_MASK;
        self.msix = Some(at);
        Ok(())
    }

    /// Walk the extended capabilities, hiding from the guest ARI, SR-IOV and
    /// resizable BAR, and ATS, PRI and PASID, all requiring a guest IOMMU that
    /// is not offered.
    fn extended_capabilities(&mut self) -> io::Result<()> {
        let mut at = EXTENDED;
        let mut previous = None;
        let mut seen = vec![false; CONFIG_SIZE];
        loop {
            if !(EXTENDED..=CONFIG_SIZE - 4).contains(&at) || !at.is_multiple_of(4) || seen[at] {
                return Err(io::Error::other("invalid PCIe capability chain"));
            }
            seen[at] = true;
            let header = self.read(at, 4) as u32;
            if header == 0 || header == u32::MAX {
                break;
            }
            let next = (header >> 20) as usize;
            self.shadow(at, 4);
            if let Some(length) = self.hidden(at, header & 0xffff)? {
                if at + length > CONFIG_SIZE || (next > at && at + length > next) {
                    return Err(io::Error::other("truncated PCIe capability"));
                }
                self.shadow(at, length);
                // Drivers also read capabilities at fixed offsets. Keep hidden
                // payloads readable, with writes blocked by the shadow. The
                // capability is unlinked, and the first one, since it can not
                // move, keeps only its link.
                if let Some(prev) = previous {
                    let linked = (self.read(prev, 4) as u32 & !NEXT) | (header & NEXT);
                    self.bytes[prev..prev + 4].copy_from_slice(&linked.to_le_bytes());
                } else {
                    self.bytes[at..at + 4].copy_from_slice(&(header & NEXT).to_le_bytes());
                    previous = Some(at);
                }
            } else {
                previous = Some(at);
            }
            if next == 0 {
                break;
            }
            at = next;
        }
        Ok(())
    }

    /// Returns the bytes of the extended capability of `id` at `at` if it is
    /// hidden from the guest, `None` if the guest sees it.
    fn hidden(&self, at: usize, id: u32) -> io::Result<Option<usize>> {
        let length = match id {
            ARI | ATS | PASID => 8,
            SRIOV => 64,
            PRI => 16,
            REBAR => {
                // NBAR is the count itself, not count minus one.
                // The next capability may immediately follow it.
                let count = ((self.read(at + 8, 4) >> 5) & 0x7) as usize;
                if !(1..=usize::from(BARS)).contains(&count) {
                    return Err(io::Error::other("invalid resizable BAR count"));
                }
                4 + 8 * count
            }
            _ => return Ok(None),
        };
        Ok(Some(length))
    }

    /// Returns a read of `size` bytes at `at`, zero for the bytes past the
    /// end.
    pub fn read(&self, at: usize, size: usize) -> u64 {
        msix::read_bytes(&self.bytes, at as u64, size as u8)
    }

    /// Write `value` to the byte at `at`, keeping the bits the guest may not
    /// write.
    pub fn write_byte(&mut self, at: usize, value: u8) {
        let mask = self.writable[at];
        self.bytes[at] = (self.bytes[at] & !mask) | (value & mask);
        if let Some(msi) = self.msi {
            // Clamp MME to MMC so enabled vectors stay within MMC.
            let control = self.bytes[msi.control()];
            let enabled = ((control & MSI_ENABLED) >> 4).min(capable(control));
            self.bytes[msi.control()] = (control & !MSI_ENABLED) | (enabled << 4);
        }
    }

    /// Returns the vectors of the MSI capability, none without one.
    pub fn msi_vectors(&self) -> usize {
        self.msi
            .map_or(0, |msi| 1 << capable(self.bytes[msi.control()]))
    }

    /// Returns the vectors the driver enabled through MSI, none with MSI
    /// disabled.
    pub fn msi_enabled(&self) -> usize {
        match self.msi.map(|msi| self.bytes[msi.control()]) {
            Some(control) if control & MSI_ENABLE != 0 => 1 << ((control & MSI_ENABLED) >> 4),
            _ => 0,
        }
    }

    /// Returns the vectors of the MSI-X capability, none without one.
    pub fn msix_vectors(&self) -> usize {
        self.msix.map_or(0, |at| {
            usize::from(self.read(at + 2, 2) as u16 & MSIX_TABLE_SIZE) + 1
        })
    }

    /// Returns whether the driver set `MSI-X Enable` and `Function Mask`.
    pub fn msix_control(&self) -> (bool, bool) {
        let control = self.msix.map_or(0, |at| self.bytes[at + 3]);
        (
            control & MSIX_ENABLE != 0,
            control & MSIX_FUNCTION_MASK != 0,
        )
    }

    /// Returns the BARs the guest placed and enabled, for `PciDevice::bars`.
    /// A BAR at address zero is not decoded.
    pub fn decoded(&self) -> Vec<PciBar> {
        let command = self.read(COMMAND, 2) as u32;
        self.bars
            .iter()
            .filter_map(|bar| {
                let enable = if bar.io { COMMAND_IO } else { COMMAND_MEMORY };
                if command & enable == 0 {
                    return None;
                }
                let value = self.read(register(bar.index), if bar.wide { 8 } else { 4 });
                if bar.index == ROM && value & ROM_ENABLE == 0 {
                    return None;
                }
                let address = value & !(bar.size - 1);
                if address == 0 {
                    return None;
                }
                Some(PciBar {
                    index: bar.index,
                    address,
                    size: bar.size,
                    io: bar.io,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::devices::pci::vfio::config::*;

    /// Configuration space of a function with a 32-bit and a 64-bit BAR of
    /// memory, a BAR of ports, an expansion ROM, MSI at 0x40 and MSI-X of four
    /// vectors at 0x60.
    fn gpu() -> Config {
        let mut bytes = vec![0; CONFIG_SIZE];
        bytes[0x14] = 0xc;
        bytes[0x20] = 1;
        bytes[0x34] = 0x40;
        bytes[0x40] = 5;
        bytes[0x41] = 0x60;
        bytes[0x42] = 0x88;
        bytes[0x60] = 0x11;
        bytes[0x62] = 3;
        Config::new(bytes, [64 << 20, 32 << 30, 0, 0, 128, 0, 512 << 10]).unwrap()
    }

    #[test]
    fn test_probe_and_relocate_large_and_io_bars() {
        // Probe a 64-bit BAR, then enable memory and I/O decoding.
        let mut config = gpu();
        for at in 0x14..0x1c {
            config.write_byte(at, 0xff);
        }
        assert_eq!(config.read(0x14, 8), 0xffff_fff8_0000_000c);
        for (i, byte) in (64u64 << 30).to_le_bytes().iter().enumerate() {
            config.write_byte(0x14 + i, *byte);
        }
        config.write_byte(0x21, 0xc0);
        assert!(config.decoded().is_empty());
        config.write_byte(4, 3);
        let bars = config.decoded();
        assert_eq!(
            bars[0],
            PciBar {
                index: 1,
                address: 64 << 30,
                size: 32 << 30,
                io: false
            }
        );
        assert_eq!(
            bars[1],
            PciBar {
                index: 4,
                address: 0xc000,
                size: 128,
                io: true
            }
        );
    }

    #[test]
    fn test_shadow_interrupts_and_capability_headers() {
        let mut config = gpu();
        config.write_byte(0x42, 0xff);
        assert_eq!(config.read(0x42, 1), 0xc9);
        config.write_byte(0x40, 0xff);
        assert_eq!(config.read(0x40, 1), 5);
        assert!(config.emulated[0x44]);
        assert_eq!(config.read(0x3d, 1), 0);
    }

    #[test]
    fn test_place_registers_of_maskable_msi() {
        let mut bytes = gpu().bytes;
        // 64-bit address, a mask bit per vector and four vectors.
        let control = MSI_MASKABLE | MSI_64 | (2 << 1);
        bytes[0x42..0x44].copy_from_slice(&control.to_le_bytes());
        let mut config = Config::new(bytes, [0; 7]).unwrap();
        let msi = config.msi.unwrap();
        assert_eq!(
            (msi.data(), msi.mask(), msi.pending()),
            (0x4c, Some(0x50), Some(0x54))
        );
        // The capability ends behind the pending bits.
        assert!(config.emulated[0x57]);
        assert!(!config.emulated[0x58]);
        assert_eq!(config.msi_vectors(), 4);
        assert_eq!(config.msi_enabled(), 0);
        config.write_byte(0x42, MSI_ENABLE | (1 << 4));
        assert_eq!(config.msi_enabled(), 2);
    }

    #[test]
    fn test_shadow_msix_and_capability_headers() {
        let mut config = gpu();
        // The guest writes `MSI-X Enable` and `Function Mask` alone.
        config.write_byte(0x63, 0xff);
        assert_eq!(config.read(0x63, 1), 0xc0);
        assert_eq!(config.msix_control(), (true, true));
        // The header and the table register are read-only.
        config.write_byte(0x60, 0xff);
        config.write_byte(0x64, 0xff);
        assert_eq!(config.read(0x60, 1), 0x11);
        assert_eq!(config.read(0x64, 1), 0);
        assert!(config.emulated[0x64]);
        assert_eq!(config.msix_vectors(), 4);
    }

    #[test]
    fn test_reject_capability_cycles() {
        let mut bytes = gpu().bytes;
        bytes[0x61] = 0x60;
        assert!(Config::new(bytes, [0; 7]).is_err());
    }

    #[test]
    fn test_hide_rebar_and_preserve_payload() {
        let mut bytes = gpu().bytes;
        bytes[256..260].copy_from_slice(&0x10c1_0015u32.to_le_bytes());
        bytes[264..268].copy_from_slice(&0x0000_0f21u32.to_le_bytes());
        // An adjacent capability must survive hiding the single-entry ReBAR.
        bytes[0x10c..0x110].copy_from_slice(&0x0001_0019u32.to_le_bytes());
        bytes[0x110..0x114].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        let mut config = Config::new(bytes, [0; 7]).unwrap();
        assert_eq!(config.read(256, 4), 0x10c0_0000);
        config.write_byte(264, 0xff);
        assert_eq!(config.read(264, 4), 0x0000_0f21);
        assert!(config.emulated[264]);
        assert_eq!(config.read(0x10c, 4), 0x0001_0019);
        assert_eq!(config.read(0x110, 4), 0x1234_5678);
        assert!(!config.emulated[0x110]);
    }
}
