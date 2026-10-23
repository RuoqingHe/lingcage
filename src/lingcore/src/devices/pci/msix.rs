// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! MSI-X capability of a PCI device, section 6.8.2 of PCI Local Bus 3.0.
//! Its table and pending bits are reached through the BAR of the device.

use crate::devices::pci::PciConfiguration;
use crate::devices::{Error, Result};

/// ID of the MSI-X capability.
pub(crate) const CAPABILITY_MSIX: u8 = 0x11;
/// `Message Control` bit `MSI-X Enable`, in its upper byte.
pub(crate) const MSIX_ENABLE: u8 = 1 << 7;
/// `Message Control` bit `Function Mask`, in its upper byte.
pub(crate) const MSIX_FUNCTION_MASK: u8 = 1 << 6;
/// Bytes of an entry of the MSI-X table holding an address, data and
/// control.
pub(crate) const ENTRY: usize = 16;
/// Offset of `Vector Control` in an entry. Bit 0 masks the vector.
pub(crate) const ENTRY_CONTROL: usize = 12;

/// MSI-X capability of a device, with its table and pending bits.
/// `Message Control` is kept in configuration space, so the methods
/// reading it take the `PciConfiguration` holding the capability.
pub struct Msix {
    /// Offset of the capability in the configuration space.
    capability: usize,
    /// MSI-X table, `ENTRY` bytes per vector.
    table: Vec<u8>,
    /// Vectors raised and not yet sent, the pending bits a guest reads.
    pending: Vec<bool>,
}

impl Msix {
    /// Create a capability of `vectors` vectors and add it to `pci`. The
    /// table and the pending bits sit at `table_offset` and `pba_offset` of
    /// BAR 0.
    pub fn new(
        pci: &mut PciConfiguration,
        vectors: usize,
        table_offset: u64,
        pba_offset: u64,
    ) -> Self {
        // `Message Control` carries the table size minus one, and the table
        // and the pending bits are named by their offsets in BAR 0.
        let mut body = ((vectors - 1) as u16).to_le_bytes().to_vec();
        body.extend_from_slice(&(table_offset as u32).to_le_bytes());
        body.extend_from_slice(&(pba_offset as u32).to_le_bytes());
        let capability = pci.add_capability(CAPABILITY_MSIX, &body);
        pci.set_writable(capability + 3, MSIX_ENABLE | MSIX_FUNCTION_MASK);

        Msix {
            capability,
            table: new_table(vectors),
            pending: vec![false; vectors],
        }
    }

    /// Returns the number of vectors in the table.
    pub fn vectors(&self) -> usize {
        self.pending.len()
    }

    /// Mark `vector` as pending. `due` returns its message once the guest
    /// unmasks it, and a vector past the table is ignored.
    pub fn raise(&mut self, vector: u16) {
        if let Some(pending) = self.pending.get_mut(usize::from(vector)) {
            *pending = true;
        }
    }

    /// Clear the pending bits. The table stays.
    pub fn clear_pending(&mut self) {
        self.pending.fill(false);
    }

    /// Returns whether the guest enabled MSI-X in `pci` with no function
    /// mask.
    fn enabled(&self, pci: &PciConfiguration) -> bool {
        let control = pci.read(self.capability as u64 + 3, 1) as u8;
        control & MSIX_ENABLE != 0 && control & MSIX_FUNCTION_MASK == 0
    }

    /// Returns table entry of `vector`.
    fn entry(&self, vector: usize) -> &[u8; ENTRY] {
        &self.table.as_chunks::<ENTRY>().0[vector]
    }

    /// Returns whether `vector` is pending and the guest has it unmasked.
    fn sendable(&self, vector: usize) -> bool {
        self.pending[vector] && !masked(self.entry(vector))
    }

    /// Returns whether `due` has a message to return.
    pub fn any_due(&self, pci: &PciConfiguration) -> bool {
        self.enabled(pci) && (0..self.pending.len()).any(|vector| self.sendable(vector))
    }

    /// Returns the address and data of the message of each pending vector
    /// the guest has unmasked, and clears its pending bit.
    pub fn due(&mut self, pci: &PciConfiguration) -> Vec<(u64, u32)> {
        let mut messages = Vec::new();
        if !self.enabled(pci) {
            return messages;
        }
        for vector in 0..self.pending.len() {
            if !self.sendable(vector) {
                continue;
            }
            self.pending[vector] = false;
            messages.push(message(self.entry(vector)));
        }
        messages
    }

    /// Returns a read of `size` bytes at `offset` of the table.
    pub fn read_table(&self, offset: u64, size: u8) -> u64 {
        read_bytes(&self.table, offset, size)
    }

    /// Handle a write of `size` bytes at `offset` of the table. Of
    /// `Vector Control` only the mask bit is kept.
    pub fn write_table(&mut self, offset: u64, size: u8, value: u64) {
        write_table(&mut self.table, offset, size, value);
    }

    /// Returns a read of `size` bytes at `offset` of the pending bits, one
    /// bit per vector.
    pub fn read_pending(&self, offset: u64, size: u8) -> u64 {
        let mut bits = vec![0u8; self.pending.len().div_ceil(8)];
        for (vector, pending) in self.pending.iter().enumerate() {
            if *pending {
                bits[vector / 8] |= 1 << (vector % 8);
            }
        }
        read_bytes(&bits, offset, size)
    }

    /// Returns the table, for a capture.
    pub fn table(&self) -> Vec<u8> {
        self.table.clone()
    }

    /// Returns the pending bits, for a capture.
    pub fn pending(&self) -> Vec<bool> {
        self.pending.clone()
    }

    /// Restore `table` and `pending` of a capture. Either of another size
    /// is reported as `State`.
    pub fn restore(&mut self, table: Vec<u8>, pending: Vec<bool>) -> Result<()> {
        if table.len() != self.table.len() || pending.len() != self.pending.len() {
            return Err(Error::State);
        }
        self.table = table;
        self.pending = pending;
        Ok(())
    }
}

/// Returns a table with each vector masked.
pub(in crate::devices::pci) fn new_table(vectors: usize) -> Vec<u8> {
    let mut table = vec![0; vectors * ENTRY];
    for vector in table.as_chunks_mut::<ENTRY>().0 {
        vector[ENTRY_CONTROL] = 1;
    }
    table
}

/// Returns the address and data of the message of table `entry`.
pub(in crate::devices::pci) fn message(entry: &[u8; ENTRY]) -> (u64, u32) {
    (
        u64::from_le_bytes(entry[0..8].try_into().expect("eight bytes")),
        u32::from_le_bytes(entry[8..12].try_into().expect("four bytes")),
    )
}

/// Returns whether table `entry` masks its vector.
pub(in crate::devices::pci) fn masked(entry: &[u8; ENTRY]) -> bool {
    entry[ENTRY_CONTROL] & 1 != 0
}

/// Write `size` bytes of `value` at `offset` of `table`, keeping the
/// reserved bits of `Vector Control`.
pub(in crate::devices::pci) fn write_table(table: &mut [u8], offset: u64, size: u8, value: u64) {
    for index in 0..u64::from(size.min(8)) {
        let Some(at) = offset
            .checked_add(index)
            .and_then(|at| usize::try_from(at).ok())
        else {
            break;
        };
        let Some(entry) = table.get_mut(at) else {
            break;
        };
        let byte = (value >> (index * 8)) as u8;
        let field = at % ENTRY;
        if field < ENTRY_CONTROL {
            *entry = byte;
        } else if field == ENTRY_CONTROL {
            *entry = byte & 1;
        }
    }
}

/// Returns a read of `size` bytes at `offset` of `bytes`, zero for the
/// bytes past its end.
pub(in crate::devices::pci) fn read_bytes(bytes: &[u8], offset: u64, size: u8) -> u64 {
    let mut value = 0u64;
    for index in 0..u64::from(size.min(8)) {
        let Some(byte) = offset
            .checked_add(index)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| bytes.get(at))
        else {
            break;
        };
        value |= u64::from(*byte) << (index * 8);
    }
    value
}

#[cfg(test)]
mod tests {
    use crate::devices::pci::msix::*;

    /// Returns a configuration space holding an MSI-X capability of two
    /// vectors, and the capability.
    fn msix() -> (PciConfiguration, Msix) {
        // Virtio entropy device ID `0x1044` under the Red Hat vendor ID `0x1af4`.
        const VENDOR: u16 = 0x1af4;
        const DEVICE: u16 = 0x1044;
        const CLASS_UNCLASSIFIED: u8 = 0xff;
        let mut pci = PciConfiguration::new(VENDOR, DEVICE, CLASS_UNCLASSIFIED, 0, VENDOR, DEVICE);
        let msix = Msix::new(&mut pci, 2, 0x4000, 0x5000);
        (pci, msix)
    }

    #[test]
    fn test_partial_table_writes_preserve_reserved_bits() {
        let mut table = new_table(2);
        // A write crossing entries must preserve reserved control bytes and
        // still update the address of the next vector.
        write_table(&mut table, 11, 8, u64::MAX);
        assert_eq!(read_bytes(&table, 12, 4), 1);
        assert_eq!(read_bytes(&table, 16, 4), 0x00ff_ffff);
        let before = table.clone();
        write_table(&mut table, u64::MAX, 8, u64::MAX);
        assert_eq!(table, before);
        assert_eq!(read_bytes(&table, u64::MAX, 8), 0);
    }

    #[test]
    fn test_vector_control_keeps_mask_bit_only() {
        let (_pci, mut msix) = msix();
        let control = (ENTRY + ENTRY_CONTROL) as u64;
        msix.write_table(control, 4, 0xffff_fffe);
        assert_eq!(msix.read_table(control, 4), 0);
        msix.write_table(control, 4, 0xffff_ffff);
        assert_eq!(msix.read_table(control, 4), 1);
        // A write past the last entry is dropped, and reads as zero.
        let past = 2 * ENTRY as u64;
        msix.write_table(past, 4, 0x1234);
        assert_eq!(msix.read_table(past, 4), 0);
    }

    #[test]
    fn test_message_due_once_unmasked() {
        // Vector 1 is raised unmasked. MSI-X being off, the function mask and
        // the mask of the entry each hold back its message.
        let (mut pci, mut msix) = msix();
        let entry = ENTRY as u64;
        let mask = entry + ENTRY_CONTROL as u64;
        msix.write_table(entry, 8, 0xfee0_1000);
        msix.write_table(entry + 8, 4, 0x41);
        msix.write_table(mask, 4, 0);
        msix.raise(1);
        assert!(msix.due(&pci).is_empty(), "message sent with MSI-X off");
        let control = msix.capability as u64 + 3;
        pci.write(control, 1, u32::from(MSIX_ENABLE | MSIX_FUNCTION_MASK));
        assert!(!msix.any_due(&pci), "message due past the function mask");
        pci.write(control, 1, u32::from(MSIX_ENABLE));
        msix.write_table(mask, 4, 1);
        assert!(msix.due(&pci).is_empty(), "message of a masked vector sent");
        assert_eq!(msix.read_pending(0, 1), 0b10);

        msix.write_table(mask, 4, 0);
        assert!(msix.any_due(&pci));
        assert_eq!(msix.due(&pci), [(0xfee0_1000, 0x41)]);
        assert!(msix.due(&pci).is_empty(), "message sent twice");
        assert_eq!(msix.read_pending(0, 1), 0);
    }

    #[test]
    fn test_reject_table_of_another_size() {
        let (_pci, mut msix) = msix();
        assert!(msix.restore(vec![0; 3 * ENTRY], vec![false; 2]).is_err());
        assert!(msix.restore(msix.table(), vec![false; 3]).is_err());
        msix.restore(msix.table(), vec![false, true])
            .expect("restore");
        assert_eq!(msix.read_pending(0, 1), 0b10);
    }
}
