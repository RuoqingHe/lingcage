// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! Machine assembly. Guest RAM, the kernel loaded into it, a bus with
//! the serial console, and a vCPU entered at the kernel. Entry is in
//! long mode on x86_64, and in supervisor mode with the device tree on
//! riscv64.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use log::{debug, error, info};
use thiserror::Error;

use crate::devices::bus::Bus;
use crate::devices::pci::PciBus;
use crate::devices::serial::Serial;
#[cfg(target_os = "linux")]
use crate::devices::virtio::balloon::Balloon;
use crate::devices::virtio::block::Block;
pub use crate::devices::virtio::block::Rate;
use crate::devices::virtio::console::{Console, Reach};
use crate::devices::virtio::entropy::Entropy;
#[cfg(target_os = "linux")]
use crate::devices::virtio::fs::Fs;
#[cfg(target_os = "linux")]
use crate::devices::virtio::net::carrier::Tap;
use crate::devices::virtio::net::carrier::{Carrier, Framed};
use crate::devices::virtio::net::device::Net;
#[cfg(feature = "mmds")]
use crate::devices::virtio::net::metadata::Metadata;
use crate::devices::virtio::net::pcap::Captured;
use crate::devices::virtio::net::stack::{Stack, StackConfig};
use crate::devices::virtio::vsock::device::Vsock;
use crate::devices::virtio::vsock::host::{Endpoint, Named, SocketFile, Sockets};
use crate::devices::virtio::{mmio, pci};
use crate::devices::{Blob, Receive, Shared};
use crate::hv::Interest;
use crate::hv::hypervisor::Hypervisor;
use crate::hv::irq::MsiSender;
use crate::hv::memory::{MemMapOption, VmMemory};
use crate::hv::os::linux::ioeventfd::{IoeventFd, IoeventFdRegistry};
use crate::hv::os::linux::waiting::Waiting;
use crate::hv::vcpu::{Stopper, Vcpu, VmExit};
use crate::hv::vm::Vm;
use crate::machine::snapshot::Snapshot;
use crate::machine::vmgenid::VmGenId;
use crate::mem::GuestRam;
use crate::seccomp::{Filter, Refusal, Thread};
use crate::vcpu::VmOps;

#[cfg(target_arch = "aarch64")]
mod aarch64;
pub mod control;
#[cfg(target_arch = "riscv64")]
mod riscv64;
pub mod snapshot;
pub mod vmgenid;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use crate::machine::aarch64::*;
#[cfg(target_arch = "riscv64")]
use crate::machine::riscv64::*;
#[cfg(target_arch = "x86_64")]
use crate::machine::x86_64::*;

/// Bytes of RAM given to a guest by `Config::default`.
pub const DEFAULT_MEMORY: u64 = 128 << 20;

/// Most disks a guest is given. A virtio device needs an interrupt line,
/// so the count is held well inside what the interrupt controller of each
/// architecture routes.
pub const DISKS: usize = 8;

/// Most directories of the host shared with a guest. Held inside what
/// interrupt controller routes, the same as `DISKS`.
pub const SHARES: usize = 8;

/// Host file read by the entropy source.
const ENTROPY_SOURCE: &str = "/dev/urandom";

/// Bytes of guest RAM which `write_memory` scans and writes as one
/// piece. A zero piece becomes a hole in the image.
const IMAGE_CHUNK: usize = 64 << 10;
/// Page size. Dirty capture reads and writes whole pages.
const PAGE: usize = 4096;

/// Base of the token a host descriptor is reported with. Its token is
/// the base plus index of the transport. Token of an ioeventfd is its
/// index in `rings`, far below the base.
const OUTSIDE: u64 = 1 << 32;

/// Maximum time `pause` waits for vCPU and device threads to park. The
/// stop lands as a signal plus a flag read on entry to `run`, so a vCPU
/// thread still inside after this long is reported as `NotHeld`.
const HOLD_WITHIN: Duration = Duration::from_secs(10);

/// Index of the vCPU the guest boots on. Kernel starts the rest with
/// INIT and SIPI.
const BOOT_VCPU: u16 = 0;

/// Errors thrown while assembling a guest.
#[derive(Debug, Error)]
pub enum Error {
    #[error("hypervisor call failed")]
    Hv(#[from] crate::hv::Error),
    /// Failed to allocate guest RAM.
    #[error("failed to allocate guest RAM")]
    Mem(#[from] crate::mem::Error),
    /// Failed to load or enter the kernel or firmware.
    #[error("failed to load kernel or firmware")]
    Boot(#[from] crate::boot::Error),
    /// Failed to place a device on the bus.
    #[error("failed to place devices")]
    Devices(#[from] crate::devices::Error),
    /// Failed to open or read the kernel, initramfs or firmware image.
    #[error("failed to read guest image")]
    Image(#[source] std::io::Error),
    /// `Payload::Firmware` on an architecture which boots through none.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    #[error("no firmware boot on this architecture")]
    NoFirmware,
    /// A `Switch` of `Config` is `On` for a device this architecture has
    /// none of.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    #[error("no {0} on this architecture")]
    NoDevice(&'static str),
    /// `Transport::Pci` selected for a virtio device in a guest with no PCI bus.
    #[error("PCI transport selected for a virtio device, the guest has no PCI bus")]
    NoPciBus,
    /// `Config::max_phys_bits` is outside 32 to 52 bits or below the RAM of
    /// the guest, or the hypervisor reports no width to limit.
    #[error("invalid physical address width: {0}")]
    PhysicalAddressWidth(&'static str),
    /// Failed to open or set up a host PCI function named in `Config::vfio`.
    #[error("failed to attach VFIO device")]
    Vfio(#[source] std::io::Error),
    /// `Config::vfio` names functions the guest can not take.
    #[error("invalid VFIO configuration: {0}")]
    VfioConfig(&'static str),
    /// Failed to open or read the entropy source file.
    #[error("failed to open entropy source")]
    Entropy(#[source] std::io::Error),
    /// Failed to open the disk file or read its length.
    #[error("failed to open disk file")]
    Disk(#[source] std::io::Error),
    /// Failed to write the RAM image.
    #[error("failed to write RAM image")]
    Ram(#[source] std::io::Error),
    /// Failed to set up the network link.
    #[error("failed to set up network link")]
    Network(#[source] std::io::Error),
    /// Failed to set up metadata service.
    #[error("failed to set up metadata service")]
    Metadata(#[source] std::io::Error),

    /// A caller named a metadata service and this build does not carry
    /// one.
    #[error("no metadata service in this build")]
    NoMetadata,
    /// Failed to bind the channel socket.
    #[error("failed to bind channel socket")]
    Channel(#[source] std::io::Error),
    /// `Channel::cid` is reserved by vsock or takes more than 32 bits.
    #[error("context id {0} is outside 3 to 4294967294")]
    ContextId(u64),
    /// Failed to create pcap file of the network link.
    #[error("failed to create pcap file")]
    Pcap(#[source] std::io::Error),
    /// Failed to start a guest thread.
    #[error("failed to start thread")]
    Thread(#[source] std::io::Error),
    /// Kernel image of `Config::payload` is empty on a boot.
    #[error("guest needs a kernel")]
    NoKernel,
    /// A page of the RAM image went missing under a clone, see `faulted`.
    #[error("RAM image lost a page under the guest")]
    LostPage,
    /// `Config::disks` holds more than `DISKS` of them.
    #[error("guest takes at most {DISKS} disks, {0} were named")]
    TooManyDisks(usize),
    /// `Config::shares` holds more than `SHARES` of them.
    #[error("guest takes at most {SHARES} shared directories, {0} were named")]
    TooManyShares(usize),
    /// `Config` asks for more virtio devices than the machine has lines.
    #[error("guest takes at most {VIRTIO_DEVICES} virtio devices, {0} were named")]
    TooManyDevices(usize),
    /// A shared directory could not be opened.
    #[error("failed to share a directory")]
    Share(#[source] std::io::Error),
    /// A console port could not be listened on.
    #[error("failed to open a console port")]
    Port(#[source] std::io::Error),
    /// MP table for the vCPU count overflows the kilobyte scanned by kernel.
    #[cfg(target_arch = "x86_64")]
    #[error("MP table does not fit in its kilobyte")]
    NoRoomForMpTable,
    /// ACPI tables overrun the area below the VM generation ID.
    #[cfg(target_arch = "x86_64")]
    #[error("ACPI tables overrun the area below the VM generation ID")]
    NoRoomForTables,
    /// Device tree overruns its window, or text offset of the kernel leaves
    /// no room for the tree and the identifier below the kernel.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    #[error("device tree does not fit below kernel")]
    NoRoomForTree,
    /// Failed to assemble the device tree.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    #[error("failed to assemble device tree")]
    Tree,
    /// Failed to encode or decode the snapshot.
    #[error("failed to read or write snapshot")]
    Snapshot,
    /// Snapshot names a format version not supported by this build.
    #[error("snapshot format version {version} is not supported")]
    SnapshotFormat {
        /// Format version named by the snapshot.
        version: u32,
    },
    /// Shape of the snapshot (RAM size, vCPU count and Hyper-V interface)
    /// does not match this guest, or its RAM image is too short.
    #[error("snapshot does not fit shape of the guest")]
    SnapshotShape,
    /// vCPU or device thread did not park within `HOLD_WITHIN`, or a vCPU
    /// thread still holds its vCPU.
    #[error("vCPU did not stop for pause")]
    NotHeld,
    /// Guest stopped while `pause` was waiting.
    #[error("guest stopped during pause")]
    StoppedWhileHeld,
    /// vCPU thread panicked.
    #[error("vCPU thread panicked")]
    VcpuThread,
    /// Device thread panicked or exited on error.
    #[error("device thread panicked or exited on error")]
    DeviceThread,
    /// Failed to assemble or install an allowlist on a thread.
    #[error("failed to confine guest threads")]
    Seccomp(#[from] crate::seccomp::Error),
    /// `Config::vcpus` is zero.
    #[error("guest needs at least one vCPU")]
    NoVcpus,
    /// State of the guest does not permit the requested move.
    #[error("invalid transition from {from:?} to {to:?}")]
    BadTransition {
        /// Current state.
        from: State,
        /// Requested state.
        to: State,
    },
}

/// Result alias for assembling a guest.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Vsock channel through which a guest is reached. Context id comes
/// from the caller, one per guest it runs.
#[derive(Debug, Clone)]
pub struct Channel {
    /// Context id of the guest.
    pub cid: u64,
    /// Host sockets the ports are reached over.
    pub ports: Ports,
    /// Transport the device is placed on.
    pub transport: Transport,
}

/// Host sockets the ports of a channel are reached over.
#[derive(Debug, Clone)]
pub enum Ports {
    /// Prefix of host socket paths. A port connects to `<prefix>_<port>`.
    Prefix(PathBuf),
    /// Ports served on a socket the caller named. `Reach::Dial` opens that
    /// socket once the guest reaches out, `Reach::Listen` binds it for
    /// connections reaching in.
    Named(Vec<(u32, PathBuf, Reach)>),
}

/// Host end of the network link of a guest.
#[derive(Debug, Clone)]
pub enum Link {
    /// Ethernet frames over the host stream socket at this path, a 4-byte
    /// length ahead of each. The stack behind the socket belongs to the
    /// caller, and a listener is on it before the machine is assembled.
    Socket(PathBuf),
    /// The stack in this process, frames are translated to host sockets
    /// and no privilege is needed.
    User(StackConfig),
    /// Tap device of the host with this name, created by the caller. The
    /// stack behind it is the kernel of the host, so a guest is reached at
    /// the address the caller gives the tap.
    Tap(String),
}

/// Transport a virtio device is placed on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Transport {
    /// The PCI bus if the guest has one, an MMIO window otherwise.
    #[default]
    Auto,
    /// An MMIO window, named by the ACPI tables or the device tree.
    Mmio,
    /// The PCI bus, required in the guest.
    Pci,
}

impl Transport {
    /// Returns whether the device goes on the PCI bus, `pci` set if the
    /// guest has one. `Pci` without a bus is refused.
    fn on_pci(self, pci: bool) -> Result<bool> {
        match self {
            Transport::Auto => Ok(pci),
            Transport::Mmio => Ok(false),
            Transport::Pci if pci => Ok(true),
            Transport::Pci => Err(Error::NoPciBus),
        }
    }
}

/// File of the host behind a disk of a guest.
#[derive(Debug, Clone)]
pub struct Disk {
    /// File the disk is served out of.
    pub at: PathBuf,
    /// Set if the guest may write to the disk.
    pub writable: bool,
    /// Rate limit of the disk. `None` serves it as fast as the host reads.
    pub rate: Option<Rate>,
    /// Transport the disk is placed on.
    pub transport: Transport,
}

impl Disk {
    /// Disk of `at` the guest may write to.
    pub fn writable(at: impl Into<PathBuf>) -> Disk {
        Disk {
            at: at.into(),
            writable: true,
            rate: None,
            transport: Transport::Auto,
        }
    }

    /// The disk served at `rate`.
    pub fn at_rate(mut self, rate: Rate) -> Disk {
        self.rate = Some(rate);
        self
    }

    /// Disk of `at` the guest may only read. The file is opened read-only
    /// and the disk is offered with `VIRTIO_BLK_F_RO`, so one file backs
    /// the same disk of several guests at once.
    pub fn read_only(at: impl Into<PathBuf>) -> Disk {
        Disk {
            at: at.into(),
            writable: false,
            rate: None,
            transport: Transport::Auto,
        }
    }
}

/// Directory of the host shared with a guest over virtio-fs.
#[derive(Debug, Clone)]
pub struct Share {
    /// Name the guest mounts by, `mount -t virtiofs TAG AT`.
    pub tag: String,
    /// Directory of the host behind the tag.
    pub at: PathBuf,
    /// Set if the guest may change what is served.
    pub writable: bool,
    /// Transport the device serving it is placed on.
    pub transport: Transport,
}

/// Metadata service of a guest, `document` served at `ip` inside the machine
/// as MMDS V2 does. Clone builds the service from config, not from the
/// capture, so a token from before the capture is refused.
#[derive(Clone)]
pub struct MetadataConfig {
    /// Address the service listens on, `169.254.169.254` for a cloud guest.
    pub ip: Ipv4Addr,
    /// Document served, as it is, to a token holder.
    pub document: Vec<u8>,
}

// Document may carry a guest credential, so `Debug` prints its length
// only.
impl fmt::Debug for MetadataConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetadataConfig")
            .field("ip", &self.ip)
            .field("document", &format_args!("{} bytes", self.document.len()))
            .finish()
    }
}

/// Network link of a guest, a virtio-net device over `Link`.
#[derive(Debug, Clone)]
pub struct Network {
    /// Host end of the link.
    pub link: Link,
    /// MAC address in configuration space. `None` offers no `F_MAC` and the
    /// driver assigns a random one.
    pub mac: Option<[u8; 6]>,
    /// File the frames of link are written to in pcap format, both
    /// directions. `None` keeps no capture.
    pub pcap: Option<PathBuf>,
    /// Metadata service wrapped around the link. `None` serves no metadata.
    pub metadata: Option<MetadataConfig>,
    /// Transport the device is placed on.
    pub transport: Transport,
}

/// Payload the first vCPU of a guest runs. The enum is `non_exhaustive`,
/// so adding a boot method does not break downstream matches.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum Payload {
    /// Kernel loaded into RAM and entered directly.
    Kernel {
        /// Kernel image path, a bzImage on x86_64 or an Image on aarch64
        /// and riscv64. A clone takes its kernel from the RAM image, so it
        /// may be empty.
        image: PathBuf,
        /// Initramfs path, a cpio archive loaded above the kernel.
        initrd: Option<PathBuf>,
        /// Kernel command line.
        cmdline: String,
    },
    /// ELF firmware loaded into RAM and entered by the PVH protocol, x86_64
    /// only.
    Firmware {
        /// Firmware image path.
        image: PathBuf,
    },
}

impl Default for Payload {
    /// Kernel with an empty image path, refused on a boot.
    fn default() -> Self {
        Payload::Kernel {
            image: PathBuf::new(),
            initrd: None,
            cmdline: String::new(),
        }
    }
}

/// Placement switch of an optional device of the machine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Switch {
    /// Placed for a firmware and not for a kernel.
    #[default]
    Auto,
    /// Placed.
    On,
    /// Not placed.
    Off,
}

impl Switch {
    /// Returns whether the device is placed for `payload`.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn placed(self, payload: &Payload) -> bool {
        match self {
            Switch::Auto => matches!(payload, Payload::Firmware { .. }),
            Switch::On => true,
            Switch::Off => false,
        }
    }
}

/// Guest configuration which a `Machine` is assembled from.
///
/// `payload` has no usable default, a kernel with an empty image path is
/// refused. Other fields can be taken from `Default::default()`:
///
/// ```no_run
/// # use lingcore::machine::{Config, Payload};
/// let config = Config {
///     payload: Payload::Kernel {
///         image: "bzImage".into(),
///         initrd: None,
///         cmdline: "console=ttyS0".to_string(),
///     },
///     memory: 256 << 20,
///     vcpus: 2,
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone)]
pub struct Config {
    /// Guest RAM size in bytes.
    pub memory: u64,
    /// Number of vCPUs, at least one.
    pub vcpus: u16,
    /// Payload of the guest.
    pub payload: Payload,
    /// CMOS clock, x86_64 only. A guest reads the date and time of the host
    /// from it.
    pub rtc: Switch,
    /// ACPI PM timer, x86_64 only. A firmware times its delays with it.
    pub pm_timer: Switch,
    /// PCI bus, x86_64 only. The virtio devices of a guest with one are on
    /// it, with the virtio PCI transport.
    pub pci: Switch,
    /// Physical address width of an x86_64 guest, in bits, capped at the
    /// width of the host and reported through CPUID. `None` keeps the
    /// width of the host.
    pub max_phys_bits: Option<u8>,
    /// Files backing the disks of the guest, in the order the guest sees
    /// them. At most `DISKS` of them.
    pub disks: Vec<Disk>,
    /// Directories of the host shared with the guest, each under a tag
    /// the guest mounts by. At most `SHARES` of them.
    pub shares: Vec<Share>,
    /// Named ports of a virtio console, each with the socket of its host
    /// end and how that end is reached. Empty places no console device.
    pub ports: Vec<(String, PathBuf, Reach)>,
    /// Vsock channel to the guest, if any.
    pub channel: Option<Channel>,
    /// Network link of the guest, if any.
    pub network: Option<Network>,
    /// Action on a syscall outside allowlist of a thread. `None` installs
    /// no allowlist.
    pub confine: Option<Refusal>,
    /// Balloon device, host reuses pages reported free by the guest.
    pub balloon: bool,
    /// Host PCI functions handed to an x86_64 guest through VFIO, sysfs
    /// paths in the order of their slots on the bus. The host binds each
    /// to vfio-pci first.
    pub vfio: Vec<PathBuf>,
    /// Hyper-V interface of an x86_64 guest, a subset of the Hyper-V
    /// leaves the host supports in place of KVM leaves, with SynIC on
    /// each vCPU. A Linux guest loses `kvm-clock` and other KVM features.
    pub hyperv: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            memory: DEFAULT_MEMORY,
            vcpus: 1,
            payload: Payload::default(),
            rtc: Switch::Auto,
            pm_timer: Switch::Auto,
            pci: Switch::Auto,
            max_phys_bits: None,
            disks: Vec::new(),
            shares: Vec::new(),
            ports: Vec::new(),
            channel: None,
            network: None,
            confine: None,
            balloon: false,
            vfio: Vec::new(),
            hyperv: false,
        }
    }
}

/// Refuse host PCI functions in `config` not supported by the guest. A
/// `restored` guest takes none, since their state is not captured.
fn validate_vfio(config: &Config, restored: bool) -> Result<()> {
    if config.vfio.is_empty() {
        return Ok(());
    }
    if !cfg!(all(
        feature = "vfio",
        target_arch = "x86_64",
        target_os = "linux"
    )) {
        return Err(Error::VfioConfig(
            "requires the vfio feature on x86_64 Linux",
        ));
    }
    if restored {
        return Err(Error::VfioConfig("a restored guest takes no VFIO device"));
    }
    if !matches!(config.payload, Payload::Firmware { .. }) {
        return Err(Error::VfioConfig("requires firmware boot"));
    }
    if config.pci == Switch::Off {
        return Err(Error::VfioConfig("requires the PCI bus"));
    }
    if config.balloon {
        return Err(Error::VfioConfig(
            "ballooning is incompatible with pinned DMA memory",
        ));
    }
    let mut paths = std::collections::HashSet::new();
    for path in &config.vfio {
        let path = std::fs::canonicalize(path).map_err(Error::Vfio)?;
        if !paths.insert(path) {
            return Err(Error::VfioConfig("duplicate PCI device"));
        }
    }
    Ok(())
}

/// Returns the number of virtio devices, the entropy source, plus the
/// disk, the channel and the network link, each one if named in
/// `Config`.
fn virtio_count(config: &Config) -> u8 {
    1 + config.disks.len() as u8
        + config.shares.len() as u8
        + u8::from(!config.ports.is_empty())
        + u8::from(config.channel.is_some())
        + u8::from(config.network.is_some())
        + u8::from(config.balloon)
}

/// Returns MMIO address of virtio register block `slot` of the blocks
/// from `base`.
fn virtio_at(base: u64, slot: u8) -> u64 {
    base + u64::from(slot) * mmio::SIZE
}

/// Transport of a virtio device as placed, in an MMIO window or on the
/// PCI bus.
#[derive(Clone)]
enum PlacedTransport {
    Mmio(Shared<mmio::Transport>),
    Pci(Shared<pci::Transport>),
}

impl PlacedTransport {
    /// Returns host descriptors of the device, see `Device::outside`.
    fn outside(&self) -> Vec<(RawFd, Interest)> {
        match self {
            PlacedTransport::Mmio(transport) => transport.with(|t| t.outside()),
            PlacedTransport::Pci(transport) => transport.with(|t| t.outside()),
        }
    }

    /// Returns the longest time the device can wait, see
    /// `Device::wake_after`.
    fn wake_after(&self) -> Option<Duration> {
        match self {
            PlacedTransport::Mmio(transport) => transport.with(|t| t.wake_after()),
            PlacedTransport::Pci(transport) => transport.with(|t| t.wake_after()),
        }
    }

    /// Returns device ID and counts of the device, for a log line.
    fn counts(&self) -> (u32, Vec<(&'static str, u64)>) {
        match self {
            PlacedTransport::Mmio(transport) => transport.with(|t| (t.device_id(), t.counts())),
            PlacedTransport::Pci(transport) => transport.with(|t| (t.device_id(), t.counts())),
        }
    }
}

/// Virtio device as placed. Transport is on the bus and an ioeventfd
/// per queue is signalled by a write to its notify register. The device
/// thread waits on the ioeventfds with the transport unlocked.
struct Wired {
    transport: PlacedTransport,
    /// One ioeventfd per queue. In an MMIO window it is matched by the
    /// queue index written to `QUEUE_NOTIFY`.
    ioeventfds: Vec<Arc<dyn IoeventFd>>,
}

/// Place `device` on `bus` in virtio register block `slot` of the blocks
/// from `base`, on the line the machine gives that slot, with one
/// ioeventfd per queue bound on its `QUEUE_NOTIFY`.
fn place_virtio<V: Vm>(
    bus: &mut Bus,
    vm: &V,
    registry: &V::IoeventFdRegistry,
    ram: &GuestRam,
    base: u64,
    slot: u8,
    device: Box<dyn crate::devices::virtio::Device>,
) -> Result<Wired>
where
    V::IrqSender: 'static,
    <V::IoeventFdRegistry as IoeventFdRegistry>::IoeventFd: 'static,
{
    let line = virtio_line(slot).ok_or(Error::TooManyDevices(usize::from(slot) + 1))?;
    let line = vm.create_irq_sender(line)?;
    let queues = device.queue_count();
    let transport = Shared::new(mmio::Transport::new(device, ram.clone(), Box::new(line)));
    bus.place_mmio(
        virtio_at(base, slot),
        mmio::SIZE,
        Box::new(transport.clone()),
    )?;

    // One ioeventfd per queue. Kick without ioeventfd exits as MMIO and
    // is served by the vCPU thread.
    let mut ioeventfds: Vec<Arc<dyn IoeventFd>> = Vec::with_capacity(usize::from(queues));
    for index in 0..queues {
        let ioeventfd = registry.create()?;
        registry.register(
            &ioeventfd,
            virtio_at(base, slot) + mmio::QUEUE_NOTIFY,
            4,
            Some(u64::from(index)),
        )?;
        ioeventfds.push(Arc::new(ioeventfd));
    }
    Ok(Wired {
        transport: PlacedTransport::Mmio(transport),
        ioeventfds,
    })
}

/// Add `device` to `bus` as the next PCI device, with one ioeventfd per
/// queue. None is bound to a notify register, since the guest moves the
/// BAR; a write there exits, and the transport signals the ioeventfd.
fn place_virtio_pci<R>(
    bus: &Shared<PciBus>,
    registry: &R,
    ram: &GuestRam,
    device: Box<dyn crate::devices::virtio::Device>,
) -> Result<Wired>
where
    R: IoeventFdRegistry,
    R::IoeventFd: 'static,
{
    let queues = device.queue_count();
    let mut ioeventfds: Vec<Arc<dyn IoeventFd>> = Vec::with_capacity(usize::from(queues));
    for _ in 0..queues {
        ioeventfds.push(Arc::new(registry.create()?));
    }
    let transport = Shared::new(pci::Transport::new(device, ram.clone(), ioeventfds.clone()));
    bus.with(|bus| bus.add_device(Box::new(transport.clone())))?;
    Ok(Wired {
        transport: PlacedTransport::Pci(transport),
        ioeventfds,
    })
}

/// Lifecycle state of a `Machine`. Allowed moves are `Created` to
/// `Running`, `Running` to `Paused` and back, and either of those to
/// `Shutdown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Assembled, vCPU 0 at the kernel entry.
    Created,
    /// Each vCPU running on its own thread.
    Running,
    /// Each vCPU thread parked outside `run` and each device thread between
    /// kicks, so that registers, RAM and devices can be read. A host PCI
    /// function of `Config::vfio` goes on writing RAM.
    Paused,
    /// Threads joined and exit reason read.
    Shutdown,
}

impl State {
    /// Returns `BadTransition` unless `next` is a valid move from `self`.
    fn valid_transition(self, next: State) -> Result<()> {
        match (self, next) {
            (State::Created, State::Running) => Ok(()),
            (State::Running, State::Paused) => Ok(()),
            (State::Paused, State::Running) => Ok(()),
            (State::Running | State::Paused, State::Shutdown) => Ok(()),
            _ => Err(Error::BadTransition {
                from: self,
                to: next,
            }),
        }
    }
}

/// Order read by a vCPU thread after an `Interrupted` exit, and by a
/// device thread after each ioeventfd wait.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Order {
    /// Re-enter `run`.
    #[default]
    Run,
    /// Park until the order changes.
    Hold,
    /// Leave the loop, guest is stopping.
    Stop,
}

/// Current order and number of threads parked on it.
#[derive(Default)]
struct Standing {
    order: Order,
    parked: usize,
}

/// Order shared by vCPU and device threads, `pause`, `stop`, `wait`,
/// and each `StopHandle`. Each thread reads the order before its next
/// run or wait. `parked` counts the threads parked on a `Hold`.
struct Orders {
    standing: Mutex<Standing>,
    changed: Condvar,
    /// eventfd written on a `Stop` order and on a lost page of the RAM
    /// image. A thread polling descriptors learns of either through it.
    wake: Arc<OwnedFd>,
}

impl Orders {
    /// Orders with `Run` standing.
    fn new() -> Result<Orders> {
        // SAFETY: `eventfd(2)` takes a count and flags and returns a
        // descriptor or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(Error::Hv(crate::hv::Error::Os {
                op: "eventfd",
                errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            }));
        }
        Ok(Orders {
            standing: Mutex::default(),
            changed: Condvar::new(),
            // SAFETY: `fd` was just opened and has no other owner.
            wake: Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }),
        })
    }

    /// Set the order and wake up the threads. A `Stop` also writes `wake`.
    fn tell(&self, order: Order) {
        self.standing.lock().unwrap().order = order;
        self.changed.notify_all();
        if order == Order::Stop {
            let one = 1u64.to_ne_bytes();
            // SAFETY: `one` is 8 bytes, the width an eventfd write takes. A
            // write fails only on a full count, and a full count wakes the
            // reader too, so the result is ignored.
            unsafe { libc::write(self.wake.as_raw_fd(), one.as_ptr().cast(), 8) };
        }
    }

    fn standing(&self) -> Order {
        self.standing.lock().unwrap().order
    }

    /// Park the thread while the order is `Hold`, counted in `parked`.
    /// Returns at once on any other order.
    fn wait_out_a_hold(&self) {
        let mut standing = self.standing.lock().unwrap();
        if standing.order != Order::Hold {
            return;
        }
        standing.parked += 1;
        self.changed.notify_all();
        while standing.order == Order::Hold {
            standing = self.changed.wait(standing).unwrap();
        }
        standing.parked -= 1;
    }

    /// Block until `count` threads are parked, the order leaves `Hold`, or
    /// `within` elapses.
    fn wait_until_still(&self, count: usize, within: Duration) -> Still {
        let deadline = Instant::now() + within;
        let mut standing = self.standing.lock().unwrap();
        loop {
            if standing.parked >= count {
                return Still::Held;
            }
            if standing.order != Order::Hold {
                return Still::Stopped;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Still::Waiting;
            };
            standing = self.changed.wait_timeout(standing, left).unwrap().0;
        }
    }

    /// Block until the order is `Stop`.
    fn wait_for_a_stop(&self) {
        let mut standing = self.standing.lock().unwrap();
        while standing.order != Order::Stop {
            standing = self.changed.wait(standing).unwrap();
        }
    }

    /// Wait up to `within` for the stop order. Returns whether it stands.
    fn wait_for_a_stop_within(&self, within: Duration) -> bool {
        let standing = self.standing.lock().unwrap();
        let (standing, _) = self
            .changed
            .wait_timeout_while(standing, within, |standing| standing.order != Order::Stop)
            .unwrap();
        standing.order == Order::Stop
    }
}

/// Outcome of waiting for the threads to park.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Still {
    /// Each thread is parked.
    Held,
    /// Order left `Hold` before the threads parked.
    Stopped,
    /// A thread had not parked when the wait elapsed.
    Waiting,
}

/// Set `Order::Stop` on drop, so that a panicking thread sets it too.
struct SignalOnDrop(Arc<Orders>);

impl Drop for SignalOnDrop {
    fn drop(&mut self) {
        self.0.tell(Order::Stop);
    }
}

/// The `Bus`, shared by vCPU threads under one lock.
#[derive(Clone)]
struct Devices(Arc<Mutex<Bus>>);

impl VmOps for Devices {
    #[cfg(target_arch = "x86_64")]
    fn read_port(&mut self, port: u16, size: u8) -> crate::hv::Result<u32> {
        self.0.lock().unwrap().read_port(port, size)
    }

    #[cfg(target_arch = "x86_64")]
    fn write_port(&mut self, port: u16, size: u8, value: u32) -> crate::hv::Result<Option<VmExit>> {
        self.0.lock().unwrap().write_port(port, size, value)
    }

    fn read_mmio(&mut self, addr: u64, size: u8) -> crate::hv::Result<u64> {
        self.0.lock().unwrap().read_mmio(addr, size)
    }

    fn write_mmio(&mut self, addr: u64, size: u8, value: u64) -> crate::hv::Result<Option<VmExit>> {
        self.0.lock().unwrap().write_mmio(addr, size, value)
    }
}

/// Starting point of an assembled guest.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// Kernel loaded into RAM, vCPU 0 at its entry.
    Boot,
    /// RAM cloned from a template. vCPUs are written by `restore`.
    Restored,
}

/// Assembled guest, RAM, bus and vCPUs, plus the threads driving them.
pub struct Machine<H: Hypervisor> {
    vm: H::Vm,
    /// Address space the host pages are mapped into. Dropping it unmaps
    /// them.
    memory: Arc<<H::Vm as Vm>::Memory>,
    ram: GuestRam,
    devices: Devices,
    /// Guest shape from `Config`, checked against a snapshot on restore.
    memory_size: u64,
    vcpu_count: u16,
    hyperv: bool,
    /// Share of the console UART for input, the bus owns the other one.
    console: Arc<dyn Receive>,
    /// vCPUs, each one shared with the thread driving it. Thread holds the
    /// lock for the duration of one `run` and releases it before parking,
    /// so vCPUs of a paused guest can be locked from outside.
    vcpus: Vec<Arc<Mutex<<H::Vm as Vm>::Vcpu>>>,
    /// Virtio devices, each with one ioeventfd per queue on its notify
    /// register.
    wired: Vec<Wired>,
    /// Socket files of the vsock channel, taken out of its endpoint, since
    /// a guest thread may drop the endpoint last.
    _channel_sockets: Vec<SocketFile>,
    /// The device thread once started, waiting on ioeventfds of each device.
    /// `Err` means an allowlist which failed to install.
    device_threads: Vec<JoinHandle<Result<()>>>,
    /// Registry the ioeventfds were created from, kept while they are bound.
    #[expect(dead_code, reason = "kept for the bindings")]
    registry: <H::Vm as Vm>::IoeventFdRegistry,
    /// One thread per started vCPU. `stop_vcpu` signals a vCPU through its
    /// handle.
    threads: Vec<JoinHandle<Result<VmExit>>>,
    /// One `Stopper` per vCPU, in creation order, shared with each
    /// `StopHandle`.
    stoppers: Arc<Vec<Box<dyn Stopper>>>,
    orders: Arc<Orders>,
    /// VM generation ID, renewed by `restore`.
    genid: VmGenId,
    /// `Config::confine`, read when the threads start.
    confine: Option<Refusal>,
    /// Set if the network link is the stack in this process, the device
    /// thread then takes the wider allowlist.
    host_stack: bool,
    /// Set if a directory of the host is served, device thread then takes
    /// the wider allowlist.
    sharing: bool,
    /// Moment the assembly began, log lines of the phases count from it.
    assembled: Instant,
    state: State,
    /// Set if the guest has host PCI functions accessed by its vCPU threads,
    /// reach.
    has_vfio: bool,
}

impl<H: Hypervisor> Machine<H> {
    /// Assemble a guest on `hv` from `config`, with serial console writing
    /// to `console`, and leave vCPU 0 at the kernel entry.
    pub fn new<W>(hv: &H, config: &Config, console: W) -> Result<Self>
    where
        W: Write + Send + 'static,
        // The sender is boxed into the `Serial`, a `dyn Device` owned by
        // the `Bus`.
        <H::Vm as Vm>::IrqSender: 'static,
        // The ioeventfd is moved onto the device thread as an
        // `Arc<dyn IoeventFd>`.
        <<H::Vm as Vm>::IoeventFdRegistry as IoeventFdRegistry>::IoeventFd: 'static,
    {
        validate_vfio(config, false)?;
        let ram = GuestRam::new(&layout(config.memory))?;
        Machine::assemble(hv, config, console, ram, Entry::Boot)
    }

    /// Assemble a guest over the RAM image in `template`, mapped private
    /// and copy on write, so writes of the guest leave the template as it
    /// was. The image already holds the kernel and tables. Registers and
    /// device state arrive through `restore`.
    pub fn cloned<W>(hv: &H, config: &Config, console: W, template: &File) -> Result<Self>
    where
        W: Write + Send + 'static,
        <H::Vm as Vm>::IrqSender: 'static,
        <<H::Vm as Vm>::IoeventFdRegistry as IoeventFdRegistry>::IoeventFd: 'static,
    {
        validate_vfio(config, true)?;
        let ram = GuestRam::cloned_from(&layout(config.memory), template)?;
        Machine::assemble(hv, config, console, ram, Entry::Restored)
    }

    /// Wire up a guest over `ram` at `entry`. On `Boot` the kernel is loaded
    /// first and the machine is described to it once the vCPUs exist. On
    /// `Restored` the RAM carries both and `restore` writes the vCPUs.
    fn assemble<W>(hv: &H, config: &Config, console: W, ram: GuestRam, entry: Entry) -> Result<Self>
    where
        W: Write + Send + 'static,
        <H::Vm as Vm>::IrqSender: 'static,
        <<H::Vm as Vm>::IoeventFdRegistry as IoeventFdRegistry>::IoeventFd: 'static,
    {
        // The 64-bit window for host PCI functions ends at the width of the
        // guest, so a missing width is the width of the host.
        #[cfg(target_arch = "x86_64")]
        let resolved = resolve_address_width(hv, config)?;
        #[cfg(target_arch = "x86_64")]
        let config = &resolved;
        if config.vcpus == 0 {
            return Err(Error::NoVcpus);
        }
        if entry == Entry::Boot
            && matches!(&config.payload, Payload::Kernel { image, .. } if image.as_os_str().is_empty())
        {
            return Err(Error::NoKernel);
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        if config.rtc == Switch::On {
            return Err(Error::NoDevice("CMOS clock"));
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        if config.pm_timer == Switch::On {
            return Err(Error::NoDevice("PM timer"));
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        if config.pci == Switch::On {
            return Err(Error::NoDevice("PCI bus"));
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        if config.hyperv {
            return Err(Error::NoDevice("Hyper-V interface"));
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        if config.max_phys_bits.is_some() {
            return Err(Error::PhysicalAddressWidth("x86_64 only"));
        }
        if config.disks.len() > DISKS {
            return Err(Error::TooManyDisks(config.disks.len()));
        }
        if config.shares.len() > SHARES {
            return Err(Error::TooManyShares(config.shares.len()));
        }
        let devices = usize::from(virtio_count(config));
        if devices > VIRTIO_DEVICES {
            return Err(Error::TooManyDevices(devices));
        }
        if let Some(channel) = &config.channel {
            // Vsock reserves ids under 3 and u32::MAX. A guest keeps 32 bits
            // of its id.
            if !(3..u64::from(u32::MAX)).contains(&channel.cid) {
                return Err(Error::ContextId(channel.cid));
            }
        }
        let assembled = Instant::now();
        let since = |assembled: Instant| assembled.elapsed().as_secs_f64() * 1e3;
        let vm = hv.create_vm()?;
        let memory = Arc::new(vm.create_vm_memory()?);
        // KVM logs the pages the guest writes, so a capture writes those
        // and skips the rest.
        let logged = MemMapOption {
            log_dirty: config.vfio.is_empty(),
            ..MemMapOption::default()
        };
        for region in ram.regions() {
            memory.mem_map(region.gpa, region.size, region.hva, logged)?;
        }
        info!(
            "{} MiB of guest RAM mapped, {:.1} ms",
            config.memory >> 20,
            since(assembled)
        );
        let loaded = match entry {
            Entry::Boot => Some(load(config, &ram)?),
            Entry::Restored => None,
        };
        match (entry, &config.payload) {
            (Entry::Boot, Payload::Kernel { image, .. }) => info!(
                "kernel loaded from {}, {:.1} ms",
                image.display(),
                since(assembled)
            ),
            (Entry::Boot, Payload::Firmware { image }) => info!(
                "firmware loaded from {}, {:.1} ms",
                image.display(),
                since(assembled)
            ),
            (Entry::Restored, _) => {
                info!("RAM cloned from a template, {:.1} ms", since(assembled))
            }
        }

        // The irqchip goes into the kernel together with vCPUs. Devices come
        // after it, since their lines bind to it.
        let mut vcpus = create_vcpus(hv, &vm, config)?;
        info!("{} vCPUs created, {:.1} ms", config.vcpus, since(assembled));

        let mut bus = Bus::new();
        let line = vm.create_irq_sender(COM1_IRQ)?;
        let uart = Shared::new(Serial::new(console).on_line(Box::new(line)));
        let pci = place_fixed(&mut bus, uart.clone(), config)?;

        // The identifier goes into RAM before the description, which names
        // its address. A cloned guest gets a fresh one from `restore`.
        let announce = vm.create_irq_sender(EVENTS_IRQ)?;
        let drawn = File::open(ENTROPY_SOURCE).map_err(Error::Entropy)?;
        let mut genid = VmGenId::new(GENID_AT, Box::new(announce), drawn);
        genid.lay(&ram)?;

        let registry = vm.create_ioeventfd_registry()?;
        let seed = File::open(ENTROPY_SOURCE).map_err(Error::Entropy)?;
        // Each device is placed in this order, with the transport it asks
        // for.
        let mut devices: Vec<(Box<dyn crate::devices::virtio::Device>, Transport)> =
            vec![(Box::new(Entropy::new(seed)), Transport::Auto)];
        for disk in &config.disks {
            // A read-only disk is opened read-only as well, so a write the
            // device does not refuse is one the host still would.
            let file = OpenOptions::new()
                .read(true)
                .write(disk.writable)
                .open(&disk.at)
                .map_err(Error::Disk)?;
            let mut block = Block::new(file, disk.writable).map_err(Error::Disk)?;
            if let Some(rate) = disk.rate {
                block = block.at_rate(rate);
            }
            devices.push((Box::new(block), disk.transport));
        }
        if !config.ports.is_empty() {
            devices.push((
                Box::new(Console::new(&config.ports).map_err(Error::Port)?),
                Transport::Auto,
            ));
        }
        for share in &config.shares {
            #[cfg(target_os = "linux")]
            devices.push((
                Box::new(
                    Fs::new(&share.tag, share.at.clone(), share.writable).map_err(Error::Share)?,
                ),
                share.transport,
            ));
            #[cfg(not(target_os = "linux"))]
            let _ = share;
        }
        let mut channel_sockets = Vec::new();
        if let Some(channel) = &config.channel {
            let endpoint: Box<dyn Endpoint> = match &channel.ports {
                Ports::Prefix(at) => {
                    let mut sockets = Sockets::listening(at).map_err(Error::Channel)?;
                    channel_sockets.extend(sockets.take_file());
                    Box::new(sockets)
                }
                Ports::Named(ports) => {
                    let mut named = Named::new();
                    for (port, at, reach) in ports {
                        match reach {
                            Reach::Dial => named.dial(*port, at),
                            Reach::Listen => named.listen(*port, at).map_err(Error::Channel)?,
                        }
                    }
                    channel_sockets.extend(named.take_files());
                    Box::new(named)
                }
            };
            devices.push((
                Box::new(Vsock::new(channel.cid, endpoint)),
                channel.transport,
            ));
        }
        if let Some(network) = &config.network {
            let carrier: Box<dyn Carrier> = match &network.link {
                Link::Socket(at) => Box::new(Framed::connect(at).map_err(Error::Network)?),
                Link::User(stack) => Box::new(Stack::new(stack.clone()).map_err(Error::Network)?),
                #[cfg(target_os = "linux")]
                Link::Tap(name) => Box::new(Tap::attach(name).map_err(Error::Network)?),
                #[cfg(not(target_os = "linux"))]
                Link::Tap(_) => return Err(Error::Network(io::ErrorKind::Unsupported.into())),
            };
            // Service wraps the link: frames for it are answered, the rest go
            // to the link.
            let carrier: Box<dyn Carrier> = match &network.metadata {
                #[cfg(feature = "mmds")]
                Some(metadata) => Box::new(
                    Metadata::over(carrier, metadata.ip, metadata.document.clone())
                        .map_err(Error::Metadata)?,
                ),
                #[cfg(not(feature = "mmds"))]
                Some(_) => return Err(Error::NoMetadata),
                None => carrier,
            };
            // `Captured` wraps both, so frames of link and service are
            // written.
            let carrier: Box<dyn Carrier> = match &network.pcap {
                Some(path) => {
                    let file = File::create(path).map_err(Error::Pcap)?;
                    Box::new(Captured::new(carrier, file).map_err(Error::Pcap)?)
                }
                None => carrier,
            };
            devices.push((Box::new(Net::new(network.mac, carrier)), network.transport));
        }
        #[cfg(target_os = "linux")]
        if config.balloon {
            devices.push((Box::new(Balloon::new()), Transport::Auto));
        }
        // A device goes on the PCI bus as its transport says. The rest take
        // the MMIO blocks in order, from a base clear of the window of the
        // bus, and the tables name that many blocks.
        let base = virtio_base(pci.is_some());
        let mut wired = Vec::with_capacity(devices.len());
        let mut slots = 0u8;
        for (device, transport) in devices {
            let placed = match (&pci, transport.on_pci(pci.is_some())?) {
                (Some(pci), true) => place_virtio_pci(pci, &registry, &ram, device)?,
                _ => {
                    let placed = place_virtio(&mut bus, &vm, &registry, &ram, base, slots, device)?;
                    slots += 1;
                    placed
                }
            };
            wired.push(placed);
        }
        info!(
            "{} virtio devices placed, {:.1} ms",
            wired.len(),
            since(assembled)
        );

        #[cfg(all(feature = "vfio", target_arch = "x86_64"))]
        if !config.vfio.is_empty() {
            use crate::devices::pci::vfio::{DmaDomain, VfioPci};
            let domain =
                DmaDomain::new(vm.create_vfio_device()?, ram.clone()).map_err(Error::Vfio)?;
            let pci = pci
                .as_ref()
                .ok_or(Error::VfioConfig("requires a PCI bus"))?;
            let high = pci_high_window(config)?;
            for path in &config.vfio {
                let device = VfioPci::new(
                    path,
                    domain.clone(),
                    memory.clone(),
                    vm.create_msi_sender()?,
                    vec![(PCI_WINDOW_AT, PCI_WINDOW_SIZE), high],
                )
                .map_err(Error::Vfio)?;
                pci.with(|pci| pci.add_device(Box::new(device)))?;
            }
            domain.map_ram().map_err(Error::Vfio)?;
        }

        // The description names the devices on the bus with their lines, so
        // command line carries no `virtio_mmio.device=` fragments, and vCPU 0
        // is entered at the kernel.
        if let Some(loaded) = &loaded {
            enter(&ram, config, &mut vcpus, loaded, &genid, slots)?;
        }
        let stoppers = Arc::new(vcpus.iter().map(|vcpu| vcpu.stopper()).collect::<Vec<_>>());
        let vcpus = vcpus
            .into_iter()
            .map(|vcpu| Arc::new(Mutex::new(vcpu)))
            .collect();

        let orders = Arc::new(Orders::new()?);
        ram.alert_on_fault(Arc::clone(&orders.wake));
        Ok(Machine {
            vm,
            memory,
            ram,
            devices: Devices(Arc::new(Mutex::new(bus))),
            wired,
            _channel_sockets: channel_sockets,
            device_threads: Vec::new(),
            registry,
            console: Arc::new(uart),
            memory_size: config.memory,
            vcpu_count: config.vcpus,
            hyperv: config.hyperv,
            vcpus,
            stoppers,
            threads: Vec::new(),
            orders,
            genid,
            confine: config.confine,
            sharing: !config.shares.is_empty(),
            host_stack: matches!(
                config.network,
                Some(Network {
                    link: Link::User(_),
                    ..
                })
            ),
            assembled,
            state: State::Created,
            has_vfio: !config.vfio.is_empty(),
        })
    }

    /// Returns whether a page of the RAM image mapped by a clone went
    /// missing, which happens when the image is truncated. The guest runs
    /// on over a zero page, so the owner stops it and reports the loss.
    #[cfg(target_os = "linux")]
    pub fn faulted(&self) -> bool {
        self.ram.faulted()
    }

    /// Returns an eventfd, readable once the guest is told to stop or
    /// loses a page of its RAM image. A thread polling other descriptors
    /// adds this one to learn of either at once.
    pub fn wake_fd(&self) -> RawFd {
        self.orders.wake.as_raw_fd()
    }

    /// Returns current state of the guest.
    pub fn state(&self) -> State {
        self.state
    }

    /// Returns state of each vCPU and each device. `BadTransition` unless
    /// the guest is `Paused`, `NotHeld` if a thread still holds a vCPU.
    pub fn read_state(&self) -> Result<(Vec<crate::hv::StateBlob>, Vec<Option<Blob>>)> {
        if self.state != State::Paused {
            return Err(Error::BadTransition {
                from: self.state,
                to: State::Paused,
            });
        }
        // Locked vCPU means its thread is still inside `run`, so the lock is
        // tried instead of waited on.
        let processors = self
            .vcpus
            .iter()
            .map(|vcpu| match vcpu.try_lock() {
                Ok(vcpu) => vcpu.get_state().map_err(Error::from),
                Err(_) => Err(Error::NotHeld),
            })
            .collect::<Result<Vec<_>>>()?;
        let devices = self.devices.0.lock().unwrap().capture()?;
        Ok((processors, devices))
    }

    /// Capture the guest state other than RAM, through `read_state`. An
    /// irqchip or clock not supported by the backend is left out, any other
    /// read failure is returned.
    pub fn capture(&self) -> Result<Snapshot> {
        let (processors, devices) = self.read_state()?;
        let reported = |part: crate::hv::Result<crate::hv::StateBlob>| match part {
            Ok(blob) => Ok(Some(blob)),
            Err(crate::hv::Error::Unsupported(_)) => Ok(None),
            Err(err) => Err(err),
        };
        Ok(Snapshot::new(
            self.memory_size,
            self.vcpu_count,
            self.hyperv,
            reported(self.vm.get_irqchip_state())?,
            reported(self.vm.get_clock())?,
            processors,
            devices,
        ))
    }

    /// Write guest RAM to `out`, region by region in layout order and
    /// without header. `BadTransition` unless the guest is `Paused`. Zero
    /// chunks are skipped by seeking, the image reads the same as a dense
    /// one. A host PCI function of `Config::vfio` may write RAM while it is
    /// read.
    pub fn write_memory(&self, out: &mut File) -> Result<()> {
        if self.state != State::Paused {
            return Err(Error::BadTransition {
                from: self.state,
                to: State::Paused,
            });
        }
        let start = out.stream_position().map_err(Error::Ram)?;
        let mut total = 0u64;
        let mut chunk = vec![0u8; IMAGE_CHUNK];
        for region in self.ram.regions() {
            let mut at = 0u64;
            while at < region.size {
                let count = chunk.len().min((region.size - at) as usize);
                let piece = &mut chunk[..count];
                self.ram.read(region.gpa + at, piece)?;
                if piece.iter().any(|byte| *byte != 0) {
                    out.write_all(piece).map_err(Error::Ram)?;
                } else {
                    out.seek(SeekFrom::Current(count as i64))
                        .map_err(Error::Ram)?;
                }
                at += count as u64;
                total += count as u64;
            }
        }
        // Length is the start plus RAM size, no matter there are trailing
        // zeroes or not.
        out.set_len(start + total).map_err(Error::Ram)?;
        Ok(())
    }

    /// Write the pages written since assembly, laid out as `write_memory`
    /// lays them, with a hole for each clean page. Pages the hypervisor
    /// logged are marked first. `BadTransition` unless `Paused`.
    pub fn write_dirty(&self, out: &mut File) -> Result<()> {
        if self.state != State::Paused {
            return Err(Error::BadTransition {
                from: self.state,
                to: State::Paused,
            });
        }
        for region in self.ram.regions() {
            let logged = self.memory.get_dirty_log(region.gpa)?;
            self.ram.mark(region.gpa, &logged)?;
        }
        let start = out.stream_position().map_err(Error::Ram)?;
        let mut total = 0u64;
        // Buffer takes a whole chunk, since a run of marked pages is read
        // in one call.
        let mut page = vec![0u8; IMAGE_CHUNK];
        for region in self.ram.regions() {
            let mut at = 0u64;
            while at < region.size {
                // A chunk with no mark is skipped whole, one with a mark is
                // walked in runs.
                let chunk = IMAGE_CHUNK.min((region.size - at) as usize);
                if !self.ram.written(region.gpa + at, chunk as u64) {
                    out.seek(SeekFrom::Current(chunk as i64))
                        .map_err(Error::Ram)?;
                    at += chunk as u64;
                    total += chunk as u64;
                    continue;
                }
                // Pages next to each other move together, so a run of
                // marked pages takes one read and one write and a run of
                // unmarked ones a single seek.
                let mut done = 0usize;
                while done < chunk {
                    let gpa = region.gpa + at + done as u64;
                    let marked = self.ram.written(gpa, PAGE.min(chunk - done) as u64);
                    let mut run = 0usize;
                    while done + run < chunk {
                        let step = PAGE.min(chunk - done - run);
                        if self.ram.written(gpa + run as u64, step as u64) != marked {
                            break;
                        }
                        run += step;
                    }
                    if marked {
                        self.ram.read(gpa, &mut page[..run])?;
                        out.write_all(&page[..run]).map_err(Error::Ram)?;
                    } else {
                        out.seek(SeekFrom::Current(run as i64))
                            .map_err(Error::Ram)?;
                    }
                    done += run;
                }
                at += chunk as u64;
                total += chunk as u64;
            }
        }
        out.set_len(start + total).map_err(Error::Ram)?;
        Ok(())
    }

    /// Read guest RAM from `from` as laid out by `write_memory`. A short
    /// region is reported as `SnapshotShape`. A hole in a sparse image
    /// reads back as zeroes. `BadTransition` unless the guest is `Created`
    /// or `Paused`.
    pub fn read_memory(&mut self, from: &mut File) -> Result<()> {
        if self.state != State::Created && self.state != State::Paused {
            return Err(Error::BadTransition {
                from: self.state,
                to: State::Paused,
            });
        }
        for region in self.ram.regions() {
            let want = region.size as usize;
            if self.ram.fill_all_from(region.gpa, from, want)? != want {
                return Err(Error::SnapshotShape);
            }
        }
        Ok(())
    }

    /// Restore `snapshot` onto this guest. `BadTransition` unless the guest
    /// is `Created`, `SnapshotShape` unless the shape matches.
    pub fn restore(&mut self, snapshot: &Snapshot) -> Result<()> {
        if self.state != State::Created {
            return Err(Error::BadTransition {
                from: self.state,
                to: State::Created,
            });
        }
        snapshot.fits(self.memory_size, self.vcpu_count, self.hyperv)?;

        if let Some(blob) = snapshot.irqchip() {
            self.vm.set_irqchip_state(blob)?;
        }
        for (vcpu, blob) in self.vcpus.iter().zip(snapshot.processors()) {
            vcpu.lock().unwrap().set_state(blob)?;
        }
        self.devices.0.lock().unwrap().restore(snapshot.devices())?;
        // Restored RAM carries identifier and random pool of the template.
        // A fresh one with notification makes the kernel reseed at once
        // (`add_vmfork_randomness` in `drivers/char/random.c`).
        self.genid.renew(&self.ram)?;
        // Clock goes in last. `set_clock_elapsed` advances it by host time
        // since capture, and refuses a blob without realtime reading, which
        // is then set as captured.
        if let Some(blob) = snapshot.clock()
            && self.vm.set_clock_elapsed(blob).is_err()
        {
            self.vm.set_clock(blob)?;
        }
        info!(
            "guest restored from a snapshot, {:.1} ms after assembly",
            self.assembled.elapsed().as_secs_f64() * 1e3
        );
        Ok(())
    }

    /// Returns a share of the console, for input from another thread while
    /// the guest is running.
    pub fn console(&self) -> Arc<dyn Receive> {
        Arc::clone(&self.console)
    }

    /// Start each vCPU on its own thread and all devices on one thread.
    ///
    /// Each thread holds a clone of `GuestRam`. Host pages are unmapped
    /// together with the last clone instead of the `Machine`.
    ///
    /// With `Config::confine` set, allowlists are assembled here and each
    /// thread installs its own before its first run, so a list which fails
    /// to assemble is reported by this call.
    pub fn start(&mut self) -> Result<()>
    where
        H: 'static,
    {
        self.state.valid_transition(State::Running)?;
        let confine = |thread| self.confine.map(|how| Filter::new(thread, how)).transpose();
        let driving = confine(Thread::Vcpu {
            vfio: self.has_vfio,
        })?;
        // Device thread with the stack opens host sockets and one with a
        // shared directory reaches the filesystem, each adds calls to its
        // list.
        let working = confine(Thread::Device {
            user_net: self.host_stack,
            fs: self.sharing,
        })?;
        let mut threads = Vec::with_capacity(self.vcpus.len());
        for (index, vcpu) in self.vcpus.iter().enumerate() {
            let mut devices = self.devices.clone();
            // The thread keeps the pages mapped after the `Machine` drops.
            let ram = self.ram.clone();
            let orders = Arc::clone(&self.orders);
            let vcpu = Arc::clone(vcpu);
            let driving = driving.clone();
            // Name shows in a log line and in `ps`.
            let spawned = std::thread::Builder::new()
                .name(format!("vcpu{index}"))
                .spawn(move || {
                    let _ram = ram;
                    let _signal = SignalOnDrop(Arc::clone(&orders));
                    // From here on the thread runs the guest and writes the
                    // console, so the vCPU allowlist goes on now.
                    if let Some(filter) = driving {
                        filter.confine()?;
                    }
                    loop {
                        // Lock is released before the thread parks on a hold.
                        let exit = {
                            let mut held = vcpu.lock().unwrap();
                            crate::vcpu::run(&mut *held, &mut devices)?
                        };
                        // `Interrupted` is a signal, either stray or from
                        // `ask_out`, so the order read next decides. Any
                        // other exit ends the thread.
                        if exit != VmExit::Interrupted {
                            break Ok(exit);
                        }
                        match orders.standing() {
                            Order::Run => {}
                            Order::Hold => orders.wait_out_a_hold(),
                            Order::Stop => break Ok(exit),
                        }
                    }
                });
            match spawned {
                Ok(thread) => threads.push(thread),
                Err(err) => {
                    // vCPUs started so far are stopped and joined, so
                    // none runs the guest behind a failed start.
                    self.threads = threads;
                    self.orders.tell(Order::Stop);
                    self.join()?;
                    return Err(Error::Thread(err));
                }
            }
        }
        self.threads = threads;

        // One thread per machine, waiting on the ioeventfds, host
        // descriptors and deadlines of each device. Fewer threads per
        // guest, at the price that a device blocked in host I/O holds up
        // the rest. Chains are served here instead of on vCPU threads. It
        // reads the same order as vCPU threads, so a paused guest is not
        // captured with a chain half served. On error the thread logs and
        // returns `DeviceThread`, and the drop sets the stop order, so
        // `wait` returns it.
        let rings: Vec<(PlacedTransport, Arc<dyn IoeventFd>, u16)> = self
            .wired
            .iter()
            .flat_map(|wired| {
                wired
                    .ioeventfds
                    .iter()
                    .enumerate()
                    .map(|(ring, ioeventfd)| {
                        (wired.transport.clone(), Arc::clone(ioeventfd), ring as u16)
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        // Each transport once, with the rings it owns, for its host
        // descriptors and deadlines. `rings` lists a device once per queue.
        let mut outsides: Vec<(PlacedTransport, std::ops::Range<usize>)> =
            Vec::with_capacity(self.wired.len());
        let mut first = 0;
        for wired in &self.wired {
            let end = first + wired.ioeventfds.len();
            outsides.push((wired.transport.clone(), first..end));
            first = end;
        }
        // The device thread sends the MSI-X messages of PCI transports. A
        // machine with none creates no sender, as a hypervisor may have none.
        let on_pci = self
            .wired
            .iter()
            .any(|wired| matches!(wired.transport, PlacedTransport::Pci(_)));
        let msi = match on_pci {
            true => Some(self.vm.create_msi_sender()?),
            false => None,
        };
        let orders = Arc::clone(&self.orders);
        let filter = working.clone();
        let builder = std::thread::Builder::new().name("device".to_string());
        let spawned = builder.spawn(move || {
            let _signal = SignalOnDrop(Arc::clone(&orders));
            // Device diagnostics, such as port dial retries, never wait on a
            // full log sink and hold up shutdown.
            let _no_wait = crate::logging::no_wait();
            if let Some(filter) = filter {
                filter.confine()?;
            }
            let mut waiting = Waiting::new();
            let mut signalled = Vec::with_capacity(rings.len());
            let mut serving = Vec::with_capacity(rings.len());
            loop {
                // The set is rebuilt in each round. Descriptors of a device
                // change with its connections, and interest of each changes
                // with credit of the guest.
                waiting.clear();
                for (token, (_, ioeventfd, _)) in rings.iter().enumerate() {
                    waiting.add(ioeventfd.as_raw_fd(), token as u64, Interest::Read);
                }
                for (index, (transport, _)) in outsides.iter().enumerate() {
                    for (fd, interest) in transport.outside() {
                        waiting.add(fd, OUTSIDE + index as u64, interest);
                    }
                }
                // The nearest deadline reported by a device bounds the wait.
                // With none, `Duration::MAX` waits without one. `ready` caps
                // the poll at i32::MAX ms.
                let mut after = Duration::MAX;
                let mut armed: Vec<usize> = Vec::new();
                for (index, (transport, _)) in outsides.iter().enumerate() {
                    let Some(deadline) = transport.wake_after() else {
                        continue;
                    };
                    if deadline < after {
                        after = deadline;
                        armed.clear();
                        armed.push(index);
                    } else if deadline == after {
                        armed.push(index);
                    }
                }
                // Signal during `notify` or a hold stays counted for the
                // next wait. Ioeventfd of the entropy source keeps the set
                // non-empty, so the wait really waits.
                let waited = Instant::now();
                if waiting.ready(after, &mut signalled).is_err() {
                    error!("device thread exits, ioeventfd wait failed");
                    return Err(Error::DeviceThread);
                }
                // The read clears the count, ioeventfd left unread stays
                // ready. Host descriptor has no count to clear.
                let taken = signalled
                    .iter()
                    .filter(|token| **token < OUTSIDE)
                    .try_for_each(|token| {
                        rings[*token as usize].1.wait(Duration::ZERO).map(|_| ())
                    });
                if taken.is_err() {
                    error!("device thread exits, ioeventfd read failed");
                    return Err(Error::DeviceThread);
                }
                // Only serve what signalled. An ioeventfd names its ring, a
                // host descriptor names rings of its transport. A wait which
                // ran out a deadline serves the transport the deadline is
                // due on. Tied deadlines are all served.
                serving.clear();
                signalled.sort_unstable();
                signalled.dedup();
                for token in &signalled {
                    if *token < OUTSIDE {
                        serving.push(*token as usize);
                    } else {
                        serving.extend(outsides[(*token - OUTSIDE) as usize].1.clone());
                    }
                }
                // A passed deadline is served even if a descriptor is ready.
                if signalled.is_empty() || waited.elapsed() >= after {
                    for index in &armed {
                        serving.extend(outsides[*index].1.clone());
                    }
                }
                let worked = serving.iter().try_for_each(|ring| {
                    let (transport, _, queue) = &rings[*ring];
                    match (transport, &msi) {
                        (PlacedTransport::Mmio(transport), _) => {
                            transport.with(|t| t.notify(*queue))
                        }
                        // A PCI transport raises no line. Messages of its
                        // vectors are sent from here, with it unlocked.
                        (PlacedTransport::Pci(transport), Some(msi)) => {
                            let due = transport.with(|t| {
                                t.notify(*queue);
                                t.due()
                            });
                            due.iter()
                                .try_for_each(|(addr, data)| msi.send(*addr, *data))
                                .map_err(std::io::Error::other)
                        }
                        (PlacedTransport::Pci(_), None) => Err(std::io::Error::other(
                            "PCI transport is served with no MSI sender",
                        )),
                    }
                });
                if let Err(unanswered) = worked {
                    error!("device thread exits, notify failed: {unanswered}");
                    return Err(Error::DeviceThread);
                }
                match orders.standing() {
                    Order::Run => {}
                    Order::Hold => orders.wait_out_a_hold(),
                    Order::Stop => break,
                }
            }
            Ok(())
        });
        self.device_threads = match spawned {
            Ok(thread) => vec![thread],
            Err(err) => {
                self.orders.tell(Order::Stop);
                self.join()?;
                return Err(Error::Thread(err));
            }
        };

        self.state = State::Running;
        info!(
            "guest started with {} vCPU threads and a device thread, {:.1} ms after assembly",
            self.threads.len(),
            self.assembled.elapsed().as_secs_f64() * 1e3
        );
        Ok(())
    }

    /// Set `Order::Hold` and bring each vCPU out of `run`, then block until
    /// each thread has parked, at most `HOLD_WITHIN`. Guest stopping in the
    /// meantime is reported as `StoppedWhileHeld`, thread still inside `run`
    /// as `NotHeld`.
    pub fn pause(&mut self) -> Result<()> {
        self.state.valid_transition(State::Paused)?;
        self.orders.tell(Order::Hold);
        self.ask_out()?;
        let working = self.threads.len() + self.device_threads.len();
        match self.orders.wait_until_still(working, HOLD_WITHIN) {
            Still::Held => {
                self.state = State::Paused;
                Ok(())
            }
            Still::Stopped => Err(Error::StoppedWhileHeld),
            Still::Waiting => Err(Error::NotHeld),
        }
    }

    /// Set `Order::Run`, parked threads re-enter `run`. A running guest is
    /// left as it is.
    pub fn resume(&mut self) -> Result<()> {
        if self.state == State::Running {
            return Ok(());
        }
        self.state.valid_transition(State::Running)?;
        self.orders.tell(Order::Run);
        self.state = State::Running;
        Ok(())
    }

    /// Set `Order::Stop` and bring each vCPU out of `run`. The run returns
    /// `Interrupted`.
    pub fn stop(&self) -> Result<()> {
        if self.state != State::Running && self.state != State::Paused {
            return Err(Error::BadTransition {
                from: self.state,
                to: State::Shutdown,
            });
        }
        self.orders.tell(Order::Stop);
        self.ask_out()
    }

    /// Returns a handle which stops the guest from a thread not owning the
    /// machine. It has the same effect as `stop` except the per-thread
    /// signal, which is sent by `wait`.
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            orders: Arc::clone(&self.orders),
            stoppers: Arc::clone(&self.stoppers),
            ioeventfds: self
                .wired
                .iter()
                .flat_map(|wired| wired.ioeventfds.iter().map(Arc::clone))
                .collect(),
        }
    }

    /// Stop each vCPU through its `Stopper`, which the backend checks on
    /// entry to `run`, and through `stop_vcpu`, a signal landing inside
    /// `run`. One call covers both cases, so `wait` joins without retry.
    fn ask_out(&self) -> Result<()> {
        for stopper in self.stoppers.iter() {
            stopper.stop();
        }
        for (index, thread) in self.threads.iter().enumerate() {
            self.vm.stop_vcpu(index as u16, thread)?;
        }
        // Signal is what wakes up the wait of device thread for an order.
        for wired in &self.wired {
            for ioeventfd in &wired.ioeventfds {
                ioeventfd.signal()?;
            }
        }
        Ok(())
    }

    /// Join the vCPU threads, then the device threads, and return the exit
    /// of the first vCPU thread joined, in creation order.
    ///
    /// Blocks on the stop flag, which a thread sets when it finishes. The
    /// rest are then signalled out of `run`, otherwise a vCPU waiting for
    /// INIT stays inside.
    pub fn wait(&mut self) -> Result<VmExit> {
        self.state.valid_transition(State::Shutdown)?;
        self.orders.wait_for_a_stop();
        self.join()
    }

    /// Wait up to `within` for a thread to finish, then join like `wait`
    /// does. Returns `None` if none finished in time, the guest keeps
    /// running and a later `wait`, `stop` or `pause` takes it from there.
    pub fn wait_timeout(&mut self, within: Duration) -> Result<Option<VmExit>> {
        self.state.valid_transition(State::Shutdown)?;
        if !self.orders.wait_for_a_stop_within(within) {
            return Ok(None);
        }
        self.join().map(Some)
    }

    /// Signal the threads out of `run` and join them, once the stop order
    /// stands.
    fn join(&mut self) -> Result<VmExit> {
        self.ask_out()?;
        let mut first = None;
        for thread in self.threads.drain(..) {
            let exit = thread.join().map_err(|_| Error::VcpuThread)?;
            first = first.or(Some(exit));
        }
        // Device thread which panicked or exited on error is reported in
        // place of the vCPU exit, once the machine is `Shutdown`.
        let mut devices = Ok(());
        for thread in self.device_threads.drain(..) {
            let ended = thread
                .join()
                .map_err(|_| Error::DeviceThread)
                .and_then(|ended| ended);
            if devices.is_ok() {
                devices = ended;
            }
        }
        // Guest threads are joined, so exit lines do not wait on a full
        // stderr. The guard restores the caller's policy before returning.
        let _exit = crate::logging::no_wait();
        // Counts are read once no thread serves the devices, the lock is
        // free and each count is final.
        if log::log_enabled!(log::Level::Debug) {
            for (slot, wired) in self.wired.iter().enumerate() {
                let (id, counts) = wired.transport.counts();
                let listed: Vec<String> = counts
                    .iter()
                    .map(|(name, count)| format!("{name} {count}"))
                    .collect();
                debug!("virtio slot {slot} device {id}: {}", listed.join(", "));
            }
        }
        self.state = State::Shutdown;
        devices?;
        let exit = first.unwrap_or(Ok(VmExit::Shutdown))?;
        info!(
            "guest stopped on {exit:?}, {:.3} s after assembly",
            self.assembled.elapsed().as_secs_f64()
        );
        Ok(exit)
    }
}

/// Stop of a machine, detached from the thread owning it. It is `Clone`
/// and `Send`, so one can be held on each stopping thread.
#[derive(Clone)]
pub struct StopHandle {
    orders: Arc<Orders>,
    stoppers: Arc<Vec<Box<dyn Stopper>>>,
    ioeventfds: Vec<Arc<dyn IoeventFd>>,
}

impl StopHandle {
    /// Set the stop order, stop each vCPU through its `Stopper` and signal
    /// the ioeventfds, so that the wait of device thread ends. A vCPU in the
    /// middle of `run` keeps running until `wait` signals it.
    pub fn stop(&self) -> Result<()> {
        self.orders.tell(Order::Stop);
        for stopper in self.stoppers.iter() {
            stopper.stop();
        }
        // Signal is what wakes up the wait of device thread for an order.
        for ioeventfd in &self.ioeventfds {
            ioeventfd.signal()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::machine::*;

    /// Returns the reason `validate_vfio` gives for refusing `config`, or
    /// `taken`.
    fn vfio_refusal(config: &Config, restored: bool) -> &'static str {
        match validate_vfio(config, restored) {
            Ok(()) => "taken",
            Err(Error::VfioConfig(why)) => why,
            Err(other) => panic!("refused as {other:?}"),
        }
    }

    #[cfg(all(feature = "vfio", target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn test_vfio_config_refused() {
        // Paths are read last, and an existing path passes.
        let at = std::env::temp_dir();
        let mut config = Config {
            payload: Payload::Firmware {
                image: PathBuf::from("firmware"),
            },
            vfio: vec![at.clone()],
            ..Default::default()
        };
        assert_eq!(vfio_refusal(&config, false), "taken");
        assert_eq!(
            vfio_refusal(&config, true),
            "a restored guest takes no VFIO device"
        );
        config.vfio.push(at.join("."));
        assert_eq!(vfio_refusal(&config, false), "duplicate PCI device");
        config.vfio.pop();
        config.pci = Switch::Off;
        assert_eq!(vfio_refusal(&config, false), "requires the PCI bus");
        config.pci = Switch::Auto;
        config.balloon = true;
        assert_eq!(
            vfio_refusal(&config, false),
            "ballooning is incompatible with pinned DMA memory"
        );
        config.balloon = false;
        config.payload = Payload::default();
        assert_eq!(vfio_refusal(&config, false), "requires firmware boot");
    }

    #[cfg(not(all(feature = "vfio", target_arch = "x86_64", target_os = "linux")))]
    #[test]
    fn test_vfio_refused_without_support() {
        let config = Config {
            payload: Payload::Firmware {
                image: PathBuf::from("firmware"),
            },
            vfio: vec![std::env::temp_dir()],
            ..Default::default()
        };
        assert_eq!(
            vfio_refusal(&config, false),
            "requires the vfio feature on x86_64 Linux"
        );
    }

    #[test]
    fn test_channel_endpoint_dropped_on_device_thread() {
        // Device thread may drop the endpoint last. With `Trap` a stat or an
        // unlink in the drop ends the test with `SIGSYS`.
        let at = std::env::temp_dir().join(format!("lingcore-dropped-{}", std::process::id()));
        let mut sockets = Sockets::listening(&at).expect("bind the channel socket");
        let file = sockets.take_file();
        let filter = Filter::new(
            Thread::Device {
                user_net: false,
                fs: false,
            },
            Refusal::Trap,
        )
        .expect("assemble allowlist");
        std::thread::spawn(move || {
            filter.confine().expect("install allowlist");
            drop(sockets);
        })
        .join()
        .expect("drop on the device thread");
        assert!(at.exists(), "the drop removed a socket taken out");
        drop(file);
        assert!(!at.exists(), "the socket was not removed");
    }

    #[test]
    fn test_hold_waits_for_all_threads() {
        // Pause does not return until each told thread has parked.
        use std::sync::mpsc;

        let orders = Arc::new(Orders::new().expect("orders"));
        orders.tell(Order::Hold);

        // One thread parks on the hold.
        let parking = Arc::clone(&orders);
        let (parked, told) = mpsc::channel();
        std::thread::spawn(move || {
            parking.wait_out_a_hold();
            let _ = parked.send(());
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while orders.standing.lock().unwrap().parked < 1 {
            assert!(std::time::Instant::now() < deadline, "no thread parked");
            std::thread::sleep(Duration::from_millis(5));
        }

        // The wait is `Held` at its count and `Waiting` above it.
        assert_eq!(
            orders.wait_until_still(1, Duration::from_millis(50)),
            Still::Held
        );
        assert_eq!(
            orders.wait_until_still(2, Duration::from_millis(50)),
            Still::Waiting,
            "Held with a thread short of the count"
        );

        orders.tell(Order::Run);
        told.recv_timeout(Duration::from_secs(5))
            .expect("parked thread did not return in 5 s");
    }

    #[test]
    fn test_timed_stop_wait_returns() {
        let orders = Arc::new(Orders::new().expect("orders"));
        orders.tell(Order::Run);
        assert!(
            !orders.wait_for_a_stop_within(Duration::from_millis(20)),
            "stop reported while none was told"
        );

        // Order told from another thread ends the wait early.
        let telling = Arc::clone(&orders);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            telling.tell(Order::Stop);
        });
        assert!(
            orders.wait_for_a_stop_within(Duration::from_secs(5)),
            "stop told was missed"
        );
        assert!(orders.wait_for_a_stop_within(Duration::ZERO));
    }

    #[test]
    fn test_stop_order_writes_wake() {
        // `Hold` and `Run` leave `wake` quiet. `Stop` makes it readable, so
        // a thread polling it ends its wait.
        let orders = Orders::new().expect("orders");
        let mut waiting = Waiting::new();
        waiting.add(orders.wake.as_raw_fd(), 1, Interest::Read);
        let mut ready = Vec::new();
        orders.tell(Order::Hold);
        orders.tell(Order::Run);
        waiting.ready(Duration::ZERO, &mut ready).expect("wait");
        assert!(ready.is_empty(), "woken before a stop");
        orders.tell(Order::Stop);
        waiting.ready(Duration::ZERO, &mut ready).expect("wait");
        assert_eq!(ready, vec![1], "stop left wake quiet");
    }

    #[test]
    fn test_reject_more_devices_than_lines() {
        // Disks and shared directories fill the lines between them, so
        // a console port behind those outruns the machine while each
        // kind stays inside its own limit.
        #[cfg(all(feature = "kvm", target_os = "linux"))]
        {
            use crate::hv::backend::kvm::hypervisor::KvmHv;

            let hv = KvmHv::new().expect("open /dev/kvm");
            let config = Config {
                vcpus: 1,
                payload: Payload::Kernel {
                    image: PathBuf::from("/nonexistent/kernel"),
                    initrd: None,
                    cmdline: String::new(),
                },
                confine: None,
                memory: 16 << 20,
                disks: (0..DISKS).map(|_| Disk::writable("/dev/null")).collect(),
                shares: (0..SHARES)
                    .map(|at| Share {
                        tag: format!("tag{at}"),
                        at: PathBuf::from("/tmp"),
                        writable: false,
                        transport: Transport::Auto,
                    })
                    .collect(),
                ports: vec![(
                    "port".to_string(),
                    PathBuf::from("/tmp/port.sock"),
                    Reach::Listen,
                )],
                ..Default::default()
            };
            let named = usize::from(virtio_count(&config));
            assert!(named > VIRTIO_DEVICES, "{named} devices fit the lines");
            assert!(matches!(
                Machine::new(&hv, &config, Vec::new()),
                Err(Error::TooManyDevices(count)) if count == named
            ));
        }
    }

    #[test]
    fn test_reject_more_disks_than_slots() {
        #[cfg(all(feature = "kvm", target_os = "linux"))]
        {
            use crate::hv::backend::kvm::hypervisor::KvmHv;

            let hv = KvmHv::new().expect("open /dev/kvm");
            let config = Config {
                vcpus: 1,
                payload: Payload::Kernel {
                    image: PathBuf::from("/nonexistent/kernel"),
                    initrd: None,
                    cmdline: String::new(),
                },
                confine: None,
                memory: 16 << 20,
                disks: (0..DISKS + 1)
                    .map(|_| Disk::writable("/dev/null"))
                    .collect(),
                ..Default::default()
            };
            assert!(matches!(
                Machine::new(&hv, &config, Vec::new()),
                Err(Error::TooManyDisks(_))
            ));
        }
    }

    #[test]
    fn test_reject_context_id_outside_vsock_range() {
        // Ids 3 and u32::MAX - 1 are taken, the ids beyond them refused.
        #[cfg(all(feature = "kvm", target_os = "linux"))]
        {
            use crate::hv::backend::kvm::hypervisor::KvmHv;

            let hv = KvmHv::new().expect("open /dev/kvm");
            for (cid, refused) in [
                (0, true),
                (2, true),
                (3, false),
                (4294967294, false),
                (4294967295, true),
                (u64::MAX, true),
            ] {
                let config = Config {
                    vcpus: 1,
                    payload: Payload::Kernel {
                        image: PathBuf::from("/nonexistent/kernel"),
                        initrd: None,
                        cmdline: String::new(),
                    },
                    confine: None,
                    memory: 16 << 20,
                    channel: Some(Channel {
                        cid,
                        ports: Ports::Named(Vec::new()),
                        transport: Transport::Auto,
                    }),
                    ..Default::default()
                };
                let outcome = Machine::new(&hv, &config, Vec::new());
                assert_eq!(
                    matches!(outcome, Err(Error::ContextId(_))),
                    refused,
                    "{cid}"
                );
            }
        }
    }

    #[test]
    fn test_slot_per_disk() {
        // Entropy is on the first slot and a disk sits behind it, so a
        // guest with three disks holds four devices.
        let mut config = Config {
            payload: Payload::Kernel {
                image: PathBuf::from("/nonexistent/kernel"),
                initrd: None,
                cmdline: String::new(),
            },
            ..Default::default()
        };
        assert_eq!(virtio_count(&config), 1);
        config.disks = vec![
            Disk::writable("a"),
            Disk::writable("b"),
            Disk::read_only("c"),
        ];
        assert_eq!(virtio_count(&config), 4);
    }

    #[test]
    fn test_reject_zero_vcpus() {
        let config = Config {
            vcpus: 0,
            payload: Payload::Kernel {
                image: PathBuf::from("/nonexistent/kernel"),
                initrd: None,
                cmdline: String::new(),
            },
            confine: None,
            memory: 16 << 20,
            ..Default::default()
        };
        #[cfg(all(feature = "kvm", target_os = "linux"))]
        {
            use crate::hv::backend::kvm::hypervisor::KvmHv;

            let hv = KvmHv::new().expect("open /dev/kvm");
            assert!(matches!(
                Machine::new(&hv, &config, Vec::new()),
                Err(Error::NoVcpus)
            ));
        }
        let _ = &config;
    }

    #[cfg(all(feature = "kvm", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_device_thread_holds_no_wait() {
        // The confined device thread serves devices under `no_wait`, so its
        // diagnostics never block device work or shutdown on a full sink.
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::boot::bzimage::tests::bzimage;
        use crate::devices::virtio::Device;
        use crate::devices::virtio::queue::Queue;
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        struct Probe(Arc<AtomicBool>);

        impl Device for Probe {
            fn device_id(&self) -> u32 {
                u32::MAX
            }

            fn outside(&self) -> Vec<(RawFd, Interest)> {
                self.0
                    .store(crate::logging::no_wait_active_for_test(), Ordering::SeqCst);
                Vec::new()
            }

            fn notify(
                &mut self,
                _: u16,
                _: &mut Queue,
                _: &GuestRam,
            ) -> crate::devices::virtio::Result<()> {
                Ok(())
            }
        }

        struct NoLine;

        impl crate::hv::irq::IrqSender for NoLine {
            fn send(&self) -> crate::hv::Result<()> {
                Ok(())
            }
        }

        let mut payload = vec![0u8; 0x200];
        payload.extend_from_slice(&[0xeb, 0xfe]); // jmp $
        let image = std::env::temp_dir().join(format!("lingcore-probe-{}", std::process::id()));
        std::fs::write(&image, bzimage(&payload)).expect("write the kernel image");

        let hv = KvmHv::new().expect("open /dev/kvm");
        let config = Config {
            vcpus: 1,
            payload: Payload::Kernel {
                image: image.clone(),
                initrd: None,
                cmdline: String::new(),
            },
            confine: Some(Refusal::Trap),
            memory: 16 << 20,
            ..Default::default()
        };
        let mut machine = Machine::new(&hv, &config, Vec::new()).expect("assemble the guest");
        std::fs::remove_file(&image).expect("remove the kernel image");
        let seen = Arc::new(AtomicBool::new(false));
        let transport = Shared::new(crate::devices::virtio::mmio::Transport::new(
            Box::new(Probe(Arc::clone(&seen))),
            machine.ram.clone(),
            Box::new(NoLine),
        ));
        machine.wired.push(Wired {
            transport: PlacedTransport::Mmio(transport),
            ioeventfds: Vec::new(),
        });
        machine.start().expect("start the guest");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !seen.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "device thread lacked no_wait");
            std::thread::sleep(Duration::from_millis(5));
        }
        machine.stop().expect("stop the guest");
        machine.wait().expect("wait");
    }

    #[test]
    fn test_reject_default_payload() {
        // The default payload is a kernel with no image, which a boot refuses.
        #[cfg(all(feature = "kvm", target_os = "linux"))]
        {
            use crate::hv::backend::kvm::hypervisor::KvmHv;

            let hv = KvmHv::new().expect("open /dev/kvm");
            let config = Config {
                memory: 16 << 20,
                ..Default::default()
            };
            assert!(matches!(
                Machine::new(&hv, &config, Vec::new()),
                Err(Error::NoKernel)
            ));
        }
    }

    #[test]
    fn test_transport_follows_bus() {
        for pci in [false, true] {
            assert_eq!(Transport::Auto.on_pci(pci).unwrap(), pci);
            assert!(!Transport::Mmio.on_pci(pci).unwrap());
        }
        assert!(Transport::Pci.on_pci(true).unwrap());
        assert!(matches!(Transport::Pci.on_pci(false), Err(Error::NoPciBus)));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_switch_auto_follows_payload() {
        let kernel = Payload::default();
        let firmware = Payload::Firmware {
            image: PathBuf::from("firmware"),
        };
        assert!(!Switch::Auto.placed(&kernel), "placed for a kernel");
        assert!(Switch::Auto.placed(&firmware), "not placed for a firmware");
        for payload in [&kernel, &firmware] {
            assert!(Switch::On.placed(payload));
            assert!(!Switch::Off.placed(payload));
        }
    }

    #[cfg(all(
        feature = "kvm",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "riscv64")
    ))]
    #[test]
    fn test_reject_cmos_clock() {
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let hv = KvmHv::new().expect("open /dev/kvm");
        let config = Config {
            payload: Payload::Kernel {
                image: PathBuf::from("/nonexistent/kernel"),
                initrd: None,
                cmdline: String::new(),
            },
            rtc: Switch::On,
            memory: 16 << 20,
            ..Default::default()
        };
        assert!(matches!(
            Machine::new(&hv, &config, Vec::new()),
            Err(Error::NoDevice(_))
        ));
    }

    #[cfg(all(
        feature = "kvm",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "riscv64")
    ))]
    #[test]
    fn test_reject_pm_timer() {
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let hv = KvmHv::new().expect("open /dev/kvm");
        let config = Config {
            payload: Payload::Kernel {
                image: PathBuf::from("/nonexistent/kernel"),
                initrd: None,
                cmdline: String::new(),
            },
            pm_timer: Switch::On,
            memory: 16 << 20,
            ..Default::default()
        };
        assert!(matches!(
            Machine::new(&hv, &config, Vec::new()),
            Err(Error::NoDevice(_))
        ));
    }

    #[cfg(all(
        feature = "kvm",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "riscv64")
    ))]
    #[test]
    fn test_reject_pci_bus() {
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let hv = KvmHv::new().expect("open /dev/kvm");
        let config = Config {
            payload: Payload::Kernel {
                image: PathBuf::from("/nonexistent/kernel"),
                initrd: None,
                cmdline: String::new(),
            },
            pci: Switch::On,
            memory: 16 << 20,
            ..Default::default()
        };
        assert!(matches!(
            Machine::new(&hv, &config, Vec::new()),
            Err(Error::NoDevice(_))
        ));
    }

    #[cfg(all(
        feature = "kvm",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "riscv64")
    ))]
    #[test]
    fn test_reject_hyperv() {
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let hv = KvmHv::new().expect("open /dev/kvm");
        let config = Config {
            payload: Payload::Kernel {
                image: PathBuf::from("/nonexistent/kernel"),
                initrd: None,
                cmdline: String::new(),
            },
            hyperv: true,
            memory: 16 << 20,
            ..Default::default()
        };
        assert!(matches!(
            Machine::new(&hv, &config, Vec::new()),
            Err(Error::NoDevice(_))
        ));
    }

    #[cfg(all(
        feature = "kvm",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "riscv64")
    ))]
    #[test]
    fn test_reject_address_width() {
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        let hv = KvmHv::new().expect("open /dev/kvm");
        let config = Config {
            payload: Payload::Kernel {
                image: PathBuf::from("/nonexistent/kernel"),
                initrd: None,
                cmdline: String::new(),
            },
            max_phys_bits: Some(40),
            memory: 16 << 20,
            ..Default::default()
        };
        assert!(matches!(
            Machine::new(&hv, &config, Vec::new()),
            Err(Error::PhysicalAddressWidth(_))
        ));
    }

    #[cfg(all(
        feature = "kvm",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "riscv64")
    ))]
    #[test]
    fn test_reject_firmware() {
        use crate::hv::backend::kvm::hypervisor::KvmHv;

        // This machine boots through no firmware, so the image is not read.
        let hv = KvmHv::new().expect("open /dev/kvm");
        let config = Config {
            payload: Payload::Firmware {
                image: PathBuf::from("/nonexistent/firmware"),
            },
            memory: 16 << 20,
            ..Default::default()
        };
        assert!(matches!(
            Machine::new(&hv, &config, Vec::new()),
            Err(Error::NoFirmware)
        ));
    }

    #[test]
    fn test_reject_unreadable_kernel() {
        #[cfg(all(feature = "kvm", target_os = "linux"))]
        {
            use crate::hv::backend::kvm::hypervisor::KvmHv;

            let hv = KvmHv::new().expect("open /dev/kvm");
            let config = Config {
                vcpus: 1,
                payload: Payload::Kernel {
                    image: PathBuf::from("/nonexistent/kernel"),
                    initrd: None,
                    cmdline: String::new(),
                },
                confine: None,
                memory: 16 << 20,
                ..Default::default()
            };
            assert!(matches!(
                Machine::new(&hv, &config, Vec::new()),
                Err(Error::Image(_))
            ));
        }
    }
}
