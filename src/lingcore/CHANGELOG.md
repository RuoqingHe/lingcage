# Changelog

## Unreleased

## 0.3.0

### Added

- \[[#4](https://github.com/lingcage/lingcage/pull/4)\] Add read-only disks: take `:ro` on `--disk`,
  open the file read-only and offer `VIRTIO_BLK_F_RO`.
- \[[#5](https://github.com/lingcage/lingcage/pull/5)\] Add configuration change interrupt: a
  restore which finds a device's configuration moved raises `VIRTIO_MMIO_INT_CONFIG`.
- \[[#7](https://github.com/lingcage/lingcage/pull/7)\] Add metadata service to a guest:
  `--metadata ADDR=FILE` serves the JSON in FILE at ADDR, tokens as in MMDS V2. The `mmds` feature
  carries it, and the binary is built with it.
- \[[#10](https://github.com/lingcage/lingcage/pull/10)\] Add stop on a lost template page: a clone
  whose RAM image lost a page is stopped and `Error::LostPage` reported.
- \[[#12](https://github.com/lingcage/lingcage/pull/12)\] Add dirty page log to guest RAM:
  `GuestRam::mark` and `written` name the pages written since assembly.
- \[[#12](https://github.com/lingcage/lingcage/pull/12)\] Add dirty page capture:
  `Machine::write_dirty` and the `snapshot` order with `"pages":"dirty"` write the pages written
  since assembly and skip the rest.
- \[[#13](https://github.com/lingcage/lingcage/pull/13)\] Introduce balloon device: pages the guest
  reports free are dropped on the host.
- \[[#13](https://github.com/lingcage/lingcage/pull/13)\] Add balloon to a guest: `Config::balloon`
  and `--balloon` place the device.
- \[[#14](https://github.com/lingcage/lingcage/pull/14)\] Add rate limit to a disk: `Disk::rate`,
  and `,bytes=N` and `,ops=N` on `--disk`, cap bytes and requests a second.
- \[[#20](https://github.com/lingcage/lingcage/pull/20)\] Add `Machine::wake_fd`: an eventfd
  readable once the guest is told to stop or loses a page of its RAM image.
- \[[#20](https://github.com/lingcage/lingcage/pull/20)\] Add `Receive::try_receive`: bytes queued
  for the guest without waiting for a device held by another thread.
- \[[#21](https://github.com/lingcage/lingcage/pull/21)\] Add prefix to `--channel`: `CID=PREFIX`
  serves the ports over the socket PREFIX and over `PREFIX_<port>`, in place of the sockets of
  `--vsock`.
- \[[#21](https://github.com/lingcage/lingcage/pull/21)\] Add `Sockets::take_file` and
  `Named::take_files`: the socket files come out of the endpoint as `SocketFile`, removed when
  dropped, so a thread whose allowlist refuses stat and unlink can drop the endpoint.
- \[[#24](https://github.com/lingcage/lingcage/pull/24)\] Add backlog of console output:
  `console::Backlog` keeps up to 64 KiB of console output a reader does not take, dropping the
  oldest bytes past that, and the writer thread of `Output` writes it to any direct `Write`.
- \[[#24](https://github.com/lingcage/lingcage/pull/24)\] Add `Output::new_with_wake`: a callback
  wakes a writer still blocked on its sink once drop times out, releasing the writer and the sink.
- \[[#24](https://github.com/lingcage/lingcage/pull/24)\] Add `logging::no_wait` and `write_stderr`:
  lines under `no_wait` write without waiting on a full pipe, socket or terminal, dropping what does
  not fit at once.
- \[[#26](https://github.com/lingcage/lingcage/pull/26)\] Add ACPI shutdown device:
  `devices::shutdown::Shutdown` takes the sleep and reset requests of a hardware-reduced ACPI
  machine at one port.
- \[[#27](https://github.com/lingcage/lingcage/pull/27)\] Add PVH firmware boot:
  `boot::load_firmware` loads an ELF naming a PVH entry, `boot::write_start_info` writes the start
  info naming the memory map and the RSDP, and `boot::enter_protected_mode` enters the firmware.
  `boot::Error` takes `NotFirmware`, `FirmwareLoad` and `ProtectedMode`.
- \[[#27](https://github.com/lingcage/lingcage/pull/27)\] Add firmware boot to x86_64 guest:
  `Payload::Firmware` names the firmware booted in place of a kernel, and `--firmware` takes it,
  refusing `--kernel`, `--initrd` and `--cmdline` beside it. `machine::Error` takes `NoFirmware` on
  aarch64 and riscv64.
- \[[#28](https://github.com/lingcage/lingcage/pull/28)\] Add CMOS clock: `devices::cmos::Cmos`
  answers the date and time of the host in UTC at an index port and a data port.
- \[[#28](https://github.com/lingcage/lingcage/pull/28)\] Add CMOS clock to x86_64 guest:
  `Config::rtc`, a `Switch`, places the clock at port 0x70, and `Switch::Auto` places it for a
  firmware. `--rtc` takes `on`, `off` or `auto`. `machine::Error` takes `NoDevice` on aarch64 and
  riscv64.
- \[[#28](https://github.com/lingcage/lingcage/pull/28)\] Add `devices::Error::MissingDevice`:
  restoring a snapshot holding state of a device absent from the bus names the device kind.
- \[[#29](https://github.com/lingcage/lingcage/pull/29)\] Add ACPI PM timer:
  `devices::pmtimer::PmTimer` is a 32-bit counter for firmware delays.
- \[[#29](https://github.com/lingcage/lingcage/pull/29)\] Add ACPI PM timer to x86_64 guest:
  `Config::pm_timer` places a 32-bit counter at port 0x608, named by `X_PM_TMR_BLK` of FADT, and
  `--pm-timer` takes `on`, `off` or `auto`.
- \[[#31](https://github.com/lingcage/lingcage/pull/31)\] Add PCI bus: `devices::pci::PciBus` holds
  the host bridge and a function per device number, its configuration space reached by the port pair
  at 0xcf8 or by ECAM, and its BAR placed in the memory window of the bus. `devices::Error` takes
  `BusFull`.
- \[[#31](https://github.com/lingcage/lingcage/pull/31)\] Add MSI-X capability:
  `devices::pci::msix::Msix` holds the table and the pending bits of a function, and returns the
  messages due.
- \[[#31](https://github.com/lingcage/lingcage/pull/31)\] Add virtio PCI transport:
  `devices::virtio::pci::Transport` puts a virtio device behind the capabilities and register blocks
  of a PCI function, with MSI-X interrupts, and captures its state.
- \[[#31](https://github.com/lingcage/lingcage/pull/31)\] Add PCI bus to x86_64 guest: `Config::pci`
  places a PCI bus, with the configuration ports at 0xcf8, ECAM at 0xe8000000 and the memory window
  at 0xc0000000, named by the MCFG and `\_SB_.PCI0`, and `--pci` takes `on`, `off` or `auto`. Virtio
  devices of a guest with the bus are on it, and the device thread sends their MSI-X messages.
- \[[#32](https://github.com/lingcage/lingcage/pull/32)\] Add transport choice to virtio devices:
  `Disk`, `Share`, `Network` and `Channel` take `transport`, and `,transport=` on `--disk` takes
  `mmio`, `pci` or `auto`. `Transport::Auto` puts the device on the PCI bus of a guest with one,
  `Transport::Mmio` in an MMIO block, from 0xf8000000 in a guest with a PCI bus, and
  `Transport::Pci` is refused in a guest without a bus. `machine::Error` takes `NoPciBus`.
- \[[#35](https://github.com/lingcage/lingcage/pull/35)\] Add guest physical address limit:
  `Config::max_phys_bits` and `--max-phys-bits` narrow the physical address width CPUID reports to
  an x86_64 guest, and RAM above it is refused. `machine::Error` takes `PhysicalAddressWidth`.
- \[[#37](https://github.com/lingcage/lingcage/pull/37)\] Add multiple BARs per PCI device:
  `PciDevice::bars` names each memory or port BAR a function decodes in place of `PciDevice::bar`,
  and `read_bar` and `write_bar` take the BAR index, breaking the 0.2.0 API.
- \[[#38](https://github.com/lingcage/lingcage/pull/38)\] Add VFIO device:
  `devices::pci::vfio::VfioPci` puts a host PCI function bound to vfio-pci on a PCI bus, with its
  configuration space, BARs and MSI-X interrupts, and `DmaDomain` maps guest RAM once for the DMA of
  all of them. `Vm::create_vfio_device` creates the device of KVM which tracks their groups. The
  `vfio` feature carries them, and `devices::Error` takes `Unsupported`.
- \[[#38](https://github.com/lingcage/lingcage/pull/38)\] Add windows to PCI bus: `PciWindow`
  decodes another window of a PCI bus, of memory or of ports.
- \[[#38](https://github.com/lingcage/lingcage/pull/38)\] Add VFIO assignment to x86_64 guest:
  `Config::vfio` and `--device` name host PCI functions bound to vfio-pci, put on the PCI bus of a
  guest booted through firmware, with their BARs in a 64-bit window above RAM and a port window at
  0xc000. A capture of such a guest is refused, a restored guest or one with a balloon takes no
  function, and its RAM is not logged dirty. The binary is built with the `vfio` feature.
  `machine::Error` takes `Vfio` and `VfioConfig`.
- \[[#39](https://github.com/lingcage/lingcage/pull/39)\] Map BARs of VFIO device into guest: the
  whole-page parts of a BAR VFIO lets map are mapped into the guest where it places the BAR, all but
  the pages of the MSI-X table and its pending bits. Smaller or unaligned parts stay trapped.
- \[[#40](https://github.com/lingcage/lingcage/pull/40)\] Add MSI to VFIO device: the guest may
  enable the MSI of a host PCI function, up to the vectors the function has, with MSI-X taking
  precedence. A function without MSI-X is no longer refused.
- \[[#41](https://github.com/lingcage/lingcage/pull/41)\] Add `Hypervisor::supported_hyperv_cpuid`:
  the Hyper-V leaves a hypervisor supports for a guest.
- \[[#41](https://github.com/lingcage/lingcage/pull/41)\] Add `Vcpu::enable_hyperv_synic`: the
  Hyper-V synthetic interrupt controller of a vCPU, its MSRs are captured and restored.
- \[[#41](https://github.com/lingcage/lingcage/pull/41)\] Add Hyper-V interface to x86_64 guest:
  `Config::hyperv` and `--hyperv` offer a subset of the Hyper-V leaves the host supports in place of
  the leaves of KVM, with no hypercalls and with the synthetic interrupt controller of each vCPU
  enabled. A Linux guest loses KVM paravirtual features such as `kvm-clock`. A snapshot records it,
  and one taken with another value is refused on restore.
- \[[#42](https://github.com/lingcage/lingcage/pull/42)\] Support reboot requested by the guest: the
  guest is assembled again in the same process. Exit code 3 is left for a guest restored with no
  kernel or firmware named.

### Changed

- \[[#2](https://github.com/lingcage/lingcage/pull/2)\] Pin rust toolchain version to 1.98.1
  explicitly.
- \[[#4](https://github.com/lingcage/lingcage/pull/4)\] `Config::disks` takes `Disk` in place of
  `PathBuf`, breaking the 0.2.0 API.
- \[[#9](https://github.com/lingcage/lingcage/pull/9)\] Drop kernel requirement under `--restore`: a
  clone takes its kernel from the RAM image.
- \[[#14](https://github.com/lingcage/lingcage/pull/14)\] `--disk` takes `,ro` in place of `:ro`.
- \[[#18](https://github.com/lingcage/lingcage/pull/18)\] `Thread::Device` takes `user_net` and `fs`
  in place of `Thread::Stack` and `Thread::Sharing`, breaking the 0.2.0 API.
- \[[#20](https://github.com/lingcage/lingcage/pull/20)\] `control::Orders` takes `descriptor` and
  `take` in place of `next`, breaking the 0.2.0 API.
- \[[#20](https://github.com/lingcage/lingcage/pull/20)\] Move signal handling onto holding thread:
  the thread holding the guest reads the signal pipe itself.
- \[[#20](https://github.com/lingcage/lingcage/pull/20)\] Move console input onto holding thread:
  the thread holding the guest reads stdin itself.
- \[[#21](https://github.com/lingcage/lingcage/pull/21)\] `Channel` takes `ports` in place of `at`
  and `named`, breaking the 0.2.0 API.
- \[[#21](https://github.com/lingcage/lingcage/pull/21)\] `--channel` needs a prefix or `--vsock`.
- \[[#25](https://github.com/lingcage/lingcage/pull/25)\] `Config` takes `payload`, a
  `Payload::Kernel` holding `image`, `initrd` and `cmdline`, in place of `kernel`, `initrd` and
  `cmdline`, breaking the 0.2.0 API. `Payload` is `non_exhaustive`.
- \[[#26](https://github.com/lingcage/lingcage/pull/26)\] Replace PM1 block with ACPI shutdown
  device: an x86_64 guest is a hardware-reduced ACPI machine, powered off through the shutdown
  device at port 0x600. `devices::pm1` is removed, breaking the 0.2.0 API. A snapshot holding the
  PM1 block is refused on restore.
- \[[#32](https://github.com/lingcage/lingcage/pull/32)\] `Disk`, `Share`, `Network` and `Channel`
  take `transport`, a `Transport` choosing `Auto`, `Mmio` or `Pci`, breaking the 0.2.0 API.
- \[[#38](https://github.com/lingcage/lingcage/pull/38)\] `MsiSender::IrqFd` is `'static`, breaking
  the 0.2.0 API.
- \[[#38](https://github.com/lingcage/lingcage/pull/38)\] `Thread::Vcpu` takes `vfio`, breaking the
  0.2.0 API.
- \[[#39](https://github.com/lingcage/lingcage/pull/39)\] `Vm::Memory` is `'static`, breaking the
  0.2.0 API.
- \[[#44](https://github.com/lingcage/lingcage/pull/44)\] `machine::Error::Vfio` takes the sysfs
  path of the function that could not be added, and DMA domain setup failures report
  `machine::Error::VfioDma`, breaking the 0.2.0 API.
- \[[#45](https://github.com/lingcage/lingcage/pull/45)\] `seccomp::Thread::Vcpu` takes `vfio_fds`
  in place of `vfio`, limiting `pread64` and `pwrite64` on vCPU threads to the assigned VFIO
  devices, and `seccomp::Thread` is no longer `Copy`, breaking the 0.2.0 API.

### Fixed

- \[[#1](https://github.com/lingcage/lingcage/pull/1)\] Fix template length of block device.
- \[[#2](https://github.com/lingcage/lingcage/pull/2)\] Fix four reads rustc 1.98 refuses: drop
  three unused imports and take a constant chunk by `as_chunks_mut`.
- \[[#8](https://github.com/lingcage/lingcage/pull/8)\] Fix resume refused on a running guest: a
  guest resumed twice is left running.
- \[[#10](https://github.com/lingcage/lingcage/pull/10)\] Fix exit code under `--control`: a guest
  stopped on `--timeout` or by the escape key exits 124 and 0, as it does without a control socket.
- \[[#15](https://github.com/lingcage/lingcage/pull/15)\] Fix packet lost on small receive chain:
  vsock device splits a packet larger than a receive chain over several chains.
- \[[#18](https://github.com/lingcage/lingcage/pull/18)\] Fix shared directory refused with network
  stack: the device thread of a guest given `--network user` and `--share` takes the calls of both.
- \[[#19](https://github.com/lingcage/lingcage/pull/19)\] Fix snapshot document read byte by byte:
  restore reads the document through a buffer and capture writes it through one.
- \[[#20](https://github.com/lingcage/lingcage/pull/20)\] Fix orders waiting out the poll slice: the
  control thread wakes the thread holding the guest through an eventfd, so an order no longer waits
  up to 50 ms.
- \[[#21](https://github.com/lingcage/lingcage/pull/21)\] Fix socket left behind by `Sockets`: the
  endpoint removes the socket it bound once dropped, and refuses an empty prefix.
- \[[#21](https://github.com/lingcage/lingcage/pull/21)\] Fix socket left behind by `Named`: the
  socket of a port bound for `--vsock` is removed once the endpoint is dropped, so a later run binds
  the same path.
- \[[#21](https://github.com/lingcage/lingcage/pull/21)\] Fix context id taken outside the vsock
  range: a guest given an id under 3 or from `u32::MAX` up is refused with `Error::ContextId`.
- \[[#24](https://github.com/lingcage/lingcage/pull/24)\] Fix vCPU blocked on stdout: console output
  goes through `Output`, so a vCPU no longer waits on an unread stdout, and output to a closed
  stdout is dropped while the guest runs on.
- \[[#24](https://github.com/lingcage/lingcage/pull/24)\] Fix diagnostics blocking on a full stderr:
  the exit path, device, console-log and CLI holding threads log under `no_wait`, dropping lines a
  full sink cannot take at once instead of stalling `--timeout`.
- \[[#46](https://github.com/lingcage/lingcage/pull/46)\] Retry VFIO MSI and MSI-X setup with fewer
  vectors when the host cannot allocate the requested count, instead of leaving the function with no
  vectors enabled.
- \[[#47](https://github.com/lingcage/lingcage/pull/47)\] Count only MMIO virtio devices against
  `VIRTIO_DEVICES`, so devices on the PCI bus no longer count against it.
- \[[#50](https://github.com/lingcage/lingcage/pull/50)\] Fix block requests split across
  descriptors: header, data and status are read and written across the chain, and a short read
  reports only the bytes actually written.
- \[[#51](https://github.com/lingcage/lingcage/pull/51)\] Fix MMIO shared memory region registers
  reading zero: an absent region reports all ones, so Linux mounts a virtio-fs share on the MMIO
  transport.
