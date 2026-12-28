<div align="center">
    <img src="../../assets/logo.svg" alt="LingCage" width="120">
    <h1>lingcore</h1>
    <p><strong>Building blocks for agentic-workload VMMs.</strong></p>
    <p>
        <a href="https://crates.io/crates/lingcore"><img src="https://img.shields.io/crates/v/lingcore?style=for-the-badge&logo=rust&logoColor=white" alt="crates.io"></a>
        <a href="https://docs.rs/lingcore"><img src="https://img.shields.io/docsrs/lingcore?style=for-the-badge&logo=docs.rs&logoColor=white" alt="docs.rs"></a>
        <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=for-the-badge" alt="Apache 2.0 License"></a>
    </p>
</div>

## Overview

`lingcore` is a library of VMM primitives for agentic workloads, many short-lived guests cloned from
a template to run untrusted code. It is a library instead of a VMM, and each component is gated
behind a Cargo feature. A `lingcore` binary, built with the `cli` feature, boots a guest from the
command line. API documentation is on [docs.rs](https://docs.rs/lingcore).

- Hypervisor traits with KVM backend (`hv`, `kvm`).
- Guest memory, held as vm-memory regions (`mem`).
- Direct kernel boot, a bzImage with ACPI tables on x86_64, an Image with device tree on aarch64 and
  riscv64 (`boot`, `acpi`, `fdt`).
- Firmware boot on x86_64, an ELF entered by the PVH protocol, with a CMOS clock, an ACPI PM timer
  and a PCI bus the virtio devices go on (`boot`, `devices`, `virtio`).
- Host PCI functions handed to an x86_64 guest booted through firmware, over VFIO (`vfio`).
- Hyper-V interface offered to an x86_64 guest, with a synthetic interrupt controller on each vCPU
  (`machine`).
- Minimal device model, serial port and virtio block, filesystem, console, network and vsock devices
  (`devices`, `virtio`, `netstack`).
- Metadata service answering a document of the caller behind the network device (`mmds`).
- Per-thread seccomp filters confining the threads which serve the guest (`seccomp`).
- `Machine`, which assembles them into one guest, started, paused, captured and cloned (`machine`).

`default` only enables `hv`, the trait layer. `machine` pulls in rest of the library and `kvm` is
the only backend for now.

## Requirements

- aarch64, x86_64 or riscv64 Linux with KVM enabled, and read/write access to `/dev/kvm`. aarch64
  host needs GICv3, since interrupt controller of a guest is in-kernel distributor and
  redistributors. riscv64 host needs AIA, since controller there is in-kernel APLIC and IMSICs.
- Rust toolchain pinned by
  [rust-toolchain.toml](https://github.com/lingcage/lingcage/blob/main/rust-toolchain.toml) of the
  repository.

## Usage

### Using lingcore

Add `lingcore` to your host program with `machine` and `kvm` features enabled:

```toml
[dependencies]
lingcore = { version = "0.3", features = ["machine", "kvm"] }
```

Following program boots the guest, captures it after it is paused, and starts a clone from the
capture:

```rust
use lingcore::console::Output;
use lingcore::hv::backend::kvm::hypervisor::KvmHv;
use lingcore::machine::snapshot::Snapshot;
use lingcore::machine::{Config, Machine, Payload};
use lingcore::seccomp::Refusal;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let hv = KvmHv::new()?;

    // Need to supply a working kernel `image`.
    let config = Config {
        payload: Payload::Kernel {
            image: "/path/to/kernel".into(),
            initrd: Some("rootfs.cpio".into()),
            cmdline: "console=ttyS0".into(),
        },
        memory: 512 << 20,
        vcpus: 2,
        confine: Some(Refusal::Trap),
        ..Default::default()
    };

    // `Output` writes serial output on its own thread, so a vCPU does not
    // wait on a full pipe; `console()` takes input for the guest once up.
    // A host running many VMs passes a wake callback which releases a blocked
    // sink, so dropping a VM reclaims the writer thread and its descriptor.
    // Here closing the read end of the console socket pair wakes the writer.
    let (console_reader, console_writer) = std::os::unix::net::UnixStream::pair()?;
    let output = Output::new_with_wake(console_writer, move || drop(console_reader))?;
    let mut machine = Machine::new(&hv, &config, output.backlog())?;
    machine.start()?;

    // A paused guest is captured in two parts: the registers, interrupt
    // controller, clock and device state as JSON, and the RAM as raw bytes.
    machine.pause()?;
    let snapshot = machine.capture()?;
    machine.write_memory(&mut std::fs::File::create("guest.mem")?)?;
    snapshot.write_to(&mut std::fs::File::create("guest.json")?)?;
    machine.stop()?;
    machine.wait()?;

    // A clone maps the RAM file copy-on-write and continues from the capture.
    let snapshot = Snapshot::read_from(&mut std::fs::File::open("guest.json")?)?;
    let template = std::fs::File::open("guest.mem")?;
    let mut clone = Machine::cloned(&hv, &config, output.backlog(), &template)?;
    clone.restore(&snapshot)?;
    clone.start()?;
    clone.wait()?;
    Ok(())
}
```

A clone places optional devices from the `Config` given to `Machine::cloned`, so it takes the same
`Config::rtc`, `Config::pm_timer`, `Config::pci` and `payload` as the captured guest.

`Config::disks` attaches files as virtio-blk devices, `/dev/vda` onwards in the guest.
`Config::shares` serves directories of the host over virtio-fs, each under a tag the guest mounts
by. `Config::ports` names ports of a virtio console, each with the socket of its host end.
`Config::channel` adds vsock device and `Config::network` adds virtio-net device.

Only RAM of a clone is copy-on-write. A restored guest takes its filesystem state from captured RAM,
so it needs the disk as capture left it. Copy the disk while the guest is paused, keep that copy
untouched, and give each clone its own copy. Two clones over one disk corrupt the filesystem between
them, and neither reports an error.

`Machine` goes through `Created`, `Running`, `Paused` and `Shutdown` states:

- `start` runs each vCPU on its own thread.
- `pause` parks them, `resume` continues them.
- `stop` kicks vCPUs out of the guest. `stop_handle` gives that kick to a thread which does not own
  the machine.
- `wait` joins the threads and returns exit reason of the first vCPU thread joined.

### Booting a guest with the lingcore binary

`lingcore` binary boots a plain guest from a kernel image with its serial console on the terminal.
It is built with the `cli` feature:

```console
cargo build --release -p lingcore --features cli --bin lingcore
```

`lingcore` boots the kernel, guest output goes to stdout and keys typed on the terminal go to the
guest. Terminal is put into raw mode, so `Ctrl-C` goes to the guest and `Ctrl-]` ends it instead.
When stdin is not a terminal, it is forwarded to the guest until EOF:

```console
$ lingcore --kernel bzImage --initrd initramfs.cpio.gz --vcpus 2 --memory 1G
```

With `--firmware` the guest boots an ELF firmware by the PVH protocol in place of a kernel. It takes
a firmware with a PVH entry note, such as EDK II's `CLOUDHV.fd`; raw flash images without a PVH
entry are refused. A guest booted this way has the CMOS clock, the PM timer and the PCI bus unless
`--rtc=off`, `--pm-timer=off` or `--pci=off` turns one off, and its virtio devices default to the
bus. `CLOUDHV.fd` only drives virtio devices on PCI, so a boot disk must stay on the bus rather than
using `,transport=mmio`:

```console
$ lingcore --firmware CLOUDHV.fd --disk disk.raw --vcpus 2 --memory 2G
```

Restoring a snapshot with `--restore` takes the same optional device flags as the captured guest, so
a guest captured with the CMOS clock, the PM timer or the PCI bus is restored with `--rtc=on`,
`--pm-timer=on`, `--pci=on` or `--firmware`.

With `--device` a host PCI function bound to vfio-pci goes on the PCI bus of such a guest, named by
its sysfs path. The function keeps writing guest RAM while the guest is paused, and a guest with one
is not captured. `--max-phys-bits` narrows the physical address width of the guest, and with it the
64-bit window their BARs go in:

```console
$ lingcore --firmware CLOUDHV.fd --disk disk.raw --vcpus 4 --memory 8G \
    --device /sys/bus/pci/devices/0000:01:00.0 --max-phys-bits 40
```

`--hyperv` offers the guest a subset of the Hyper-V interface the host supports in place of the one
of KVM: MSRs KVM serves itself and a synthetic interrupt controller on each vCPU, without
hypercalls. A Linux guest given `--hyperv` loses KVM paravirtual features such as `kvm-clock`. A
capture of such a guest restores only onto a guest with it.

A guest asking for a reboot is assembled again in the same process over the same disks, and console
input follows the new boot. A capture from `--restore` is spent once restored, so rebooting a
restored guest needs `--kernel` or `--firmware`; without either, `lingcore` exits with code 3.

`lingcore --help` lists the flags and exit codes.

## License

Apache-2.0, see [LICENSE](https://github.com/lingcage/lingcage/blob/main/LICENSE) in the repository.
