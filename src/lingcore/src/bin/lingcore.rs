// SPDX-FileCopyrightText: 2026 LingCage <opensource@lingcage.com>
//
// SPDX-License-Identifier: Apache-2.0

//! `lingcore` binary boots a plain guest from a kernel image, with its
//! serial console attached to the terminal. `lingcore --help` prints the
//! flags.

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )
))]
mod imp {
    use std::fs::File;
    use std::io::{self, BufReader};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::time::{Duration, Instant};

    use lingcore::console::{Backlog, Output};
    use lingcore::devices::Receive;
    use lingcore::devices::virtio::console::Reach;
    use lingcore::devices::virtio::net::stack::StackConfig;
    use lingcore::hv::Interest;
    use lingcore::hv::backend::kvm::hypervisor::KvmHv;
    use lingcore::hv::os::linux::waiting::Waiting;
    use lingcore::hv::vcpu::VmExit;
    use lingcore::logging::{Logger, level_of, no_wait, write_stderr};
    use lingcore::machine::snapshot::Snapshot;
    use lingcore::machine::{
        Channel, Config, Disk, Link, Machine, MetadataConfig, Network, Payload, Ports, Rate, Share,
        Switch, Transport, control,
    };
    use lingcore::seccomp::Refusal;
    use log::info;

    /// Byte typed on the terminal to end the guest, `Ctrl-]`.
    const ESCAPE: u8 = 0x1d;

    /// Exit code for a usage error.
    const EXIT_USAGE: i32 = 1;
    /// Exit code for a failure on host side.
    const EXIT_FAILURE: i32 = 2;
    /// Exit code for a reboot asked by a guest restored with no kernel or
    /// firmware named, so it can not be booted again.
    const EXIT_REBOOT: i32 = 3;
    /// Exit code if `--timeout` elapsed before guest powered off, same as
    /// `timeout(1)`.
    const EXIT_TIMEOUT: i32 = 124;

    /// Token of `Machine::wake_fd` in the wait of the holding thread.
    const WAKE: u64 = 0;

    /// Token of `Orders::descriptor` in that wait.
    const ORDERS: u64 = 1;

    /// Token of the signal pipe in that wait.
    const SIGNALS: u64 = 2;

    /// Token of stdin in that wait.
    const INPUT: u64 = 3;

    /// Time the holding thread waits before it offers console input again,
    /// once the console queue is full or a vCPU holds the console.
    const INPUT_RETRY: Duration = Duration::from_millis(5);

    /// Errors thrown by the command line.
    #[derive(Debug, thiserror::Error)]
    enum CliError {
        /// Failed to parse command line, with the usage text attached.
        #[error("{what}")]
        Usage {
            /// Message describing the parse failure.
            what: String,
            /// Usage text, the synopsis generated from the flag table.
            usage: String,
        },
        /// Error from the machine layer of lingcore.
        #[error(transparent)]
        Machine(#[from] lingcore::machine::Error),
        /// Failed to perform host IO operation.
        #[error(transparent)]
        Io(#[from] io::Error),
    }

    impl CliError {
        /// Returns exit code of the error, 1 for usage error and 2 for the
        /// rest.
        fn code(&self) -> i32 {
            match self {
                CliError::Usage { .. } => EXIT_USAGE,
                _ => EXIT_FAILURE,
            }
        }
    }

    /// Result alias used by the command line.
    type Result<T> = std::result::Result<T, CliError>;

    /// A flag of the command line, with its name, value placeholder and
    /// help text.
    struct Flag {
        /// Flag name without leading dashes.
        name: &'static str,
        /// Placeholder of the value shown in help, e.g. `K`.
        value: &'static str,
        /// Set to true if the flag is required.
        required: bool,
        /// Help text of the flag, one line.
        help: &'static str,
    }

    /// One-line description of the binary, shown in help.
    const ABOUT: &str = "boot a guest and attach its serial console to the terminal";

    /// Table of flags, parsing and help are generated from it.
    const FLAGS: &[Flag] = &[
        Flag {
            name: "kernel",
            value: "K",
            required: false,
            help: "kernel image path, bzImage on x86_64 or Image on aarch64 and riscv64, not \
                   needed with --restore",
        },
        Flag {
            name: "firmware",
            value: "F",
            required: false,
            help: "firmware image booted in place of a kernel, an ELF entered by the PVH \
                   protocol, x86_64 only",
        },
        Flag {
            name: "hyperv",
            value: "",
            required: false,
            help: "offer the Hyper-V interface to the guest, with the synthetic interrupt \
                   controller of each vCPU, x86_64 only",
        },
        Flag {
            name: "device",
            value: "PATH",
            required: false,
            help: "host PCI function bound to vfio-pci, by its sysfs path such as \
                   /sys/bus/pci/devices/0000:01:00.0, given once per function, needs --firmware, \
                   and a guest with one is not captured",
        },
        Flag {
            name: "rtc",
            value: "on|off|auto",
            required: false,
            help: "CMOS clock at port 0x70, x86_64 only, auto places it for a firmware",
        },
        Flag {
            name: "pm-timer",
            value: "on|off|auto",
            required: false,
            help: "ACPI PM timer at port 0x608, x86_64 only, auto places it for a firmware",
        },
        Flag {
            name: "pci",
            value: "on|off|auto",
            required: false,
            help: "PCI bus the virtio devices go on, x86_64 only, auto places it for a firmware",
        },
        Flag {
            name: "max-phys-bits",
            value: "BITS",
            required: false,
            help: "physical address width of an x86_64 guest, 32 to 52, at most the width of the \
                   host",
        },
        Flag {
            name: "initrd",
            value: "I",
            required: false,
            help: "initramfs path, cpio archive",
        },
        Flag {
            name: "cmdline",
            value: "C",
            required: false,
            help: "kernel command line (default console=ttyS0)",
        },
        Flag {
            name: "memory",
            value: "SIZE",
            required: false,
            help: "guest RAM in MiB or with K/M/G suffix (default 512M)",
        },
        Flag {
            name: "vcpus",
            value: "N",
            required: false,
            help: "number of vCPUs (default 1)",
        },
        Flag {
            name: "disk",
            value: "FILE[,ro][,bytes=N][,ops=N][,transport=T]",
            required: false,
            help: "file attached as a virtio-blk disk, /dev/vda in the guest, given once per \
                   disk, `,ro` refuses writes, `,bytes=N` and `,ops=N` limit bytes and requests \
                   per second, `,transport=mmio`, `pci` or `auto` places it, a boot disk of \
                   `--firmware` must not be `mmio`, a comma in FILE is written `,,`",
        },
        Flag {
            name: "network",
            value: "LINK",
            required: false,
            help: "guest network, user for the stack in this process, unix:PATH for a host socket \
                   carrying Ethernet frames, or tap:NAME for a tap of the host",
        },
        Flag {
            name: "mac",
            value: "ADDR",
            required: false,
            help: "MAC address of the virtio-net device, aa:bb:cc:dd:ee:ff",
        },
        Flag {
            name: "pcap",
            value: "FILE",
            required: false,
            help: "write frames of the network link to FILE in pcap format, needs --network",
        },
        Flag {
            name: "metadata",
            value: "ADDR=FILE",
            required: false,
            help: "serve the JSON document in FILE as metadata of the guest at ADDR, needs \
                   --network",
        },
        Flag {
            name: "share",
            value: "TAG=DIR[:ro]",
            required: false,
            help: "directory of the host the guest mounts with `mount -t virtiofs TAG`, given \
                   once per share, `:ro` refuses changes",
        },
        Flag {
            name: "port",
            value: "NAME=PATH",
            required: false,
            help: "named port of a virtio console, its host end accepted on the socket at PATH or \
                   dialled with dial:PATH, given once per port",
        },
        Flag {
            name: "channel",
            value: "CID[=PREFIX]",
            required: false,
            help: "give the guest a vsock channel under context id CID, reached over the sockets \
                   named by --vsock, or with PREFIX over the socket PREFIX, taking `CONNECT \
                   <port>` from the host, and PREFIX_<port>, dialled for the guest",
        },
        Flag {
            name: "vsock",
            value: "PORT=PATH",
            required: false,
            help: "port of the vsock channel, its host end accepted on the socket at PATH or \
                   dialled with dial:PATH, given once per port, needs --channel without PREFIX",
        },
        Flag {
            name: "control",
            value: "PATH",
            required: false,
            help: "take orders on the Unix socket at PATH while the guest runs, one JSON object \
                   per line",
        },
        Flag {
            name: "restore",
            value: "DIR",
            required: false,
            help: "lay a guest written by a snapshot order over this one before starting it",
        },
        Flag {
            name: "seccomp",
            value: "MODE",
            required: false,
            help: "syscall allowlist of guest threads, trap, errno or none (default trap)",
        },
        Flag {
            name: "timeout",
            value: "SECS",
            required: false,
            help: "stop the guest after SECS seconds and exit with 124",
        },
        Flag {
            name: "log-file",
            value: "FILE",
            required: false,
            help: "write log lines to FILE instead of stderr",
        },
        Flag {
            name: "balloon",
            value: "",
            required: false,
            help: "give the guest a balloon device, host reuses pages reported free by the guest",
        },
        Flag {
            name: "verbose",
            value: "",
            required: false,
            help: "log more, -v for info, -vv for debug, -vvv for trace",
        },
    ];

    /// Flags parsed from the command line.
    #[derive(Debug, Default)]
    struct Parsed {
        /// Flag values by name, last one is used if a flag repeats.
        values: Vec<(&'static str, String)>,
        /// Times `-v` or `--verbose` was given.
        verbose: u8,
    }

    impl Parsed {
        /// Returns the last value given for flag `name`.
        fn value(&self, name: &str) -> Option<&str> {
            self.values
                .iter()
                .rev()
                .find(|(flag, _)| *flag == name)
                .map(|(_, value)| value.as_str())
        }

        /// Returns the values given for flag `name`, in the order given.
        fn each(&self, name: &str) -> Vec<&str> {
            self.values
                .iter()
                .filter(|(flag, _)| *flag == name)
                .map(|(_, value)| value.as_str())
                .collect()
        }
    }

    /// Build a usage error with the synopsis attached.
    fn usage_err(what: String) -> CliError {
        CliError::Usage {
            what,
            usage: format!("usage: {}\n", synopsis()),
        }
    }

    /// Returns one-line usage generated from the flag table.
    fn synopsis() -> String {
        let mut out = String::from("lingcore");
        for flag in FLAGS {
            if flag.required {
                out.push_str(&format!(" --{} {}", flag.name, flag.value));
            } else if flag.value.is_empty() {
                out.push_str(&format!(" [--{}]", flag.name));
            } else {
                out.push_str(&format!(" [--{} {}]", flag.name, flag.value));
            }
        }
        out
    }

    /// Returns help text generated from the flag table.
    fn cli_help() -> String {
        let mut out = format!("usage: {}\n\n{ABOUT}\n\nflags:\n", synopsis());
        for flag in FLAGS {
            let name = format!("--{} {}", flag.name, flag.value);
            out.push_str(&format!("  {name:<18} {}\n", flag.help));
        }
        out.push_str(
            "\nlingcore --version prints the version.\n\nexit codes:\n  0    guest powered off, \
             or was ended from the terminal with Ctrl-]\n  1    usage error\n  2    failure on \
             host side\n  3    guest asked for a reboot with no kernel or firmware to boot it \
             again\n  124  --timeout elapsed\n  128+N ended by signal N\n",
        );
        out
    }

    /// Parse `args` against the flag table.
    fn parse(args: &[String]) -> Result<Parsed> {
        let mut parsed = Parsed::default();
        let mut at = 0;
        while at < args.len() {
            let arg = &args[at];
            at += 1;
            // `-v` counts once, `-vv` twice, same as `--verbose` repeated.
            if let Some(more) = arg.strip_prefix("-v")
                && more.chars().all(|c| c == 'v')
            {
                parsed.verbose = parsed.verbose.saturating_add(1 + more.len() as u8);
                continue;
            }
            let Some(name) = arg.strip_prefix("--") else {
                return Err(usage_err(format!("unexpected argument {arg}")));
            };
            let (name, inline) = match name.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (name, None),
            };
            let Some(flag) = FLAGS.iter().find(|flag| flag.name == name) else {
                return Err(usage_err(format!("unknown flag --{name}")));
            };
            if flag.value.is_empty() {
                if inline.is_some() {
                    return Err(usage_err(format!("flag --{name} takes no value")));
                }
                if flag.name == "verbose" {
                    parsed.verbose = parsed.verbose.saturating_add(1);
                } else {
                    parsed.values.push((flag.name, String::new()));
                }
                continue;
            }
            let value = match inline {
                Some(value) => value.to_string(),
                None => {
                    let Some(value) = args.get(at) else {
                        return Err(usage_err(format!("flag --{name} needs a value")));
                    };
                    at += 1;
                    value.clone()
                }
            };
            parsed.values.push((flag.name, value));
        }
        for flag in FLAGS {
            if flag.required && parsed.value(flag.name).is_none() {
                return Err(usage_err(format!("flag --{} is required", flag.name)));
            }
        }
        Ok(parsed)
    }

    /// Parse the command line and boot, unless help or version is asked.
    fn cli(args: &[String]) -> Result<i32> {
        if args.is_empty() || args.iter().any(|arg| arg == "--help" || arg == "-h") {
            print!("{}", cli_help());
            return Ok(0);
        }
        if args.iter().any(|arg| arg == "--version" || arg == "-V") {
            println!("lingcore {}", lingcore::VERSION);
            return Ok(0);
        }
        let parsed = parse(args)?;
        boot(&parsed)
    }

    /// Parse, boot and report errors, returns the process exit code.
    pub(crate) fn run(args: &[String]) -> i32 {
        let outcome = cli(args);
        // Guest threads have ended, or none started, so exit lines do not
        // wait on an unread stderr.
        let _exit = no_wait();
        match outcome {
            Ok(code) => code,
            Err(error) => {
                report(&error);
                error.code()
            }
        }
    }

    /// Print the error and its chain of causes. Usage error is followed by
    /// the usage text.
    fn report(error: &CliError) {
        write_stderr(&format!("lingcore: {error}\n"));
        if let CliError::Usage { usage, .. } = error {
            write_stderr(usage);
            return;
        }
        let mut cause = std::error::Error::source(error);
        while let Some(source) = cause {
            write_stderr(&format!("  caused by: {source}\n"));
            cause = source.source();
        }
    }

    /// Parse `text` as digits with an optional scaling suffix.
    fn parse_scaled(text: &str, suffixes: &[(char, u64)], bare: u64) -> Option<u64> {
        let (digits, scale) = match text.chars().last() {
            Some(last) if last.is_ascii_alphabetic() => {
                let scale = suffixes
                    .iter()
                    .find(|(suffix, _)| *suffix == last.to_ascii_lowercase())
                    .map(|(_, scale)| *scale)?;
                (&text[..text.len() - 1], scale)
            }
            _ => (text, bare),
        };
        let count: u64 = digits.parse().ok()?;
        count.checked_mul(scale)
    }

    /// Parse guest RAM size, bare number is MiB and K/M/G are suffixes.
    fn parse_memory(text: &str) -> std::result::Result<u64, String> {
        match parse_scaled(
            text,
            &[('k', 1 << 10), ('m', 1 << 20), ('g', 1 << 30)],
            1 << 20,
        ) {
            Some(bytes) if bytes > 0 => Ok(bytes),
            _ => Err(format!(
                "invalid memory size {text}, use MiB or a K/M/G suffix"
            )),
        }
    }

    /// Parse a MAC address written as six hex bytes with colons.
    fn parse_mac(text: &str) -> std::result::Result<[u8; 6], String> {
        let mut mac = [0u8; 6];
        let parts: Vec<&str> = text.split(':').collect();
        if parts.len() != 6 {
            return Err(format!("invalid MAC address {text}, use aa:bb:cc:dd:ee:ff"));
        }
        for (slot, part) in mac.iter_mut().zip(parts) {
            *slot = u8::from_str_radix(part, 16)
                .map_err(|_| format!("invalid MAC address {text}, use aa:bb:cc:dd:ee:ff"))?;
        }
        Ok(mac)
    }

    /// Parse `--network`, `user` for the stack in this process,
    /// `unix:PATH` for a host socket and `tap:NAME` for a tap of the host.
    fn parse_link(text: &str) -> std::result::Result<Link, String> {
        if text == "user" {
            return Ok(Link::User(StackConfig::default()));
        }
        if let Some(name) = text.strip_prefix("tap:")
            && !name.is_empty()
        {
            return Ok(Link::Tap(name.to_string()));
        }
        match text.strip_prefix("unix:") {
            Some(path) if !path.is_empty() => Ok(Link::Socket(PathBuf::from(path))),
            _ => Err(format!(
                "invalid network {text}, use user, unix:PATH or tap:NAME"
            )),
        }
    }

    /// Parse `--metadata`, `ADDR=FILE`, and read the document. File not
    /// opening on a JSON object is refused, since the guest agent parses one.
    fn parse_metadata(text: &str) -> std::result::Result<MetadataConfig, String> {
        let Some((ip, file)) = text.split_once('=') else {
            return Err(format!("invalid metadata {text}, use ADDR=FILE"));
        };
        let ip = ip
            .parse()
            .map_err(|_| format!("invalid metadata address {ip}"))?;
        let document = std::fs::read(file)
            .map_err(|err| format!("invalid metadata document {file}: {err}"))?;
        let opens = document.iter().find(|byte| !byte.is_ascii_whitespace());
        if opens != Some(&b'{') {
            return Err(format!(
                "invalid metadata document {file}: not a JSON object"
            ));
        }
        Ok(MetadataConfig { ip, document })
    }

    /// Split the value of a flag at commas. `,,` is one comma inside a field.
    fn fields(text: &str) -> Vec<String> {
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c != ',' {
                field.push(c);
            } else if chars.peek() == Some(&',') {
                chars.next();
                field.push(',');
            } else {
                fields.push(std::mem::take(&mut field));
            }
        }
        fields.push(field);
        fields
    }

    /// Parse `--disk`, `FILE[,ro][,bytes=N][,ops=N][,transport=T]`. An
    /// unreadable file is reported by the open.
    fn parse_disk(text: &str) -> std::result::Result<Disk, String> {
        let shape = || {
            format!(
                "invalid disk {text}, use FILE[,ro][,bytes=N][,ops=N][,transport=mmio|pci|auto]"
            )
        };
        let parts = fields(text);
        let at = parts[0].as_str();
        if at.is_empty() {
            return Err(shape());
        }
        let mut disk = Disk::writable(at);
        let mut rate = Rate::default();
        for part in &parts[1..] {
            match part.split_once('=') {
                None if part == "ro" => disk.writable = false,
                Some(("bytes", count)) => rate.bytes = parse_count(count).ok_or_else(shape)?,
                Some(("ops", count)) => rate.requests = parse_count(count).ok_or_else(shape)?,
                Some(("transport", "mmio")) => disk.transport = Transport::Mmio,
                Some(("transport", "pci")) => disk.transport = Transport::Pci,
                Some(("transport", "auto")) => disk.transport = Transport::Auto,
                _ => return Err(shape()),
            }
        }
        if rate != Rate::default() {
            disk = disk.at_rate(rate);
        }
        Ok(disk)
    }

    /// Parse the value of flag `name` switching a fixed device, `on`, `off`
    /// or `auto`. No value is `auto`.
    fn parse_switch(name: &str, text: Option<&str>) -> std::result::Result<Switch, String> {
        match text {
            None | Some("auto") => Ok(Switch::Auto),
            Some("on") => Ok(Switch::On),
            Some("off") => Ok(Switch::Off),
            Some(text) => Err(format!("invalid --{name} {text}, use on, off or auto")),
        }
    }

    /// Parse a count above zero. A K, M or G suffix is taken.
    fn parse_count(text: &str) -> Option<u64> {
        parse_scaled(text, &[('k', 1 << 10), ('m', 1 << 20), ('g', 1 << 30)], 1).filter(|n| *n > 0)
    }

    /// Parse `--share`, `TAG=DIR` or `TAG=DIR:ro`.
    fn parse_share(text: &str) -> std::result::Result<Share, String> {
        let Some((tag, rest)) = text.split_once('=') else {
            return Err(format!("invalid share {text}, use TAG=DIR or TAG=DIR:ro"));
        };
        if tag.is_empty() {
            return Err(format!("invalid share {text}, tag is empty"));
        }
        let (at, writable) = match rest.strip_suffix(":ro") {
            Some(at) => (at, false),
            None => (rest, true),
        };
        if at.is_empty() {
            return Err(format!("invalid share {text}, directory is empty"));
        }
        Ok(Share {
            tag: tag.to_string(),
            at: PathBuf::from(at),
            writable,
            transport: Transport::Auto,
        })
    }

    /// Parse `--channel`, `CID` or `CID=PREFIX`.
    fn parse_channel(text: &str) -> std::result::Result<(u64, Option<PathBuf>), String> {
        let (cid, prefix) = match text.split_once('=') {
            Some((cid, prefix)) => (cid, Some(prefix)),
            None => (text, None),
        };
        let cid = cid
            .parse()
            .map_err(|_| format!("invalid context id {cid}, use a number"))?;
        match prefix {
            // Blank prefix would bind sockets named by blanks.
            Some(prefix) if prefix.trim().is_empty() => {
                Err(format!("invalid channel {text}, prefix is empty"))
            }
            Some(prefix) => Ok((cid, Some(PathBuf::from(prefix)))),
            None => Ok((cid, None)),
        }
    }

    /// Parse `--seccomp` mode, `None` means no allowlist.
    fn parse_seccomp(text: &str) -> std::result::Result<Option<Refusal>, String> {
        match text {
            "trap" => Ok(Some(Refusal::Trap)),
            "errno" => Ok(Some(Refusal::Errno)),
            "none" => Ok(None),
            other => Err(format!(
                "unknown seccomp mode {other}, use trap, errno or none"
            )),
        }
    }

    /// Build guest `Config` from the parsed flags.
    fn config_of(parsed: &Parsed) -> Result<Config> {
        // A clone reads its kernel out of the RAM image, so only a boot
        // needs the file.
        let kernel = parsed.value("kernel").unwrap_or_default();
        let firmware = parsed.value("firmware").map(PathBuf::from);
        if kernel.is_empty() && firmware.is_none() && parsed.value("restore").is_none() {
            return Err(usage_err(
                "--kernel or --firmware is needed unless --restore is given".to_string(),
            ));
        }
        // Firmware boots without the kernel, initramfs or command line.
        if firmware.is_some()
            && (!kernel.is_empty()
                || parsed.value("initrd").is_some()
                || parsed.value("cmdline").is_some())
        {
            return Err(usage_err(
                "--firmware takes no --kernel, --initrd or --cmdline".to_string(),
            ));
        }
        let mut shares = Vec::new();
        for text in parsed.each("share") {
            shares.push(parse_share(text).map_err(usage_err)?);
        }
        let mut ports = Vec::new();
        for text in parsed.each("port") {
            let Some((name, at)) = text.split_once('=') else {
                return Err(usage_err(format!("invalid port {text}, use NAME=PATH")));
            };
            // `dial:` names a socket already waited on, the bare form
            // waits for the host end instead.
            let (at, reach) = match at.strip_prefix("dial:") {
                Some(at) => (at, Reach::Dial),
                None => (at, Reach::Listen),
            };
            if name.is_empty() || at.is_empty() {
                return Err(usage_err(format!("invalid port {text}, use NAME=PATH")));
            }
            ports.push((name.to_string(), PathBuf::from(at), reach));
        }
        let mut vsock = Vec::new();
        for text in parsed.each("vsock") {
            let Some((port, at)) = text.split_once('=') else {
                return Err(usage_err(format!(
                    "invalid vsock port {text}, use PORT=PATH"
                )));
            };
            // `dial:` names a socket already waited on, the bare form
            // waits for the host end instead.
            let (at, reach) = match at.strip_prefix("dial:") {
                Some(at) => (at, Reach::Dial),
                None => (at, Reach::Listen),
            };
            let port: u32 = port
                .parse()
                .map_err(|_| usage_err(format!("invalid vsock port {port}, use a number")))?;
            if at.is_empty() {
                return Err(usage_err(format!(
                    "invalid vsock port {text}, use PORT=PATH"
                )));
            }
            vsock.push((port, PathBuf::from(at), reach));
        }
        let channel = match parsed.value("channel") {
            Some(text) => {
                let (cid, prefix) = parse_channel(text).map_err(usage_err)?;
                // Ports are served over the prefix or over sockets of
                // `--vsock`, one of the two.
                let ports = match (prefix, vsock.is_empty()) {
                    (Some(at), true) => Ports::Prefix(at),
                    (None, false) => Ports::Named(vsock),
                    (Some(_), false) => {
                        return Err(usage_err(
                            "--vsock needs --channel without a prefix".to_string(),
                        ));
                    }
                    (None, true) => {
                        return Err(usage_err("--channel needs a prefix or --vsock".to_string()));
                    }
                };
                Some(Channel {
                    cid,
                    ports,
                    transport: Transport::Auto,
                })
            }
            None if vsock.is_empty() => None,
            None => return Err(usage_err("--vsock needs --channel".to_string())),
        };
        let mut config = Config {
            payload: match firmware {
                Some(image) => Payload::Firmware { image },
                None => Payload::Kernel {
                    image: PathBuf::from(kernel),
                    initrd: parsed.value("initrd").map(PathBuf::from),
                    cmdline: parsed
                        .value("cmdline")
                        .unwrap_or("console=ttyS0")
                        .to_string(),
                },
            },
            balloon: parsed.value("balloon").is_some(),
            hyperv: parsed.value("hyperv").is_some(),
            vfio: parsed
                .each("device")
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            channel,
            memory: 512 << 20,
            disks: parsed
                .each("disk")
                .into_iter()
                .map(|text| parse_disk(text).map_err(usage_err))
                .collect::<Result<Vec<_>>>()?,
            shares,
            ports,
            confine: Some(Refusal::Trap),
            rtc: parse_switch("rtc", parsed.value("rtc")).map_err(usage_err)?,
            pm_timer: parse_switch("pm-timer", parsed.value("pm-timer")).map_err(usage_err)?,
            pci: parse_switch("pci", parsed.value("pci")).map_err(usage_err)?,
            ..Default::default()
        };
        if let Some(memory) = parsed.value("memory") {
            config.memory = parse_memory(memory).map_err(usage_err)?;
        }
        if let Some(bits) = parsed.value("max-phys-bits") {
            config.max_phys_bits = match bits.parse::<u8>() {
                Ok(bits) if (32..=52).contains(&bits) => Some(bits),
                _ => return Err(usage_err(format!("invalid --max-phys-bits {bits}"))),
            };
        }
        if let Some(vcpus) = parsed.value("vcpus") {
            config.vcpus = match vcpus.parse::<u16>() {
                Ok(count) if count > 0 => count,
                _ => return Err(usage_err(format!("invalid vCPU count {vcpus}"))),
            };
        }
        if let Some(link) = parsed.value("network") {
            let mac = parsed
                .value("mac")
                .map(parse_mac)
                .transpose()
                .map_err(usage_err)?;
            let link = parse_link(link).map_err(usage_err)?;
            let metadata = parsed
                .value("metadata")
                .map(parse_metadata)
                .transpose()
                .map_err(usage_err)?;
            config.network = Some(Network {
                link,
                mac,
                pcap: parsed.value("pcap").map(PathBuf::from),
                metadata,
                transport: Transport::Auto,
            });
        } else if parsed.value("mac").is_some()
            || parsed.value("pcap").is_some()
            || parsed.value("metadata").is_some()
        {
            return Err(usage_err(
                "--mac, --pcap and --metadata need --network".to_string(),
            ));
        }
        if let Some(mode) = parsed.value("seccomp") {
            config.confine = parse_seccomp(mode).map_err(usage_err)?;
        }
        Ok(config)
    }

    /// Parse `--timeout`, `None` if not given.
    fn timeout_of(parsed: &Parsed) -> Result<Option<Duration>> {
        match parsed.value("timeout") {
            None => Ok(None),
            Some(text) => match text.parse::<u64>() {
                Ok(secs) => Ok(Some(Duration::from_secs(secs))),
                Err(_) => Err(usage_err(format!(
                    "invalid timeout {text}, use bare seconds"
                ))),
            },
        }
    }

    /// Install the logger, writing to `--log-file` or stderr at level `-v`
    /// asks for. File is opened here, before any allowlist goes on.
    fn log_to(parsed: &Parsed) -> Result<()> {
        let file = parsed.value("log-file").map(File::create).transpose()?;
        Logger::new("lingcore", level_of(parsed.verbose), file)
            .install()
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok(())
    }

    /// Terminal settings of stdin saved before raw mode, restored on drop.
    /// Holds `None` if stdin is not a terminal.
    struct Terminal(Option<libc::termios>);

    impl Terminal {
        /// Put stdin into raw mode if it is a terminal, so that each key
        /// reaches the guest as typed and `Ctrl-C` is not a signal here.
        fn raw() -> io::Result<Terminal> {
            let fd = io::stdin().as_raw_fd();
            // SAFETY: `isatty` takes a descriptor and touches no memory.
            if unsafe { libc::isatty(fd) } == 0 {
                return Ok(Terminal(None));
            }
            // SAFETY: a zeroed termios is filled by `tcgetattr` before use.
            let mut saved: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: `saved` is a valid termios to fill.
            if unsafe { libc::tcgetattr(fd, &mut saved) } == -1 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = saved;
            // SAFETY: `raw` is a valid termios copied from the terminal.
            unsafe { libc::cfmakeraw(&mut raw) };
            // SAFETY: `raw` is a valid termios.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(Terminal(Some(saved)))
        }

        /// Returns true if stdin is a terminal in raw mode.
        fn is_tty(&self) -> bool {
            self.0.is_some()
        }
    }

    impl Drop for Terminal {
        fn drop(&mut self) {
            if let Some(saved) = self.0.take() {
                // SAFETY: `saved` is the termios read from this terminal.
                unsafe { libc::tcsetattr(io::stdin().as_raw_fd(), libc::TCSANOW, &saved) };
            }
        }
    }

    /// Set to true once `Ctrl-]` ended the guest from the terminal.
    static ESCAPED: AtomicBool = AtomicBool::new(false);

    /// Console input the holding thread reads from stdin. On a terminal
    /// `Ctrl-]` stops the guest. Otherwise bytes are forwarded until EOF,
    /// and the guest keeps running.
    struct Input {
        console: std::sync::Arc<dyn Receive>,
        fd: RawFd,
        tty: bool,
        /// Stdin still gives bytes. EOF or a failed read clears this flag.
        open: bool,
        /// Bytes read but not yet taken by the console queue. Stdin is not
        /// read while `pending` holds any.
        pending: Vec<u8>,
    }

    impl Input {
        /// Input read from `fd`. It ends at once if `fd` is not open.
        fn new(console: std::sync::Arc<dyn Receive>, fd: RawFd, tty: bool) -> Input {
            // SAFETY: `fcntl` with `F_GETFD` reads flags of `fd` and touches
            // no memory.
            let open = unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
            Input {
                console,
                fd,
                tty,
                open,
                pending: Vec::new(),
            }
        }

        /// Returns the descriptor to poll. It is `None` after EOF and while
        /// `pending` holds bytes.
        fn descriptor(&self) -> Option<RawFd> {
            (self.open && self.pending.is_empty()).then_some(self.fd)
        }

        /// Read stdin and queue its bytes on the console. Returns true if
        /// `Ctrl-]` was typed on a terminal, and bytes typed before it are
        /// still queued.
        fn read(&mut self) -> bool {
            let mut buf = [0u8; 256];
            // SAFETY: `buf` is valid for writes of its length.
            let count = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if count < 0 {
                let kind = io::Error::last_os_error().kind();
                if kind != io::ErrorKind::Interrupted && kind != io::ErrorKind::WouldBlock {
                    self.open = false;
                }
                return false;
            }
            if count == 0 {
                self.open = false;
                return false;
            }
            let bytes = &buf[..count as usize];
            let escaped = match (self.tty, bytes.iter().position(|byte| *byte == ESCAPE)) {
                (true, Some(at)) => {
                    self.pending.extend_from_slice(&bytes[..at]);
                    true
                }
                _ => {
                    self.pending.extend_from_slice(bytes);
                    false
                }
            };
            self.flush();
            escaped
        }

        /// Queue `pending` on the console, as many bytes as the queue takes.
        /// A console held by a vCPU takes none, the thread does not wait for
        /// it. An error of the console drops the rest.
        fn flush(&mut self) {
            match self.console.try_receive(&self.pending) {
                Ok(Some(taken)) => {
                    self.pending.drain(..taken);
                }
                Ok(None) => {}
                Err(_) => self.pending.clear(),
            }
        }
    }

    /// Write end of the pipe for signal handler to report signals, -1 until
    /// armed.
    static SIGNAL_PIPE: AtomicI32 = AtomicI32::new(-1);

    /// Signal which stopped the guest, 0 if no signal is received yet.
    static SIGNALLED: AtomicI32 = AtomicI32::new(0);

    /// Set up handlers for SIGTERM, SIGINT and SIGHUP. Handler writes the
    /// signal number to a pipe, and the holding thread waits on its read end.
    fn arm_signals() -> Result<OwnedFd> {
        let mut fds = [0; 2];
        // Neither end blocks, so a handler returns at once on a full pipe.
        // SAFETY: `fds` is a valid array of two file descriptors.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == -1 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: `fds[0]` was just opened and has no other owner.
        let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        SIGNAL_PIPE.store(fds[1], Ordering::SeqCst);
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            // SAFETY: a zeroed sigaction is a valid empty sigaction.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
            // SAFETY: `action` is properly initialized with a valid handler.
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } == -1 {
                return Err(io::Error::last_os_error().into());
            }
        }
        Ok(reader)
    }

    /// Read the number the handler wrote to `reader` and record it in
    /// `SIGNALLED`. Returns the number, or `None` if the pipe is empty.
    fn take_signal(reader: &OwnedFd) -> Option<i32> {
        let mut byte = [0u8; 1];
        // SAFETY: `byte` is a valid one-byte buffer.
        if unsafe { libc::read(reader.as_raw_fd(), byte.as_mut_ptr().cast(), 1) } != 1 {
            return None;
        }
        let signal = i32::from(byte[0]);
        SIGNALLED.store(signal, Ordering::SeqCst);
        Some(signal)
    }

    /// Returns exit code for the signal which stopped the guest, if any. The
    /// code is 128 plus signal number, same as shell does.
    fn signalled() -> Option<i32> {
        match SIGNALLED.load(Ordering::SeqCst) {
            0 => None,
            signal => Some(128 + signal),
        }
    }

    extern "C" fn on_signal(signal: libc::c_int) {
        let fd = SIGNAL_PIPE.load(Ordering::SeqCst);
        if fd < 0 {
            return;
        }
        let byte = [signal as u8];
        // SAFETY: `byte` is a valid one-byte buffer and `write` is
        // async-signal-safe.
        unsafe { libc::write(fd, byte.as_ptr().cast(), 1) };
    }

    /// Disable heap trimming of glibc. Trim path opens a `/proc` file, a
    /// syscall outside allowlist of the guest threads, and freeing buffers
    /// of a connection is enough to trigger it.
    #[cfg(target_env = "gnu")]
    fn keep_heap() {
        // SAFETY: `mallopt` takes no pointer.
        unsafe { libc::mallopt(libc::M_TRIM_THRESHOLD, -1) };
    }

    #[cfg(not(target_env = "gnu"))]
    fn keep_heap() {}

    /// Assemble the guest of `config`, over the capture in `restore` if one
    /// is given, writing console output to `sink`.
    fn assemble(
        hv: &KvmHv,
        config: &Config,
        restore: Option<&PathBuf>,
        sink: Backlog,
    ) -> Result<Machine<KvmHv>> {
        let machine = match restore {
            // A guest laid over a captured one shares pages of the image
            // until it writes to them.
            Some(from) => {
                let image = File::open(from.join(control::MEMORY))
                    .map_err(|_| lingcore::machine::Error::Snapshot)?;
                let mut machine = Machine::cloned(hv, config, sink, &image)?;
                let document = File::open(from.join(control::DOCUMENT))
                    .map_err(|_| lingcore::machine::Error::Snapshot)?;
                // The parser reads the document field by field, so a plain
                // `File` costs one `read` per byte.
                let taken = Snapshot::read_from(&mut BufReader::new(document))?;
                machine.restore(&taken)?;
                machine
            }
            None => Machine::new(hv, config, sink)?,
        };
        Ok(machine)
    }

    /// Boot the guest and attach its console, returns the exit code. A
    /// guest asking for a reboot is assembled again over the same disks,
    /// with RAM, devices and vCPUs as a first boot has them.
    fn boot(parsed: &Parsed) -> Result<i32> {
        let config = config_of(parsed)?;
        let timeout = timeout_of(parsed)?;
        log_to(parsed)?;
        keep_heap();
        let control = parsed.value("control").map(PathBuf::from);
        let restore = parsed.value("restore").map(PathBuf::from);
        // Diagnostics on a full stderr drop instead of stalling a boot.
        let _quiet = no_wait();
        let hv = KvmHv::new().map_err(lingcore::machine::Error::from)?;
        // Writer thread gets a copy of stdout, so it does not hold the lock of
        // `io::stdout()` while it waits.
        let stdout = File::from(io::stdout().as_fd().try_clone_to_owned()?);
        let output = Output::new(stdout)?;
        let mut machine = assemble(&hv, &config, restore.as_ref(), output.backlog())?;
        // A capture is spent once restored, so a reboot needs a kernel or a
        // firmware to boot from.
        let bootable = match &config.payload {
            Payload::Kernel { image, .. } => !image.as_os_str().is_empty(),
            Payload::Firmware { .. } => true,
            _ => false,
        };
        // One deadline for the run, a guest rebooting in a loop still meets
        // it.
        let deadline = timeout.map(|within| Instant::now() + within);
        let orders = match &control {
            Some(at) => Some(control::listen(at).map_err(lingcore::machine::Error::Network)?),
            None => None,
        };

        let signals = arm_signals()?;
        let terminal = Terminal::raw()?;
        machine.start()?;
        let mut input = Input::new(
            machine.console(),
            io::stdin().as_raw_fd(),
            terminal.is_tty(),
        );
        let ended = loop {
            let ended = drive(
                &mut machine,
                orders.as_ref(),
                &mut input,
                &signals,
                deadline,
            );
            match ended {
                Ok(Some(VmExit::Reboot)) if bootable => {}
                other => break other,
            }
            info!("guest asked for a reboot, it is assembled again");
            drop(machine);
            machine = assemble(&hv, &config, None, output.backlog())?;
            machine.start()?;
            // Input follows the guest booted again.
            input.console = machine.console();
        };
        drop(output);
        drop(terminal);
        let ended = ended?;
        if let Some(code) = signalled() {
            return Ok(code);
        }
        let Some(exit) = ended else {
            let within = timeout.expect("a deadline ran out");
            write_stderr(&format!(
                "lingcore: guest stopped after {} seconds\n",
                within.as_secs()
            ));
            return Ok(EXIT_TIMEOUT);
        };
        if ESCAPED.load(Ordering::SeqCst) {
            return Ok(0);
        }
        Ok(exit_code(exit))
    }

    /// Returns the status a guest which stopped on `exit` leaves behind.
    fn exit_code(exit: VmExit) -> i32 {
        match exit {
            VmExit::Shutdown => 0,
            VmExit::Reboot => {
                write_stderr(
                    "lingcore: guest asked for a reboot, with no kernel or firmware named\n",
                );
                EXIT_REBOOT
            }
            other => {
                write_stderr(&format!("lingcore: guest stopped on {other:?}\n"));
                EXIT_FAILURE
            }
        }
    }

    /// Wait on the guest until it ends, serving orders, console input and
    /// signals as they arrive. `None` once `deadline` passed and the guest
    /// was stopped, `LostPage` once its template lost a page.
    fn drive(
        machine: &mut Machine<KvmHv>,
        orders: Option<&control::Orders>,
        input: &mut Input,
        signals: &OwnedFd,
        deadline: Option<Instant>,
    ) -> Result<Option<VmExit>> {
        // Holding-thread diagnostics, such as serial input queue-full warnings,
        // do not stall the timeout loop on a full stderr.
        let _no_wait = no_wait();
        let mut waiting = Waiting::new();
        let mut ready = Vec::new();
        loop {
            // A clone whose image lost a page runs on over a zero page, so
            // it is stopped here and the loss reported.
            if machine.faulted() {
                machine.stop()?;
                machine.wait()?;
                return Err(lingcore::machine::Error::LostPage.into());
            }
            if let Some(exit) = machine.wait_timeout(Duration::ZERO)? {
                return Ok(Some(exit));
            }
            let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            if left == Some(Duration::ZERO) {
                machine.stop()?;
                machine.wait()?;
                return Ok(None);
            }
            if !input.pending.is_empty() {
                input.flush();
            }
            // Each event the thread serves has a descriptor in this set, so
            // the wait ends on any of them at once. Input the console did not
            // take yet is offered again after `INPUT_RETRY`.
            waiting.clear();
            waiting.add(machine.wake_fd(), WAKE, Interest::Read);
            waiting.add(signals.as_raw_fd(), SIGNALS, Interest::Read);
            if let Some(orders) = &orders {
                waiting.add(orders.descriptor(), ORDERS, Interest::Read);
            }
            if let Some(fd) = input.descriptor() {
                waiting.add(fd, INPUT, Interest::Read);
            }
            let mut within = left.unwrap_or(Duration::MAX);
            if !input.pending.is_empty() {
                within = within.min(INPUT_RETRY);
            }
            wait_on(&waiting, within, &mut ready)?;
            if ready.contains(&SIGNALS)
                && let Some(signal) = take_signal(signals)
                && let Err(err) = machine.stop()
            {
                write_stderr(&format!(
                    "lingcore: failed to stop the guest on signal {signal}: {err}\n"
                ));
            }
            if ready.contains(&INPUT) && input.read() {
                ESCAPED.store(true, Ordering::SeqCst);
                if let Err(err) = machine.stop() {
                    write_stderr(&format!("lingcore: failed to stop the guest: {err}\n"));
                }
            }
            // Thread holding the guest serves the orders, so no other thread
            // changes the guest.
            if let Some(orders) = orders
                && ready.contains(&ORDERS)
            {
                for order in orders.take() {
                    order.serve(machine);
                }
            }
        }
    }

    /// Wait on `waiting` for at most `within`, rounded up to a whole
    /// millisecond so the wait does not end before a deadline. A signal
    /// handled on this thread ends the wait with no descriptor ready.
    fn wait_on(waiting: &Waiting, within: Duration, ready: &mut Vec<u64>) -> Result<()> {
        let millis = u64::try_from(within.as_micros().div_ceil(1000)).unwrap_or(u64::MAX);
        match waiting.ready(Duration::from_millis(millis), ready) {
            Err(lingcore::hv::Error::Os { errno, .. }) if errno == libc::EINTR => {
                ready.clear();
                Ok(())
            }
            waited => waited.map_err(|err| lingcore::machine::Error::from(err).into()),
        }
    }

    #[cfg(test)]
    mod tests {
        use crate::imp::*;

        /// Console taking at most `room` bytes until `drain` empties it.
        /// With `held` set it takes none, as if a vCPU held it.
        struct Room {
            taken: std::sync::Mutex<Vec<u8>>,
            room: usize,
            held: AtomicBool,
        }

        impl Room {
            fn new(room: usize) -> std::sync::Arc<Room> {
                std::sync::Arc::new(Room {
                    taken: std::sync::Mutex::new(Vec::new()),
                    room,
                    held: AtomicBool::new(false),
                })
            }

            fn drain(&self) -> Vec<u8> {
                std::mem::take(&mut *self.taken.lock().unwrap())
            }
        }

        impl Receive for Room {
            fn receive(&self, bytes: &[u8]) -> io::Result<usize> {
                let mut taken = self.taken.lock().unwrap();
                let count = bytes.len().min(self.room - taken.len());
                taken.extend_from_slice(&bytes[..count]);
                Ok(count)
            }

            fn try_receive(&self, bytes: &[u8]) -> io::Result<Option<usize>> {
                if self.held.load(Ordering::SeqCst) {
                    return Ok(None);
                }
                self.receive(bytes).map(Some)
            }
        }

        /// Pipe used as stdin. Returns the read end and the write end.
        fn stdin_pipe() -> (OwnedFd, OwnedFd) {
            let mut fds = [0; 2];
            // SAFETY: `fds` is a valid array of two file descriptors.
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            // SAFETY: both were just opened and have no other owner.
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
        }

        fn type_in(end: &OwnedFd, bytes: &[u8]) {
            // SAFETY: `bytes` is valid for reads of its length.
            let wrote = unsafe { libc::write(end.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
            assert_eq!(wrote, bytes.len() as isize);
        }

        #[test]
        fn test_escape_queues_bytes_ahead_of_it() {
            let console = Room::new(64);
            let (reader, writer) = stdin_pipe();
            let mut input = Input::new(console.clone(), reader.as_raw_fd(), true);
            type_in(&writer, b"ab\x1dcd");
            assert!(input.read(), "escape not seen");
            assert_eq!(console.drain(), b"ab");

            // Without a terminal, `Ctrl-]` is forwarded like any other byte.
            let mut piped = Input::new(console.clone(), reader.as_raw_fd(), false);
            type_in(&writer, b"a\x1db");
            assert!(!piped.read());
            assert_eq!(console.drain(), b"a\x1db");
        }

        #[test]
        fn test_input_waits_for_room() {
            // The console takes three bytes. The other two wait, and stdin is
            // not read until the console takes them.
            let console = Room::new(3);
            let (reader, writer) = stdin_pipe();
            let mut input = Input::new(console.clone(), reader.as_raw_fd(), true);
            assert_eq!(input.descriptor(), Some(reader.as_raw_fd()));
            type_in(&writer, b"abcde");
            assert!(!input.read());
            assert_eq!(console.drain(), b"abc");
            assert_eq!(input.descriptor(), None, "stdin read while bytes wait");
            input.flush();
            assert_eq!(console.drain(), b"de");
            assert_eq!(input.descriptor(), Some(reader.as_raw_fd()));
        }

        #[test]
        fn test_input_waits_for_held_console() {
            // A vCPU holds the console, so the bytes wait and stdin is not
            // read. Once it lets go, a flush hands them over.
            let console = Room::new(8);
            console.held.store(true, Ordering::SeqCst);
            let (reader, writer) = stdin_pipe();
            let mut input = Input::new(console.clone(), reader.as_raw_fd(), true);
            type_in(&writer, b"ab");
            assert!(!input.read());
            assert_eq!(console.drain(), b"");
            assert_eq!(input.descriptor(), None, "stdin read while bytes wait");
            console.held.store(false, Ordering::SeqCst);
            input.flush();
            assert_eq!(console.drain(), b"ab");
        }

        #[test]
        fn test_eof_ends_input() {
            let console = Room::new(8);
            let (reader, writer) = stdin_pipe();
            let mut input = Input::new(console.clone(), reader.as_raw_fd(), true);
            drop(writer);
            assert!(!input.read());
            assert_eq!(input.descriptor(), None, "stdin waited on after EOF");
            // Input ends at once on a descriptor not open. The test uses -1,
            // since a parallel test can reuse the number of a closed one.
            assert_eq!(Input::new(console, -1, false).descriptor(), None);
        }

        #[test]
        fn test_signal_read_from_pipe() {
            // A raised signal makes the read end ready, and `take_signal`
            // returns its number.
            let signals = arm_signals().expect("arm signals");
            let mut waiting = Waiting::new();
            waiting.add(signals.as_raw_fd(), SIGNALS, Interest::Read);
            let mut ready = Vec::new();
            // SAFETY: `raise` takes a signal number and touches no memory.
            assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
            waiting.ready(Duration::ZERO, &mut ready).expect("poll");
            assert_eq!(ready, vec![SIGNALS], "pipe not ready after a signal");
            assert_eq!(take_signal(&signals), Some(libc::SIGHUP));
            assert_eq!(signalled(), Some(128 + libc::SIGHUP));
            waiting.ready(Duration::ZERO, &mut ready).expect("poll");
            assert!(ready.is_empty(), "number left on the pipe");
        }

        #[test]
        fn test_help_lists_flags_and_exit_codes() {
            let help = cli_help();
            assert!(help.contains("--kernel K"), "help: {help}");
            assert!(help.contains("--firmware F"), "help: {help}");
            assert!(help.contains("[--verbose]"), "help: {help}");
            assert!(help.contains("124"), "help: {help}");
        }

        #[test]
        fn test_parse_flags() {
            let args: Vec<String> = ["--kernel", "bzImage", "--vcpus=2", "--memory", "1G"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let parsed = parse(&args).unwrap();
            assert_eq!(parsed.value("kernel"), Some("bzImage"));
            assert_eq!(parsed.value("vcpus"), Some("2"));
            let config = config_of(&parsed).unwrap();
            assert_eq!(config.vcpus, 2);
            assert_eq!(config.memory, 1 << 30);
            assert!(matches!(
                config.payload,
                Payload::Kernel { cmdline, .. } if cmdline == "console=ttyS0"
            ));
            assert_eq!(config.confine, Some(Refusal::Trap));
        }

        #[test]
        fn test_parse_disk_transport() {
            assert_eq!(parse_disk("d.img").unwrap().transport, Transport::Auto);
            assert_eq!(
                parse_disk("d.img,transport=mmio").unwrap().transport,
                Transport::Mmio
            );
            let disk = parse_disk("d.img,ro,transport=pci").unwrap();
            assert_eq!(disk.transport, Transport::Pci);
            assert!(!disk.writable);
            assert!(parse_disk("d.img,transport=isa").is_err());
        }

        #[test]
        fn test_parse_disk_rate() {
            let disk = parse_disk("d.img,ro,bytes=10M,ops=100").unwrap();
            assert!(!disk.writable);
            assert_eq!(
                disk.rate,
                Some(Rate {
                    bytes: 10 << 20,
                    requests: 100
                })
            );
            let disk = parse_disk("d.img,bytes=1k").unwrap();
            assert!(disk.writable);
            assert_eq!(disk.rate.map(|rate| rate.bytes), Some(1 << 10));
            assert_eq!(parse_disk("d.img").unwrap().rate, None);
            assert_eq!(parse_disk("d.img,ro").unwrap().rate, None);
            for text in [
                "",
                ",ro",
                "d.img,fast",
                "d.img,bytes=",
                "d.img,bytes=0",
                "d.img,ops=x",
            ] {
                assert!(parse_disk(text).is_err(), "{text} was taken");
            }
        }

        #[test]
        fn test_parse_disk_path() {
            // Colon is kept in the path, and `,,` is taken as one comma.
            let disk = parse_disk("/dev/disk/by-path/pci-0000:00:04.0,ro").unwrap();
            assert_eq!(disk.at, PathBuf::from("/dev/disk/by-path/pci-0000:00:04.0"));
            assert!(!disk.writable);
            let disk = parse_disk("a,,b.img,bytes=1k").unwrap();
            assert_eq!(disk.at, PathBuf::from("a,b.img"));
            assert!(disk.rate.is_some());
        }

        #[test]
        fn test_balloon_flag() {
            let args: Vec<String> = ["--kernel", "k", "--balloon"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            assert!(config_of(&parse(&args).unwrap()).unwrap().balloon);
            let args: Vec<String> = ["--kernel", "k"].iter().map(|s| s.to_string()).collect();
            assert!(!config_of(&parse(&args).unwrap()).unwrap().balloon);
        }

        #[test]
        fn test_channel_flag() {
            let args: Vec<String> = ["--kernel", "k", "--channel", "3=/run/vs"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let channel = config_of(&parse(&args).unwrap()).unwrap().channel.unwrap();
            assert_eq!(channel.cid, 3);
            assert!(
                matches!(channel.ports, Ports::Prefix(at) if at == std::path::Path::new("/run/vs"))
            );
            // Only the first `=` separates, a prefix may hold one.
            assert_eq!(
                parse_channel("7=/run/a=b").unwrap(),
                (7, Some(PathBuf::from("/run/a=b")))
            );
            let args: Vec<String> = ["--kernel", "k", "--channel", "3", "--vsock", "1=/run/one"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let channel = config_of(&parse(&args).unwrap()).unwrap().channel.unwrap();
            assert!(matches!(channel.ports, Ports::Named(ports) if ports.len() == 1));
        }

        #[test]
        fn test_hyperv_flag() {
            let args: Vec<String> = ["--firmware", "firmware.fd", "--hyperv"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            assert!(config_of(&parse(&args).unwrap()).unwrap().hyperv);
            let args: Vec<String> = ["--firmware", "firmware.fd"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            assert!(!config_of(&parse(&args).unwrap()).unwrap().hyperv);
        }

        #[test]
        fn test_device_names_host_functions() {
            let args: Vec<String> = [
                "--firmware",
                "firmware.fd",
                "--device",
                "/sys/bus/pci/devices/0000:01:00.0",
                "--device=/sys/bus/pci/devices/0000:01:00.1",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            let config = config_of(&parse(&args).unwrap()).unwrap();
            assert_eq!(
                config.vfio,
                [
                    PathBuf::from("/sys/bus/pci/devices/0000:01:00.0"),
                    PathBuf::from("/sys/bus/pci/devices/0000:01:00.1"),
                ]
            );
        }

        #[test]
        fn test_firmware_in_place_of_kernel() {
            let args: Vec<String> = ["--firmware", "firmware.fd", "--disk", "disk.raw"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let config = config_of(&parse(&args).unwrap()).unwrap();
            assert!(matches!(
                config.payload,
                Payload::Firmware { image } if image == std::path::Path::new("firmware.fd")
            ));
        }

        #[test]
        fn test_reject_kernel_beside_firmware() {
            for flag in ["--kernel=bzImage", "--initrd=initrd.img", "--cmdline=quiet"] {
                let args: Vec<String> = ["--firmware", "firmware.fd", flag]
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                let outcome = config_of(&parse(&args).unwrap());
                assert!(
                    matches!(outcome, Err(CliError::Usage { .. })),
                    "{flag} taken beside a firmware"
                );
            }
        }

        #[test]
        fn test_max_phys_bits_flag() {
            let args: Vec<String> = ["--kernel", "bzImage", "--max-phys-bits", "40"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let config = config_of(&parse(&args).unwrap()).unwrap();
            assert_eq!(config.max_phys_bits, Some(40));

            for bad in [
                "--max-phys-bits=wide",
                "--max-phys-bits=64",
                "--max-phys-bits=31",
            ] {
                let args: Vec<String> = ["--kernel", "bzImage", bad]
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                assert!(matches!(
                    config_of(&parse(&args).unwrap()),
                    Err(CliError::Usage { .. })
                ));
            }
        }

        #[test]
        fn test_switches_of_fixed_devices() {
            let args: Vec<String> = ["--kernel", "bzImage", "--rtc=on", "--pci", "off"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let config = config_of(&parse(&args).unwrap()).unwrap();
            assert_eq!(config.rtc, Switch::On);
            assert_eq!(config.pm_timer, Switch::Auto);
            assert_eq!(config.pci, Switch::Off);

            let args: Vec<String> = ["--kernel", "bzImage", "--pm-timer=maybe"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            assert!(matches!(
                config_of(&parse(&args).unwrap()),
                Err(CliError::Usage { .. })
            ));
        }

        #[test]
        fn test_restore_takes_no_kernel() {
            let args: Vec<String> = ["--restore", "capture"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let config = config_of(&parse(&args).unwrap()).unwrap();
            assert!(matches!(
                config.payload,
                Payload::Kernel { image, .. } if image.as_os_str().is_empty()
            ));
        }

        #[test]
        fn test_reject_bad_flags() {
            for args in [
                vec![],
                vec!["--kernel"],
                vec!["--kernel", "k", "--vcpus", "0"],
                vec!["--kernel", "k", "--memory", "0"],
                vec!["--kernel", "k", "--seccomp", "maybe"],
                vec!["--kernel", "k", "--mac", "aa:bb:cc:dd:ee:ff"],
                vec!["--kernel", "k", "--network", "tap0"],
                vec!["--kernel", "k", "--network", "unix:"],
                vec!["--kernel", "k", "--pcap", "link.pcap"],
                vec!["--kernel", "k", "--metadata", "169.254.169.254=doc.json"],
                vec!["--kernel", "k", "--timeout", "soon"],
                vec!["--kernel", "k", "--verbose=2"],
                vec!["--kernel", "k", "--balloon=1"],
                vec!["--kernel", "k", "--channel", "3"],
                vec!["--kernel", "k", "--channel", "3="],
                vec!["--kernel", "k", "--channel", "3= "],
                vec!["--kernel", "k", "--channel", "x=vs"],
                vec!["--kernel", "k", "--channel", "3=vs", "--vsock", "1=one"],
                vec!["--kernel", "k", "-vx"],
                vec!["--kernel", "k", "extra"],
                vec!["--kernel", "k", "--flag"],
            ] {
                let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
                let outcome = parse(&args).and_then(|parsed| {
                    config_of(&parsed)?;
                    timeout_of(&parsed)
                });
                assert!(
                    matches!(outcome, Err(CliError::Usage { .. })),
                    "accepted {args:?}: {outcome:?}"
                );
            }
        }

        #[test]
        fn test_parse_verbose_counts() {
            for (args, count) in [
                (vec!["--kernel", "k"], 0),
                (vec!["--kernel", "k", "-v"], 1),
                (vec!["-vv", "--kernel", "k"], 2),
                (vec!["--kernel", "k", "--verbose", "-v", "--verbose"], 3),
            ] {
                let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
                assert_eq!(parse(&args).unwrap().verbose, count, "args {args:?}");
            }
        }

        #[test]
        fn test_parse_memory() {
            assert_eq!(parse_memory("256"), Ok(256 << 20));
            assert_eq!(parse_memory("64k"), Ok(64 << 10));
            assert_eq!(parse_memory("2G"), Ok(2 << 30));
            assert!(parse_memory("lots").is_err());
        }

        #[test]
        fn test_parse_link() {
            assert!(matches!(parse_link("user"), Ok(Link::User(_))));
            assert!(matches!(
                parse_link("unix:/tmp/net.sock"),
                Ok(Link::Socket(_))
            ));
            assert!(parse_link("/tmp/net.sock").is_err());
            assert!(parse_link("tcp:1").is_err());
        }

        #[test]
        fn test_parse_metadata_with_network() {
            // Document read from FILE, hidden in Debug; array, empty file,
            // no file and bad address refused.
            let path =
                std::env::temp_dir().join(format!("lingcore-metadata-{}", std::process::id()));
            std::fs::write(&path, b" {\"instanceID\":\"one\"}\n").expect("write the document");
            let text = format!("169.254.169.254={}", path.display());
            let args: Vec<String> = ["--kernel", "k", "--network", "user", "--metadata", &text]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let config = config_of(&parse(&args).unwrap()).unwrap();
            let metadata = config.network.unwrap().metadata.unwrap();
            assert_eq!(metadata.ip, std::net::Ipv4Addr::new(169, 254, 169, 254));
            assert_eq!(metadata.document, b" {\"instanceID\":\"one\"}\n");
            assert!(
                !format!("{metadata:?}").contains("instanceID"),
                "document in Debug"
            );

            std::fs::write(&path, b"[]").expect("write the document");
            assert!(parse_metadata(&text).is_err(), "a JSON array was taken");
            std::fs::write(&path, b"").expect("write the document");
            assert!(parse_metadata(&text).is_err(), "an empty file was taken");
            std::fs::remove_file(&path).expect("remove the document");
            assert!(
                parse_metadata("169.254.169.254").is_err(),
                "no file was taken"
            );
            assert!(
                parse_metadata("nowhere=/dev/null").is_err(),
                "a bad address was taken"
            );
        }

        #[test]
        fn test_parse_pcap_with_network() {
            let args: Vec<String> = ["--kernel", "k", "--network", "user", "--pcap", "link.pcap"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let config = config_of(&parse(&args).unwrap()).unwrap();
            let network = config.network.expect("network link");
            assert_eq!(
                network.pcap.as_deref(),
                Some(std::path::Path::new("link.pcap"))
            );
        }

        #[test]
        fn test_parse_mac() {
            assert_eq!(parse_mac("02:00:00:00:00:01"), Ok([2, 0, 0, 0, 0, 1]));
            assert!(parse_mac("02:00:00:00:00").is_err());
            assert!(parse_mac("zz:00:00:00:00:01").is_err());
        }

        #[test]
        fn test_exit_code_of_errors() {
            assert_eq!(usage_err(String::new()).code(), EXIT_USAGE);
            assert_eq!(CliError::Io(io::Error::other("host")).code(), EXIT_FAILURE);
        }

        static STDERR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        /// Stderr pointed at a pipe or a terminal, restored on drop.
        struct FullStderr {
            reader: File,
            _writer: File,
            saved: libc::c_int,
            size: usize,
            flags: libc::c_int,
        }

        impl FullStderr {
            fn new() -> Self {
                Self::on_stderr(true)
            }

            /// Point stderr at a pipe, filled to capacity when `fill` is set.
            fn on_stderr(fill: bool) -> Self {
                use std::io::Write as _;

                let mut fds = [0; 2];
                // SAFETY: `fds` is valid storage for two new pipe descriptors.
                assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
                // SAFETY: both descriptors were returned by `pipe2`.
                let (reader, mut writer) =
                    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
                let filled = if fill {
                    // SAFETY: `fcntl` takes a descriptor, a command and a size.
                    let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) };
                    assert!(size >= 4096);
                    writer
                        .write_all(&vec![1u8; size as usize])
                        .expect("fill pipe");
                    size as usize
                } else {
                    0
                };
                Self::redirect(reader, writer, filled)
            }

            /// Point stderr at a raw pseudo-terminal, read from its master.
            fn on_pty() -> Self {
                let (mut master, mut slave) = (-1, -1);
                // SAFETY: `master` and `slave` are valid output integers.
                let opened = unsafe {
                    libc::openpty(
                        &mut master,
                        &mut slave,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                    )
                };
                assert_eq!(opened, 0);
                // SAFETY: both descriptors were returned by `openpty`.
                let (reader, writer) =
                    unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
                // SAFETY: all-zero `termios` is valid output storage, and
                // `writer` is an open terminal.
                unsafe {
                    let mut term: libc::termios = std::mem::zeroed();
                    libc::tcgetattr(writer.as_raw_fd(), &mut term);
                    term.c_oflag &= !libc::OPOST;
                    libc::tcsetattr(writer.as_raw_fd(), libc::TCSANOW, &term);
                }
                Self::redirect(reader, writer, 0)
            }

            /// Point stderr at `writer`, keeping the stderr it replaces.
            fn redirect(reader: File, writer: File, size: usize) -> Self {
                // SAFETY: `dup` copies the open stderr descriptor.
                let saved = unsafe { libc::dup(libc::STDERR_FILENO) };
                assert!(saved >= 0);
                // SAFETY: both descriptors are open; `dup2` replaces stderr.
                let replaced = unsafe { libc::dup2(writer.as_raw_fd(), libc::STDERR_FILENO) };
                assert_eq!(replaced, libc::STDERR_FILENO);
                // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
                let flags = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_GETFL) };
                FullStderr {
                    reader,
                    _writer: writer,
                    saved,
                    size,
                    flags,
                }
            }

            /// Empty any filler and read until `expected` arrives on stderr.
            fn wait_for(&mut self, expected: &str) -> String {
                use std::io::Read as _;

                self.reader
                    .read_exact(&mut vec![0u8; self.size])
                    .expect("empty filler");
                let mut all = Vec::new();
                let mut buf = [0u8; 4096];
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    let mut polled = libc::pollfd {
                        fd: self.reader.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `polled` is one valid pollfd.
                    let ready = unsafe { libc::poll(&mut polled, 1, 50) };
                    if ready > 0 {
                        let count = self.reader.read(&mut buf).expect("read stderr");
                        all.extend_from_slice(&buf[..count]);
                        let text = String::from_utf8_lossy(&all);
                        if text.contains(expected) {
                            return text.into_owned();
                        }
                    }
                    assert!(
                        Instant::now() < deadline,
                        "missing {expected:?} in: {}",
                        String::from_utf8_lossy(&all)
                    );
                }
            }
        }

        fn install_test_log() {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                Logger::new("test", log::LevelFilter::Debug, None)
                    .install()
                    .expect("install logger");
            });
        }

        /// Build a minimal x86_64 bzImage spinning at `jmp $`.
        #[cfg(target_arch = "x86_64")]
        fn test_bzimage() -> Vec<u8> {
            let setup = 2 * 512;
            let mut image = vec![0u8; setup + 512];
            image[0x1f1] = 1; // setup_sects
            image[0x202..0x206].copy_from_slice(&0x5372_6448u32.to_le_bytes()); // "HdrS"
            image[0x206..0x208].copy_from_slice(&0x0206u16.to_le_bytes()); // boot protocol 2.06
            image[0x211] = 0x01; // LOADED_HIGH
            image[0x214..0x218].copy_from_slice(&0x10_0000u32.to_le_bytes()); // code32_start
            image[setup] = 0xeb; // jmp $
            image[setup + 1] = 0xfe;
            image
        }

        impl Drop for FullStderr {
            fn drop(&mut self) {
                // SAFETY: restore stderr before closing `saved`.
                let restored = unsafe { libc::dup2(self.saved, libc::STDERR_FILENO) };
                assert_eq!(restored, libc::STDERR_FILENO);
                // SAFETY: `saved` was returned by `dup` and is no longer needed.
                let closed = unsafe { libc::close(self.saved) };
                assert_eq!(closed, 0);
            }
        }

        #[test]
        fn test_report_does_not_block_on_full_stderr() {
            // Reporting a usage error on a full stderr drops the report at
            // once without blocking or changing flags; a writable stderr
            // takes the report synchronously.
            use std::io::Read as _;

            let _serial = STDERR_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let mut full = FullStderr::new();
            let began = Instant::now();
            let code = run(&["--not-a-flag".to_string()]);
            assert_eq!(code, EXIT_USAGE);
            assert!(began.elapsed() < Duration::from_secs(1));
            // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
            let after = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_GETFL) };
            assert_eq!(after, full.flags);
            full.reader
                .read_exact(&mut vec![0u8; full.size])
                .expect("empty filler");
            let mut polled = libc::pollfd {
                fd: full.reader.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `polled` is one valid pollfd.
            assert_eq!(unsafe { libc::poll(&mut polled, 1, 0) }, 0);
            drop(full);

            let mut open = FullStderr::on_stderr(false);
            assert_eq!(run(&["--not-a-flag".to_string()]), EXIT_USAGE);
            open.wait_for("usage: lingcore");
        }

        #[test]
        fn test_report_reaches_terminal() {
            // A usage error reaches a terminal stderr, which takes `no_wait`
            // lines while it has room.
            let _serial = STDERR_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let mut pty = FullStderr::on_pty();
            assert_eq!(run(&["--not-a-flag".to_string()]), EXIT_USAGE);
            pty.wait_for("usage: lingcore");
        }

        #[test]
        fn test_redirected_stderr_takes_nowait_lines() {
            // A stderr logger writes both normal and `no_wait` lines to the
            // current stderr after `dup2` redirects it.
            use std::io::Read as _;

            use log::Log as _;

            let _serial = STDERR_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let logger = Logger::new("test", log::LevelFilter::Debug, None);
            let mut open = FullStderr::on_stderr(false);
            logger.log(
                &log::Record::builder()
                    .args(format_args!("normal"))
                    .level(log::Level::Warn)
                    .target("t")
                    .build(),
            );
            {
                let _exit = no_wait();
                logger.log(
                    &log::Record::builder()
                        .args(format_args!("nowait"))
                        .level(log::Level::Warn)
                        .target("t")
                        .build(),
                );
            }
            let mut text = [0u8; 512];
            let count = open.reader.read(&mut text).expect("read redirected stderr");
            let said = std::str::from_utf8(&text[..count]).expect("utf8");
            assert!(said.contains(" t: normal\n"), "stderr got: {said}");
            assert!(said.contains(" t: nowait\n"), "stderr got: {said}");
        }

        #[test]
        fn test_output_drop_releases_on_full_stderr() {
            // Dropping an output failed on `/dev/full` returns at once on a
            // full stderr without changing flags, and reports the error to
            // a writable stderr.
            use std::io::Write as _;

            let _serial = STDERR_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            install_test_log();
            let failed_output = || {
                let dev = File::options()
                    .write(true)
                    .open("/dev/full")
                    .expect("open /dev/full");
                let output = Output::new(dev).expect("output");
                output.backlog().write_all(b"lost").expect("write");
                output
            };
            let full = FullStderr::new();
            let began = Instant::now();
            drop(failed_output());
            assert!(began.elapsed() < Duration::from_millis(500));
            // SAFETY: `fcntl` takes a descriptor, not a pointer argument.
            let after = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_GETFL) };
            assert_eq!(after, full.flags);
            drop(full);

            let mut open = FullStderr::on_stderr(false);
            drop(failed_output());
            open.wait_for("write failed");
        }

        #[test]
        fn test_stuck_stdout_still_warns_on_drop() {
            // Dropping an output whose writer is stuck on a full stdout pipe
            // still reports the dropped bytes to a writable stderr.
            use std::io::Write as _;

            let _serial = STDERR_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let mut full = FullStderr::on_stderr(false);
            install_test_log();
            let mut fds = [0; 2];
            // SAFETY: `fds` is valid storage for two new pipe descriptors.
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            // SAFETY: both descriptors were returned by `pipe2`.
            let (_reader, mut writer) =
                unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
            // SAFETY: `fcntl` takes a descriptor, a command and a size.
            let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) };
            assert!(size >= 4096);
            writer
                .write_all(&vec![1u8; size as usize])
                .expect("fill stdout");
            let output = Output::new(writer).expect("output");
            output
                .backlog()
                .write_all(&[b'x'; 8192])
                .expect("write console");
            std::thread::sleep(Duration::from_millis(50));
            drop(output);
            full.wait_for("bytes of console output dropped");
        }

        #[test]
        fn test_failed_install_reclaims_logger() {
            // A second `install` drops the refused logger, closing both its
            // file and prepared exit clone so the reader sees EOF.
            use std::io::Read as _;
            use std::os::fd::OwnedFd;
            use std::os::unix::net::UnixStream;

            install_test_log();
            let (mut reading, writing) = UnixStream::pair().expect("socket pair");
            let file = File::from(OwnedFd::from(writing));
            let refused = Logger::new("x", log::LevelFilter::Warn, Some(file)).install();
            assert!(refused.is_err());
            let mut buf = [0u8; 1];
            assert_eq!(reading.read(&mut buf).expect("read EOF"), 0);
        }

        #[cfg(target_arch = "x86_64")]
        #[test]
        fn test_console_log_frees_next_vm() {
            // With the built-in logger, a console diagnostic on a full old
            // stderr pipe does not block starting the next VM after stderr
            // is redirected, even while the old pipe stays full and unread.
            use std::io::{Read as _, Write as _};
            use std::sync::mpsc;

            let _serial = STDERR_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            install_test_log();
            let mut old = FullStderr::new();
            let full_dev = File::options()
                .write(true)
                .open("/dev/full")
                .expect("open /dev/full");
            let output = Output::new(full_dev).expect("output");
            output.backlog().write_all(b"lost").expect("write");
            drop(output);
            std::thread::sleep(Duration::from_millis(50));

            let open = FullStderr::on_stderr(false);
            let (started_tx, started_rx) = mpsc::channel();
            std::thread::spawn(move || {
                let image =
                    std::env::temp_dir().join(format!("lingcore-next-vm-{}", std::process::id()));
                std::fs::write(&image, test_bzimage()).expect("write kernel");
                let hv = KvmHv::new().expect("open /dev/kvm");
                let config = Config {
                    vcpus: 1,
                    payload: Payload::Kernel {
                        image: image.clone(),
                        initrd: None,
                        cmdline: String::new(),
                    },
                    memory: 16 << 20,
                    ..Default::default()
                };
                let mut machine = Machine::new(&hv, &config, Vec::new()).expect("assemble next VM");
                std::fs::remove_file(&image).expect("remove kernel");
                machine.start().expect("start next VM");
                machine.stop().expect("stop next VM");
                machine.wait().expect("wait next VM");
                let _ = started_tx.send(());
            });
            if started_rx.recv_timeout(Duration::from_secs(3)).is_err() {
                // Release old stderr so an unprotected `console-log` unwinds.
                let _ = old.reader.read_exact(&mut vec![0u8; old.size]);
                panic!("next VM blocked on old stderr held by console-log");
            }
            drop(open);
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )
))]
fn main() {
    use std::io::Write as _;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = imp::run(&args);
    // `process::exit` skips the stdout flush done on return from main, flush
    // it here.
    if let Err(err) = std::io::stdout().flush() {
        eprintln!("lingcore: failed to write to stdout: {err}");
        std::process::exit(2);
    }
    std::process::exit(code);
}

// `machine` layer only supports Linux on aarch64, x86_64 and riscv64 for
// now.
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )
)))]
fn main() {}
