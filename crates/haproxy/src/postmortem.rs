//! What `show dev` says about the machine and the process, gathered at start:
//! most of it cannot be read once the process has moved to its `chroot`.
//! C: debug.c: feed_post_mortem, feed_post_mortem_linux,
//! debug_parse_cli_show_dev

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _};

use hap_core::{features, version};
use hap_proxy::Developer;
use nix::sys::resource::{RLIM_INFINITY, Resource, getrlimit};
use nix::sys::utsname::uname;
use nix::unistd::{Gid, Uid};

use crate::output;

/// The room C has for a name.
const NAME: usize = 63;

/// `MAX_LINES_TO_READ`
const RELEASE_LINES: usize = 32;

#[derive(Debug, Default, Clone, Copy)]
struct Limit {
    soft: u64,
    hard: u64,
}

fn limit(of: Resource) -> Limit {
    let (soft, hard) = getrlimit(of).unwrap_or((0, 0));
    Limit { soft, hard }
}

/// What is read before the process changes.
pub struct Boot {
    uid: u32,
    gid: u32,
    capabilities: Option<String>,
    files: Limit,
    memory: Limit,
    /// `/proc/self/status`, which tells the capabilities later too.
    status: Option<File>,
    platform: String,
    node_name: Vec<u8>,
    distro: Vec<u8>,
}

fn cut(text: &str, at: usize) -> &str {
    let mut end = at.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The first line of a file, `None` when there is none or it is empty.
fn first_line(path: &str) -> Option<String> {
    let text = fs::read(path).ok()?;
    let line = text.split(|&c| c == b'\n').next()?;
    let line = String::from_utf8_lossy(line);
    let line = line.trim_end_matches('\r');
    (!line.is_empty()).then(|| cut(line, NAME).to_owned())
}

/// The lines of `CapEff`, `CapPrm` and `CapInh` as `show dev` has them.
fn capabilities(status: &mut File) -> Option<String> {
    let mut text = String::new();
    status.rewind().ok()?;
    status.read_to_string(&mut text).ok()?;
    let mut out = String::new();
    for name in ["CapEff", "CapPrm", "CapInh"] {
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))?;
        let _ = writeln!(out, "  \t{name}: 0x{}", value.trim());
    }
    Some(out)
}

/// The `PRETTY_NAME` of the distribution.
fn distribution() -> String {
    let Ok(text) = fs::read("/etc/os-release").or_else(|_| fs::read("/usr/lib/os-release")) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&text);
    for line in text.split_inclusive('\n').take(RELEASE_LINES) {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            // C reads the line into a buffer of 64 bytes.
            let rest = cut(rest, NAME - "PRETTY_NAME=".len());
            let rest = rest.strip_suffix('\n').unwrap_or(rest);
            let rest = rest.strip_prefix('"').unwrap_or(rest);
            return rest.strip_suffix('"').unwrap_or(rest).to_owned();
        }
    }
    String::new()
}

/// What `/proc/cpuinfo` says of the first processor.
#[derive(Debug, Default, PartialEq)]
struct Processor {
    vendor: String,
    name: String,
    model: String,
    virtual_machine: &'static str,
    /// `machine` of MIPS, which stands in for a model of the machine.
    machine: String,
}

/// `strtoul()` with base 0, of a value of `/proc/cpuinfo`.
fn number(text: &str) -> u32 {
    let (digits, base) = match text.strip_prefix("0x") {
        Some(hex) => (hex, 16),
        None => (text, 10),
    };
    let end = digits
        .find(|c: char| !c.is_digit(base))
        .unwrap_or(digits.len());
    u32::from_str_radix(&digits[..end], base).unwrap_or(0)
}

fn processor(cpuinfo: &str, hardware_vendor: &str) -> Processor {
    let mut found = Processor {
        virtual_machine: "no",
        ..Processor::default()
    };
    // Of ARM: implementer, architecture, variant, part, revision.
    let mut arm = [0; 5];
    // Of x86: family, model, stepping.
    let mut x86 = [0; 3];
    let (mut system, mut model) = (String::new(), String::new());
    for line in cpuinfo.lines().take_while(|line| !line.is_empty()) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim_start_matches([' ', '\t']);
        let text = || cut(value, NAME).to_owned();
        match key.trim_end_matches([' ', '\t']) {
            "CPU implementer" => arm[0] = number(value),
            "CPU architecture" => arm[1] = number(value),
            "CPU variant" => arm[2] = number(value),
            "CPU part" => arm[3] = number(value),
            "CPU revision" => arm[4] = number(value),
            "cpu family" => x86[0] = number(value),
            "model" => x86[1] = number(value),
            "stepping" => x86[2] = number(value),
            "vendor_id" => found.vendor = text(),
            "model name" => found.name = text(),
            "flags" if value.contains("hypervisor") => {
                found.virtual_machine = if hardware_vendor.starts_with("QEMU") {
                    "qemu"
                } else if hardware_vendor.starts_with("VMware") {
                    "vmware"
                } else {
                    "yes"
                };
            }
            "system type" => system = text(),
            "machine" => found.machine = text(),
            "cpu model" => model = text(),
            _ => {}
        }
    }
    if !system.is_empty() {
        found.name = system;
    }
    let mut add = |part: String| {
        if !model.is_empty() {
            model.push(' ');
        }
        model.push_str(&part);
    };
    let [implementer, architecture, variant, part, revision] = arm;
    if implementer != 0 {
        add(format!("Impl {implementer:#02x}"));
    }
    if x86[0] != 0 {
        add(format!("Fam {}", x86[0]));
    }
    if x86[1] != 0 {
        add(format!("Model {}", x86[1]));
    }
    if x86[2] != 0 {
        add(format!("Step {}", x86[2]));
    }
    if architecture != 0 {
        add(format!("Arch {architecture}"));
    }
    if part != 0 {
        add(format!("Part {part:#03x}"));
    }
    if variant != 0 || revision != 0 {
        add(format!("r{variant}p{revision}"));
    }
    found.model = cut(&model, NAME).to_owned();
    found
}

/// The lines of `Platform info:` up to the operating system.
fn hardware() -> Vec<(&'static str, String)> {
    let dmi = |name: &str| first_line(&format!("/sys/class/dmi/id/{name}")).unwrap_or_default();
    let vendor = dmi("sys_vendor");
    let mut family = dmi("product_family");
    if family == vendor {
        family.clear();
    }
    let mut product = dmi("product_name");
    if product == vendor || product == family {
        product.clear();
    }
    let mut board_vendor = dmi("board_vendor");
    if board_vendor == vendor {
        board_vendor.clear();
    }
    let new = |name: &String| {
        !name.is_empty() && ![&board_vendor, &vendor, &family, &product].contains(&name)
    };
    let board = first_line("/sys/firmware/devicetree/base/model")
        .filter(new)
        .or_else(|| Some(dmi("board_name")).filter(new))
        .unwrap_or_default();
    let init = first_line("/proc/2/status");
    let container = match init.as_deref() {
        Some("Name:\tkthreadd" | "Name:\tkeventd") => "no",
        _ if fs::metadata("/.dockerenv").is_ok() => "docker",
        _ => "yes",
    };
    let cpu = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .map(|text| processor(&text, &vendor));
    let cpu = cpu.unwrap_or_default();
    if product.is_empty() {
        product.clone_from(&cpu.machine);
    }
    vec![
        ("machine vendor", vendor),
        ("machine family", family),
        ("machine model", product),
        ("board vendor", board_vendor),
        ("board model", board),
        ("soc vendor", cpu.vendor),
        ("soc model", cpu.name),
        ("cpu model", cpu.model),
        ("virtual machine", cpu.virtual_machine.to_owned()),
        ("container", container.to_owned()),
    ]
}

impl Boot {
    pub fn take() -> Boot {
        let mut status = File::open("/proc/self/status").ok();
        let system = uname().ok();
        let mut platform = String::new();
        let mut lines = if system.as_ref().is_some_and(|u| u.sysname() == "Linux") {
            hardware()
        } else {
            Vec::new()
        };
        if let Some(u) = &system {
            let text = |part: &std::ffi::OsStr| part.to_string_lossy().into_owned();
            lines.push(("OS name", text(u.sysname())));
            lines.push(("OS release", text(u.release())));
            lines.push(("OS version", text(u.version())));
            lines.push(("OS architecture", text(u.machine())));
        }
        for (name, value) in lines {
            if !value.is_empty() {
                let _ = writeln!(platform, "  {name}: {value}");
            }
        }
        Boot {
            uid: Uid::effective().as_raw(),
            gid: Gid::effective().as_raw(),
            capabilities: status.as_mut().and_then(capabilities),
            files: limit(Resource::RLIMIT_NOFILE),
            memory: limit(Resource::RLIMIT_DATA),
            status,
            platform,
            node_name: system.map_or_else(Vec::new, |u| u.nodename().as_encoded_bytes().to_vec()),
            distro: distribution().into_bytes(),
        }
    }

    /// The report, once the process is who it stays.
    pub fn report(&mut self) -> Developer {
        let mut head = format!(
            "HAProxy version {}\nFeatures:\n  {}\nBuild options:\n",
            version::version(),
            features::list()
        );
        for option in output::build_options() {
            let _ = writeln!(head, "  {option}");
        }
        head.push_str("Platform info:\n");
        head.push_str(&self.platform);

        let arguments: Vec<_> = std::env::args_os().collect();
        // C keeps their number in a byte.
        let kept = arguments.len() % 256;
        let mut tail =
            format!("Process info:\n  pid: {}\n  cmdline: ", std::process::id()).into_bytes();
        for argument in &arguments[..kept] {
            tail.extend_from_slice(argument.as_encoded_bytes());
            tail.push(b' ');
        }
        tail.push(b'\n');
        let mut out = String::new();
        match &self.capabilities {
            Some(lines) => {
                out.push_str("  boot capabilities:\n");
                out.push_str(lines);
            }
            None => out.push_str("  capget() failed at boot with: ENOENT.\n"),
        }
        if let Some(lines) = self.status.as_mut().and_then(capabilities) {
            out.push_str("  runtime capabilities:\n");
            out.push_str(&lines);
        }
        let mut row = |name: &str, boot: &str, run: &str| {
            let _ = writeln!(out, "  {name:<22}  {boot:<11}  {run:<11} ");
        };
        row("identity:", "-boot-", "-runtime-");
        let identity = |id: u32| id.cast_signed().to_string();
        row(
            "    uid:",
            &identity(self.uid),
            &identity(Uid::effective().as_raw()),
        );
        row(
            "    gid:",
            &identity(self.gid),
            &identity(Gid::effective().as_raw()),
        );
        row("limits:", "-boot-", "-runtime-");
        let shown = |value: u64| match value {
            0 | RLIM_INFINITY => "unlimited".to_owned(),
            n => n.to_string(),
        };
        let files = limit(Resource::RLIMIT_NOFILE);
        let memory = limit(Resource::RLIMIT_DATA);
        row(
            "    fd limit (soft):",
            &shown(self.files.soft),
            &shown(files.soft),
        );
        row(
            "    fd limit (hard):",
            &shown(self.files.hard),
            &shown(files.hard),
        );
        row(
            "    ram limit (soft):",
            &shown(self.memory.soft),
            &shown(memory.soft),
        );
        row(
            "    ram limit (hard):",
            &shown(self.memory.hard),
            &shown(memory.hard),
        );
        tail.extend_from_slice(out.as_bytes());
        Developer {
            head: head.into_bytes(),
            node_name: self.node_name.clone(),
            distro: self.distro.clone(),
            tail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_processor_of_x86_is_read() {
        let found = processor(
            "vendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 207\nmodel name\t: Xeon\n\
             stepping\t: 2\nflags\t\t: fpu hypervisor\n\nvendor_id\t: other\n",
            "QEMU",
        );
        assert_eq!(found.vendor, "GenuineIntel");
        assert_eq!(found.name, "Xeon");
        assert_eq!(found.model, "Fam 6 Model 207 Step 2");
        assert_eq!(found.virtual_machine, "qemu");
    }
}
