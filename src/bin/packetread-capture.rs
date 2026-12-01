//! Privileged capture helper. This is the only Packetread process that needs
//! `CAP_NET_RAW`. It streams packets or interval counters to the unprivileged
//! application over stdout (see `packetread::helper`). Packet decoding and
//! saving run in the application.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[path = "capture/ebpf.rs"]
mod ebpf;
#[path = "capture/rates.rs"]
mod rates;
#[cfg(windows)]
#[path = "capture/windows.rs"]
mod windows;

use packetread::helper::{write_packet, Frame};
use std::{
    io::{self, BufWriter, Write},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

const USAGE: &str =
    "usage: packetread-capture --list\n       packetread-capture -i IFACE [-i IFACE…] \
    [--filter BPF] [--snaplen 64..262144] [--promiscuous] [--live-stats]";

struct Options {
    interfaces: Vec<String>,
    filter: String,
    snaplen: i32,
    promiscuous: bool,
    live_stats: bool,
}

fn options(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut options = Options {
        interfaces: Vec::new(),
        filter: String::new(),
        snaplen: 65_535,
        promiscuous: false,
        live_stats: false,
    };
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "-i" => options.interfaces.push(value()?),
            "--filter" => options.filter = value()?,
            "--snaplen" => {
                options.snaplen = value()?
                    .parse()
                    .ok()
                    .filter(|n| (64..=262_144).contains(n))
                    .ok_or("invalid --snaplen")?
            }
            "--live-stats" => options.live_stats = true,
            "--promiscuous" => options.promiscuous = true,
            _ => return Err(format!("unknown argument: {arg}")),
        }
    }
    if options.interfaces.is_empty() || options.interfaces.len() > 32 {
        return Err("name 1–32 interfaces with -i".into());
    }
    if options.live_stats && options.interfaces.len() != 1 {
        return Err("Live statistics take exactly one interface".into());
    }
    Ok(options)
}

fn open(
    interface: &str,
    options: &Options,
    snaplen: i32,
) -> Result<pcap::Capture<pcap::Active>, pcap::Error> {
    let mut capture = pcap::Capture::from_device(interface)?
        .promisc(options.promiscuous)
        .snaplen(snaplen)
        .buffer_size(4 * 1024 * 1024)
        .timeout(20)
        .open()?
        .setnonblock()?;
    if !options.filter.trim().is_empty() {
        capture.filter(&options.filter, true)?;
    }
    Ok(capture)
}

/// The in-kernel counter, or a notice to the application saying why not.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn kernel_counter(
    capture: &pcap::Capture<pcap::Active>,
    interface: &str,
    out: &mut impl Write,
) -> io::Result<Option<rates::KernelTotals>> {
    match ebpf::KernelCounter::attach(capture, interface) {
        Ok(counter) => Ok(Some(Box::new(move || Ok(counter.totals()?)))),
        Err(reason) => {
            Frame::Notice(format!(
                "eBPF counter unavailable ({reason}); using libpcap"
            ))
            .write(out)?;
            Ok(None)
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "ebpf")))]
fn kernel_counter(
    _: &pcap::Capture<pcap::Active>,
    _: &str,
    _: &mut impl Write,
) -> io::Result<Option<rates::KernelTotals>> {
    Ok(None)
}

fn live_stats(options: &Options, out: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let interface = options.interfaces[0].as_str();
    if !options.filter.trim().is_empty() {
        // A capture filter decides what counts, and libpcap may evaluate it
        // on the captured bytes, so keep the full snapshot length.
        return rates::run(open(interface, options, options.snaplen)?, None, out);
    }
    // Only headers are counted: 64 bytes cover libpcap's link header and
    // VLAN length adjustments.
    let capture = open(interface, options, 64)?;
    let kernel = kernel_counter(&capture, interface, out)?;
    rates::run(capture, kernel, out)
}

// timeval fields are narrower than i64 on some targets.
#[allow(clippy::useless_conversion)]
fn capture(options: &Options, out: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    if options.live_stats {
        return live_stats(options, out);
    }
    let mut captures = Vec::new();
    for interface in &options.interfaces {
        captures.push(open(interface, options, options.snaplen)?);
    }
    let (mut last_write, mut last_stats) = (Instant::now(), Instant::now());
    loop {
        let mut idle = true;
        for capture in &mut captures {
            let link = capture.get_datalink().0;
            // A bounded burst per interface keeps a busy one from starving the rest.
            for _ in 0..64 {
                match capture.next_packet() {
                    Ok(packet) => {
                        idle = false;
                        write_packet(
                            out,
                            link,
                            i64::from(packet.header.ts.tv_sec) * 1_000_000_000
                                + i64::from(packet.header.ts.tv_usec) * 1000,
                            packet.header.len,
                            packet.data,
                        )?;
                    }
                    Err(pcap::Error::TimeoutExpired) => break,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        if last_stats.elapsed() >= Duration::from_millis(500) {
            let dropped = captures
                .iter_mut()
                .filter_map(|c| c.stats().ok())
                .map(|s| s.dropped)
                .sum();
            Frame::Stats { dropped }.write(out)?;
            last_stats = Instant::now();
            last_write = Instant::now();
        }
        if idle {
            if last_write.elapsed() >= Duration::from_millis(50) {
                Frame::Tick.write(out)?;
                last_write = Instant::now();
            }
            // A failed flush means the application is gone: stop capturing.
            out.flush()?;
            thread::sleep(Duration::from_millis(2));
        } else {
            last_write = Instant::now();
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_interface_names() -> std::collections::HashMap<String, String> {
    system_configuration::network_configuration::get_interfaces()
        .iter()
        .filter_map(|interface| {
            let id = interface.bsd_name()?.to_string();
            let name = interface.display_name()?.to_string();
            (!name.trim().is_empty()).then_some((id, name))
        })
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = BufWriter::new(io::stdout().lock());
    if args == ["--list"] {
        return match pcap::Device::list() {
            Ok(devices) => {
                #[cfg(target_os = "macos")]
                let mut names = macos_interface_names();
                for device in devices {
                    let description = device.desc.unwrap_or_default();
                    #[cfg(target_os = "macos")]
                    let description = names.remove(&device.name).unwrap_or_else(|| {
                        if description.is_empty() && device.flags.is_loopback() {
                            "Loopback".to_owned()
                        } else {
                            description
                        }
                    });
                    #[cfg(windows)]
                    let description = match windows::adapter_alias(&device.name) {
                        Some(alias) if description.is_empty() || description == alias => alias,
                        Some(alias) => format!("{alias} ({description})"),
                        None => description,
                    };
                    let description = description.replace(['\t', '\r', '\n'], " ");
                    let _ = writeln!(
                        out,
                        "{}\t{description}",
                        device.name.replace(['\t', '\n'], " ")
                    );
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("packetread-capture: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let result = match options(args.into_iter()) {
        Ok(options) => capture(&options, &mut out).map_err(|error| error.to_string()),
        Err(error) => {
            eprintln!("packetread-capture: {error}\n{USAGE}");
            Err(error)
        }
    };
    if let Err(error) = result {
        // Best effort: the reader may already have gone away.
        let _ = Frame::Error(error).write(&mut out);
        let _ = out.flush();
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
