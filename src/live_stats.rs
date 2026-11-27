//! Text output for the helper's interval counters.
use packetread::{
    decode::safe_text,
    helper::{is_permission_error, Frame},
    source::helper_path,
};
use std::{
    io::{self, BufReader, Read, Write},
    process::{Command, Stdio},
};

pub fn run(
    interface: &str,
    filter: Option<&str>,
    promiscuous: bool,
    samples: Option<u32>,
) -> io::Result<()> {
    let helper = helper_path()?;
    let mut command = Command::new(&helper);
    command.args(["--live-stats", "-i", interface]);
    if let Some(filter) = filter {
        command.args(["--filter", filter]);
    }
    if promiscuous {
        command.arg("--promiscuous");
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let input = child.stdout.take().expect("helper stdout is piped");
    let result = print_samples(
        &mut BufReader::new(input),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
        samples,
    );
    // A sample limit, a closed output pipe or a malformed frame ends capture.
    let _ = child.kill();
    child.wait()?;
    match result {
        // The reader of our output has seen enough, as in `live-stats | head`.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) if is_permission_error(&error.to_string()) => Err(io::Error::other(format!(
            "{error}. Grant capture permission once with: sudo setcap cap_net_raw=ep '{}'",
            helper.display().to_string().replace('\'', "'\\''")
        ))),
        result => result,
    }
}

fn print_samples(
    input: &mut impl Read,
    out: &mut impl Write,
    notices: &mut impl Write,
    mut remaining: Option<u32>,
) -> io::Result<()> {
    let mut first = true;
    loop {
        match Frame::read(input)? {
            Some(Frame::Traffic {
                ebpf,
                elapsed_ns,
                packets,
                wire_bytes,
                dropped,
            }) => {
                if first {
                    writeln!(
                        out,
                        "backend\tpackets\twire_bytes\tdropped\tpackets/s\twire_bytes/s"
                    )?;
                    first = false;
                }
                let seconds = elapsed_ns as f64 / 1e9;
                let backend = if ebpf { "ebpf" } else { "pcap" };
                writeln!(
                    out,
                    "{backend}\t{packets}\t{wire_bytes}\t{dropped}\t{:.1}\t{:.1}",
                    packets as f64 / seconds,
                    wire_bytes as f64 / seconds
                )?;
                out.flush()?;
                if let Some(count) = &mut remaining {
                    *count -= 1;
                    if *count == 0 {
                        return Ok(());
                    }
                }
            }
            Some(Frame::Notice(notice)) => {
                // Not worth failing over if stderr is closed.
                let _ = writeln!(notices, "packetread: {}", safe_text(&notice));
            }
            Some(Frame::Tick | Frame::Stats { .. }) => {}
            Some(Frame::Error(error)) => return Err(io::Error::other(error)),
            Some(Frame::Packet { .. }) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Unexpected packet during live statistics",
                ))
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Capture helper ended before the next sample",
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "backend\tpackets\twire_bytes\tdropped\tpackets/s\twire_bytes/s\n";

    fn sample(ebpf: bool, packets: u64, wire_bytes: u64, dropped: u64) -> Frame {
        Frame::Traffic {
            ebpf,
            elapsed_ns: 2_000_000_000,
            packets,
            wire_bytes,
            dropped,
        }
    }

    /// Output, notices and result of printing `frames`.
    fn print(frames: &[Frame], samples: Option<u32>) -> (String, String, io::Result<()>) {
        let mut wire = Vec::new();
        for frame in frames {
            frame.write(&mut wire).unwrap();
        }
        let (mut text, mut notices) = (Vec::new(), Vec::new());
        let result = print_samples(&mut wire.as_slice(), &mut text, &mut notices, samples);
        (
            String::from_utf8(text).unwrap(),
            String::from_utf8(notices).unwrap(),
            result,
        )
    }

    #[test]
    fn both_backends_report_the_same_rates_and_stop_after_requested_samples() {
        for (ebpf, backend) in [(false, "pcap"), (true, "ebpf")] {
            let frames = [
                sample(ebpf, 0, 0, 0),
                sample(ebpf, 3, 1500, 2),
                sample(ebpf, 9, 9, 9),
            ];
            let (text, _, result) = print(&frames, Some(2));
            result.unwrap();
            assert_eq!(
                text,
                format!(
                    "{HEADER}{backend}\t0\t0\t0\t0.0\t0.0\n{backend}\t3\t1500\t2\t1.5\t750.0\n"
                )
            );
        }
    }

    #[test]
    fn notices_go_to_the_side_channel_sanitized_and_idle_frames_are_skipped() {
        let frames = [
            Frame::Notice("eBPF off\x1b[31m".into()),
            Frame::Tick,
            Frame::Stats { dropped: 1 },
            sample(false, 1, 60, 0),
        ];
        let (text, notices, result) = print(&frames, Some(1));
        result.unwrap();
        assert_eq!(text, format!("{HEADER}pcap\t1\t60\t0\t0.5\t30.0\n"));
        assert!(notices.starts_with("packetread: eBPF off"), "{notices:?}");
        assert!(!notices.contains('\x1b'), "{notices:?}");
    }

    #[test]
    fn helper_errors_packets_and_an_early_end_stop_with_an_error() {
        let (_, _, result) = print(&[Frame::Error("No such device".into())], None);
        assert_eq!(result.unwrap_err().to_string(), "No such device");

        let packet = Frame::Packet {
            link: 1,
            timestamp_ns: 0,
            wire_len: 1,
            data: vec![0],
        };
        let (_, _, result) = print(&[packet], None);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);

        let (text, _, result) = print(&[sample(false, 1, 60, 0)], None);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(text.lines().count(), 2);
    }
}
