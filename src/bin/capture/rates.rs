//! Interval counters for live-stats: one `Frame::Traffic` per second.
use packetread::helper::Frame;
use pcap::{Active, Capture};
use std::{
    error::Error,
    io::Write,
    thread,
    time::{Duration, Instant},
};

const INTERVAL: Duration = Duration::from_secs(1);

/// Cumulative `[packets, wire bytes]` counted in the kernel.
pub(super) type KernelTotals = Box<dyn Fn() -> Result<[u64; 2], Box<dyn Error>>>;

/// Turns cumulative totals into per-interval frames.
struct Reporter {
    since: Instant,
    totals: [u64; 2],
    dropped: u32,
}

impl Reporter {
    fn report(
        &mut self,
        out: &mut impl Write,
        ebpf: bool,
        totals: [u64; 2],
        dropped: u32,
    ) -> std::io::Result<()> {
        let now = Instant::now();
        Frame::Traffic {
            ebpf,
            // The reader rejects an empty interval.
            elapsed_ns: ((now - self.since).as_nanos() as u64).max(1),
            packets: totals[0].wrapping_sub(self.totals[0]),
            wire_bytes: totals[1].wrapping_sub(self.totals[1]),
            dropped: u64::from(dropped.wrapping_sub(self.dropped)),
        }
        .write(out)?;
        // A failed flush means the application is gone: stop counting.
        out.flush()?;
        (self.since, self.totals, self.dropped) = (now, totals, dropped);
        Ok(())
    }
}

/// Counts with `kernel` when given, otherwise from libpcap packet headers.
pub(super) fn run(
    mut capture: Capture<Active>,
    kernel: Option<KernelTotals>,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let mut reporter = Reporter {
        since: Instant::now(),
        totals: [0; 2],
        dropped: 0,
    };

    if let Some(kernel) = kernel {
        loop {
            thread::sleep(INTERVAL);
            // The program passes nothing to the socket, so this only empties
            // what was queued before attachment and surfaces interface errors.
            loop {
                match capture.next_packet() {
                    Ok(_) => {}
                    Err(pcap::Error::TimeoutExpired) => break,
                    Err(error) => return Err(error.into()),
                }
            }
            // Counting happens before the socket queue, so nothing is dropped.
            reporter.report(out, true, kernel()?, 0)?;
        }
    }

    let mut totals = [0u64; 2];
    let mut next = reporter.since + INTERVAL;
    loop {
        match capture.next_packet() {
            Ok(packet) => {
                totals[0] = totals[0].wrapping_add(1);
                totals[1] = totals[1].wrapping_add(u64::from(packet.header.len));
            }
            Err(pcap::Error::TimeoutExpired) => thread::sleep(Duration::from_millis(2)),
            Err(error) => return Err(error.into()),
        }
        if Instant::now() >= next {
            // libpcap's drop count is cumulative; keep the last one if it fails.
            let dropped = capture
                .stats()
                .map_or(reporter.dropped, |stats| stats.dropped);
            reporter.report(out, false, totals, dropped)?;
            next = reporter.since + INTERVAL;
        }
    }
}
