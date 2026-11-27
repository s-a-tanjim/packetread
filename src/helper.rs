//! Wire protocol between the unprivileged application and the
//! `packetread-capture` helper, the only process that opens capture devices.
//!
//! The helper writes frames to its stdout: one kind byte, a little-endian
//! `u32` body length, then the body. The application treats the stream as
//! untrusted input and bounds every frame.
use crate::offline::MAX_PACKET_BYTES;
use std::io::{self, Read, Write};

#[cfg(not(windows))]
pub const HELPER_NAME: &str = "packetread-capture";
#[cfg(windows)]
pub const HELPER_NAME: &str = "packetread-capture.exe";
/// Overrides the helper location (default: next to the running executable).
pub const HELPER_ENV: &str = "PACKETREAD_CAPTURE_HELPER";
const MAX_FRAME: usize = MAX_PACKET_BYTES + 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Packet {
        link: i32,
        timestamp_ns: i64,
        wire_len: u32,
        data: Vec<u8>,
    },
    /// Packets dropped by the kernel, summed over all interfaces.
    Stats { dropped: u32 },
    /// Counts observed during one sampling interval.
    Traffic {
        ebpf: bool,
        elapsed_ns: u64,
        packets: u64,
        wire_bytes: u64,
        /// Packets the kernel discarded before they could be counted.
        dropped: u64,
    },
    /// A non-fatal remark for the user, such as why a backend was not used.
    Notice(String),
    /// A fatal capture error; the helper exits after sending it.
    Error(String),
    /// Sent while idle so the reader can notice cancellation.
    Tick,
}

/// libpcap reports a missing capture capability only as text.
pub fn is_permission_error(message: &str) -> bool {
    ["CAP_NET_RAW", "permission", "not permitted"]
        .iter()
        .any(|hint| message.contains(hint))
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid frame from capture helper",
    )
}

/// Text longer than a frame is cut short so the reader still receives it.
fn write_text(out: &mut impl Write, kind: u8, text: &str) -> io::Result<()> {
    let bytes = &text.as_bytes()[..text.len().min(MAX_FRAME)];
    header(out, kind, bytes.len())?;
    out.write_all(bytes)
}

fn read_text(input: &mut impl Read, length: usize) -> io::Result<String> {
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn header(out: &mut impl Write, kind: u8, len: usize) -> io::Result<()> {
    if len > MAX_FRAME {
        return Err(invalid());
    }
    out.write_all(&[kind])?;
    out.write_all(&(len as u32).to_le_bytes())
}

/// Write a borrowed libpcap packet before advancing the capture handle.
pub fn write_packet(
    out: &mut impl Write,
    link: i32,
    timestamp_ns: i64,
    wire_len: u32,
    data: &[u8],
) -> io::Result<()> {
    header(out, 0, 16 + data.len())?;
    out.write_all(&link.to_le_bytes())?;
    out.write_all(&timestamp_ns.to_le_bytes())?;
    out.write_all(&wire_len.to_le_bytes())?;
    out.write_all(data)
}

impl Frame {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Packet {
                link,
                timestamp_ns,
                wire_len,
                data,
            } => write_packet(out, *link, *timestamp_ns, *wire_len, data),
            Self::Stats { dropped } => {
                header(out, 1, 4)?;
                out.write_all(&dropped.to_le_bytes())
            }
            Self::Error(message) => write_text(out, 2, message),
            Self::Notice(message) => write_text(out, 5, message),
            Self::Tick => header(out, 3, 0),
            Self::Traffic {
                ebpf,
                elapsed_ns,
                packets,
                wire_bytes,
                dropped,
            } => {
                header(out, 4, 33)?;
                out.write_all(&[u8::from(*ebpf)])?;
                for n in [elapsed_ns, packets, wire_bytes, dropped] {
                    out.write_all(&n.to_le_bytes())?;
                }
                Ok(())
            }
        }
    }

    /// Returns `None` at a clean end of stream.
    pub fn read(input: &mut impl Read) -> io::Result<Option<Self>> {
        fn bytes<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
            let mut buf = [0; N];
            input.read_exact(&mut buf)?;
            Ok(buf)
        }
        let mut kind = [0];
        if input.read(&mut kind)? == 0 {
            return Ok(None);
        }
        let length = u32::from_le_bytes(bytes(input)?) as usize;
        Ok(Some(match (kind[0], length) {
            (0, 16..=MAX_FRAME) => {
                let link = i32::from_le_bytes(bytes(input)?);
                let timestamp_ns = i64::from_le_bytes(bytes(input)?);
                let wire_len = u32::from_le_bytes(bytes(input)?);
                let mut data = vec![0; length - 16];
                input.read_exact(&mut data)?;
                Self::Packet {
                    link,
                    timestamp_ns,
                    wire_len,
                    data,
                }
            }
            (1, 4) => Self::Stats {
                dropped: u32::from_le_bytes(bytes(input)?),
            },
            (2, 0..=MAX_FRAME) => Self::Error(read_text(input, length)?),
            (5, 0..=MAX_FRAME) => Self::Notice(read_text(input, length)?),
            (3, 0) => Self::Tick,
            (4, 33) => {
                let backend = bytes::<1>(input)?[0];
                let elapsed_ns = u64::from_le_bytes(bytes(input)?);
                if backend > 1 || elapsed_ns == 0 {
                    return Err(invalid());
                }
                Self::Traffic {
                    ebpf: backend == 1,
                    elapsed_ns,
                    packets: u64::from_le_bytes(bytes(input)?),
                    wire_bytes: u64::from_le_bytes(bytes(input)?),
                    dropped: u64::from_le_bytes(bytes(input)?),
                }
            }
            _ => return Err(invalid()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_bad_input_is_rejected() {
        let frames = [
            Frame::Packet {
                link: 1,
                timestamp_ns: 1_700_000_000_000_000_001,
                wire_len: 90,
                data: vec![1, 2, 3],
            },
            Frame::Stats { dropped: 7 },
            Frame::Traffic {
                ebpf: true,
                elapsed_ns: 1_000_000_000,
                packets: 0,
                wire_bytes: 0,
                dropped: 9,
            },
            Frame::Notice("counting with libpcap".into()),
            Frame::Error("no permission".into()),
            Frame::Tick,
        ];
        let mut wire = Vec::new();
        frames
            .iter()
            .for_each(|frame| frame.write(&mut wire).unwrap());
        let mut input = &wire[..];
        for frame in &frames {
            assert_eq!(Frame::read(&mut input).unwrap().as_ref(), Some(frame));
        }
        assert_eq!(Frame::read(&mut input).unwrap(), None);
        for bad in [
            &[9, 0, 0, 0, 0][..],         // unknown kind
            &[0, 4, 0, 0, 0, 1, 2, 3, 4], // packet without a header
            &[0, 0xff, 0xff, 0xff, 0x7f], // oversized
            &[3, 1, 0, 0, 0, 0],          // tick with a body
            &[4, 25, 0, 0, 0],            // wrong sample length
            &[1, 4, 0],                   // truncated
        ] {
            assert!(Frame::read(&mut &bad[..]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn overlong_text_is_cut_to_one_frame_instead_of_failing() {
        let mut wire = Vec::new();
        Frame::Error("x".repeat(MAX_FRAME + 10))
            .write(&mut wire)
            .unwrap();
        assert_eq!(
            Frame::read(&mut wire.as_slice()).unwrap(),
            Some(Frame::Error("x".repeat(MAX_FRAME)))
        );
    }

    #[test]
    fn recognises_libpcap_permission_errors() {
        assert!(is_permission_error("socket: Operation not permitted"));
        assert!(!is_permission_error("No such device exists"));
    }

    #[test]
    fn rejects_invalid_counter_metadata_in_a_complete_frame() {
        let mut wire = Vec::new();
        Frame::Traffic {
            ebpf: false,
            elapsed_ns: 1,
            packets: 0,
            wire_bytes: 0,
            dropped: 0,
        }
        .write(&mut wire)
        .unwrap();
        for (index, value) in [(5, 2), (6, 0)] {
            let mut malformed = wire.clone();
            malformed[index] = value;
            assert_eq!(
                Frame::read(&mut malformed.as_slice()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
