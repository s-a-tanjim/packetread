//! Opt-in Linux fast path for live-stats (the `ebpf` feature). The socket owns
//! the program after attachment.
use aya::{
    maps::{MapData, PerCpuArray},
    programs::SocketFilter,
    EbpfLoader,
};
use pcap::{Active, Capture, Device, Linktype};
use rustix::net::{sockopt, AddressFamily, SocketType};
use std::{error::Error, ffi::c_void, os::fd::BorrowedFd};

/// The error with its causes: aya keeps the OS reason (such as a missing
/// CAP_BPF) in the source chain.
fn describe<E: Error>(error: E) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        // aya repeats some messages at each level.
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(&format!(": {cause_text}"));
        }
        source = cause.source();
    }
    text
}

pub(super) struct KernelCounter(PerCpuArray<MapData, [u64; 2]>);

impl KernelCounter {
    /// Replaces the socket's filter with the counting program. On failure the
    /// handle is still usable by libpcap and the error says why.
    pub(super) fn attach(capture: &Capture<Active>, interface: &str) -> Result<Self, String> {
        if capture.get_datalink() != Linktype::ETHERNET {
            return Err("the interface is not native Ethernet".into());
        }
        unsafe extern "C" {
            fn pcap_fileno(capture: *mut c_void) -> i32;
        }
        // Some non-network libpcap sources have no fd. Capture::as_fd panics
        // in that case, so check the result before borrowing it.
        let fd = unsafe { pcap_fileno(capture.as_ptr().cast()) };
        if fd < 0 {
            return Err("the capture source has no socket".into());
        }
        // SAFETY: libpcap owns the descriptor for the lifetime of capture.
        let socket = unsafe { BorrowedFd::borrow_raw(fd) };
        if sockopt::socket_domain(socket).ok() != Some(AddressFamily::PACKET)
            || sockopt::socket_type(socket).ok() != Some(SocketType::RAW)
        {
            return Err("the capture source is not a raw packet socket".into());
        }
        let loopback = Device::list()
            .map_err(describe)?
            .iter()
            .any(|device| device.name == interface && device.flags.is_loopback());
        let mut bpf = EbpfLoader::new()
            .override_global("loopback", &u32::from(loopback), true)
            .load(aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/traffic.o"
            )))
            .map_err(describe)?;
        let totals = bpf
            .take_map("totals_map")
            .ok_or("the counter map is missing")?;
        let totals = PerCpuArray::try_from(totals).map_err(describe)?;
        let program: &mut SocketFilter = bpf
            .program_mut("count_traffic")
            .ok_or("the counter program is missing")?
            .try_into()
            .map_err(describe::<aya::programs::ProgramError>)?;
        program.load().map_err(describe)?;
        // Check that counters can be read before replacing the socket filter.
        totals.get(&0, 0).map_err(describe)?;
        program.attach(socket).map_err(describe)?;
        Ok(Self(totals))
    }

    pub(super) fn totals(&self) -> Result<[u64; 2], aya::maps::MapError> {
        let mut total = [0u64; 2];
        for cpu in self.0.get(&0, 0)?.iter() {
            total[0] = total[0].wrapping_add(cpu[0]);
            total[1] = total[1].wrapping_add(cpu[1]);
        }
        Ok(total)
    }
}
