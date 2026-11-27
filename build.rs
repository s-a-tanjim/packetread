use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/bin/capture/traffic.bpf.c");
    println!("cargo:rerun-if-env-changed=BPF_CLANG");
    // Only the opt-in Linux eBPF counter needs clang.
    if env::var_os("CARGO_FEATURE_EBPF").is_none()
        || env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
    {
        return;
    }

    let clang = env::var_os("BPF_CLANG").unwrap_or_else(|| "clang".into());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    // Resolve the Linux UAPI headers using the host's normal multiarch include
    // paths. The second pass emits BPF instructions in the target byte order.
    let headers = Command::new(&clang)
        .args(["-E", "-P", "src/bin/capture/traffic.bpf.c", "-o"])
        .arg(out.join("traffic.i"))
        .status()
        .expect("the ebpf feature requires clang with the BPF target (or set BPF_CLANG)");
    assert!(
        headers.success(),
        "could not preprocess the Linux BPF headers"
    );
    let target = if env::var("CARGO_CFG_TARGET_ENDIAN").as_deref() == Ok("big") {
        "bpfeb"
    } else {
        "bpfel"
    };
    let compiled = Command::new(clang)
        .args(["-target", target, "-O2", "-c"])
        .arg(out.join("traffic.i"))
        .arg("-o")
        .arg(out.join("traffic.o"))
        .status()
        .expect("could not run clang for the BPF target");
    assert!(compiled.success(), "could not compile the socket filter");
}
