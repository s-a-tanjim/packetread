# Packetread

A terminal packet inspector: packet table, protocol tree and hex view, with mouse support.

[![Play the Packetread demo on asciinema](docs/assets/demo-preview.svg)](https://asciinema.org/a/5raMQ7B0lnQhv185)

## Install or update

Run the same install command again to update Packetread and its capture helper to the latest stable release. If you already have that version, the script reports it before downloading the package or requesting administrator privileges.

**Linux and macOS** users can run the same command. It selects the release for x86-64 or ARM64, verifies its SHA-256 checksum, and uses `sudo` to install into `/usr/local/bin`.

```sh
curl -fsSL https://raw.githubusercontent.com/s-a-tanjim/packetread/master/scripts/install.sh | sh
```

**Windows x64** users can install or update from any PowerShell window.

```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/s-a-tanjim/packetread/master/scripts/install.ps1')))
```

The script downloads and verifies the latest MSI, then prompts for administrator approval. To install directly from a release download on Windows or macOS, choose the matching file. [GitHub Releases](https://github.com/s-a-tanjim/packetread/releases).

| Platform | Installer filename ends in |
| --- | --- |
| Windows x64 | `x86_64-pc-windows-msvc.msi` |
| Mac with Apple silicon | `aarch64-apple-darwin.pkg` |
| Mac with Intel processor | `x86_64-apple-darwin.pkg` |

Open the installer, then open a new terminal and run `packetread --version`. You can open saved captures immediately. For local live capture, Windows needs Npcap in WinPcap API-compatible mode and macOS needs access to its BPF devices. [Driver setup and checksum verification](docs/DISTRIBUTION.md#install-a-prebuilt-release).

The Linux builds target Ubuntu 24.04 or compatible distributions. The Linux installer grants live-capture capabilities to the capture helper.

Or build from source on Linux (needs Rust, `build-essential`, `pkg-config` and `libpcap-dev`):

```sh
git clone https://github.com/s-a-tanjim/packetread.git
cd packetread
cargo build --release
./target/release/packetread open tests/fixtures/demo.pcap
```

That opens a sample capture from the repository. The build is not on your `PATH`, so either keep the `./target/release/` prefix on the commands below or copy `packetread` and `packetread-capture` from `target/release/` into a directory that is. Live capture also needs a one-time `sudo setcap cap_net_raw=ep target/release/packetread-capture`, repeated after each rebuild.

## Use

```sh
packetread                          # open the interface, then click Open or Interfaces
packetread open traffic.pcap        # inspect a saved capture
packetread capture -i eth0          # capture live traffic
packetread live-stats -i eth0 --samples 10  # print ten one-second traffic samples
packetread summary traffic.pcap     # print a summary without the interface
packetread stats traffic.pcap --rank-by packets --direction received --top 10
```

Use `packetread interfaces` to find the local interface name. `live-stats` counts libpcap (or Npcap) packet headers and reports the packets the kernel dropped before they could be counted. Linux builds with the opt-in `ebpf` feature, including the release archives, count unfiltered Ethernet traffic in the kernel instead when the helper also has `CAP_BPF`. The output includes the active backend, packet, wire-byte and drop counts, and rates.

Press `S` for the Stats tab: busiest addresses, conversations, protocols and TCP issues. Open an address to see its conversations, then a stream to inspect its packets; `S` brings you back.

Press `?` for help and `q` to quit. Run `packetread --help` for every command.

More: [full usage reference](docs/USAGE.md) · [installation and releases](docs/DISTRIBUTION.md)
