# Distribution and releases

## Supported downloads

Choose the release asset whose filename ends with the suffix for your platform.

| Platform | Filename suffix | Native CI runner |
| --- | --- | --- |
| Linux x86-64 | `x86_64-unknown-linux-gnu.tar.gz` | `ubuntu-24.04` |
| Linux ARM64 | `aarch64-unknown-linux-gnu.tar.gz` | `ubuntu-24.04-arm` |
| macOS Apple silicon | `aarch64-apple-darwin.pkg` | `macos-15` |
| macOS Intel | `x86_64-apple-darwin.pkg` | `macos-15-intel` |
| Windows x64 | `x86_64-pc-windows-msvc.msi` | `windows-2022` |

The Linux release baseline is Ubuntu 24.04 with glibc 2.39 or newer and the libpcap runtime (`libpcap.so.0.8`). This includes Raspberry Pi devices running a compatible 64-bit OS. Build from source for older distributions.

## Install a prebuilt release

Use the [one-command installer for your platform](../README.md#install-or-update) from any directory. If you already have a checkout, you can also run `sh scripts/install.sh` on Linux or macOS, or `.\scripts\install.ps1` on x64 Windows. Both scripts select the matching asset from the latest stable release and verify it against `SHA256SUMS` before installation. For a specific release, use the manual instructions below.

To update, close Packetread and rerun the same script. It checks the version in the system installation directory, replaces the application and capture helper together, and reapplies Linux capture capabilities. A complete current installation needs only the checksum manifest to confirm its version. The scripts also leave a newer installed version in place.

### macOS

Download the `.pkg` for the chip shown in **About This Mac**. From the download directory, run `shasum -a 256 packetread-*-apple-darwin.pkg` and compare the digest with the entry for that filename in the release's `SHA256SUMS`. Open the package to install both executables in `/usr/local/bin`, then run `packetread --version` in Terminal. The package is unsigned and unnotarized.

Saved captures open immediately. Local live capture uses the system libpcap and requires access to `/dev/bpf*`. If your account lacks access, install Wireshark's **Install ChmodBPF.pkg** and log out and back in. [Wireshark's macOS installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html).

### Windows

Download the x64 `.msi`. From the download directory in PowerShell, run `Get-FileHash -Algorithm SHA256 .\packetread-*-pc-windows-msvc.msi` and compare the hash with the filename's entry in the release's `SHA256SUMS`. Open the MSI and approve the installation. It installs both executables in `%ProgramFiles%\Packetread` and adds the directory to the system `PATH`. Open a new terminal and run `packetread --version`. The MSI is unsigned. To uninstall, choose **Packetread** in **Settings → Apps → Installed apps**.

For local live capture, install Npcap separately and select **Install Npcap in WinPcap API-compatible Mode** so the helper can load `wpcap.dll`. Reading saved captures works without the driver. [Npcap download](https://npcap.com/#download) · [Npcap installation options](https://npcap.com/guide/npcap-users-guide.html).

### Linux

Run `uname -m` to choose the architecture. Download its `.tar.gz` archive and `SHA256SUMS` from the repository's **Releases** page. For version 0.1.1 on x86-64:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf packetread-0.1.1-x86_64-unknown-linux-gnu.tar.gz
sudo apt-get install libpcap0.8t64 libcap2-bin
sudo install -m755 packetread-0.1.1-x86_64-unknown-linux-gnu/packetread /usr/local/bin/packetread
sudo install -m755 packetread-0.1.1-x86_64-unknown-linux-gnu/packetread-capture /usr/local/bin/packetread-capture
packetread --version
```

Replace `x86_64` with `aarch64` for ARM64. The `apt-get` packages above apply to Ubuntu 24.04; other distributions use their own libpcap package names. Prebuilt binaries need the runtime package, while building from source requires `libpcap-dev` and `pkg-config`. The optional eBPF live counter (`cargo build --release --features ebpf`, Linux only) also needs a Clang with the BPF target (override its path with `BPF_CLANG`); the release archives are built with it. Building also needs a C compiler for the bundled Lua interpreter. Remote capture (`capture --remote`) uses the system `ssh` client.

Install both programs in the same directory. `packetread` is the application; `packetread-capture` is the small capture helper it starts for live traffic. For live capture, grant the capability to the **installed helper** only:

```sh
sudo setcap cap_net_raw=ep /usr/local/bin/packetread-capture
getcap /usr/local/bin/packetread-capture
packetread
```

To let `live-stats` count in the kernel with eBPF, grant `cap_net_raw,cap_bpf=ep` instead (Linux 5.8 and later). The installer script does this where it can.

The application itself never needs capture privileges and does not link libpcap; only the helper needs the libpcap runtime. Saved-file inspection requires no capture capability and no helper. File capabilities are not shipped in the archive: reapply them after replacing the installed binary during an upgrade. Each archive contains executable permissions, installation instructions, `Cargo.lock`, and `BUILD-INFO.txt` with the compiler, platform libraries, target, and source commit.

## CI and publishing

[The workflow](../.github/workflows/ci.yml) runs on branch pushes, pull requests, version-tag pushes, and manual dispatches. It:

1. Checks formatting, package/lockfile version consistency, and the release-version tests.
2. Runs Clippy and Rust tests and builds with `--locked` on each native runner.
3. Unpacks the Linux archives or installs the macOS and Windows packages, checks the installed version and helper, and reads synthetic PCAP and PCAPNG captures.
4. Uploads each package and its SHA-256 file as an Actions artifact, retained for 14 days.
5. On a pushed `v*` tag, verifies all five packages against their build checksums and publishes them with a combined `SHA256SUMS` to GitHub Releases.

Only the release job receives `contents: write`; branch and pull-request builds cannot publish. The built-in `GITHUB_TOKEN` is sufficient, with no personal access token needed. Third-party Actions are pinned to commits. The Rust compiler tracks the stable channel; `Cargo.lock` fixes dependency versions, but this is not a bit-for-bit reproducible-build guarantee.

To publish, first commit the project, including `.github/`, scripts, tests, fixtures, and `Cargo.lock`, to a GitHub repository with Actions enabled. For the current package version:

```sh
git tag -a v0.1.1 -m 'Release v0.1.1'
git push origin v0.1.1
```

For subsequent releases, update `package.version` in `Cargo.toml`, run `cargo check` to update the root package entry in `Cargo.lock`, and commit both before tagging. The tag must exactly equal `v` plus the manifest version; mismatches fail before building. A version such as `0.2.0-rc.1` produces a GitHub prerelease.

Manual dispatch builds downloadable artifacts without publishing. Existing published releases are not overwritten. If an upload fails after creating a draft, inspect/delete that incomplete draft before rerunning the release job. Automatically generated release notes accompany the assets. GitHub CLI documents the [release creation and upload behavior](https://cli.github.com/manual/gh_release_create).

## Reproduce packaging locally

On macOS, use Python 3.11+ and the native `pkgbuild` and `productbuild` tools. From the repository root on Apple silicon, run the following commands. For Intel, substitute `x86_64-apple-darwin` in both commands.

```sh
cargo build --locked --release --target aarch64-apple-darwin
python3 scripts/package-installer.py aarch64-apple-darwin
```

On Windows x64, install Python 3.11+ and WiX Toolset 3.14. Set `WIX` to the WiX installation directory and `LIBPCAP_LIBDIR` to the Npcap SDK's `Lib\x64` directory. From the repository root in PowerShell, run the following commands. Both platforms write the installer and its checksum to `dist/`.

```powershell
cargo build --locked --release --target x86_64-pc-windows-msvc
python scripts/package-installer.py x86_64-pc-windows-msvc
```

On a native Linux machine with Rust, Python 3.11+, libpcap development files, and GNU tar/coreutils:

```sh
cargo build --locked --release --target x86_64-unknown-linux-gnu
bash scripts/package-release.sh x86_64-unknown-linux-gnu
python3 -m unittest discover -s tests -p 'test_release.py'
```

Use `aarch64-unknown-linux-gnu` on an ARM64 machine. The script rejects mismatched host/target architectures and stale manifest/lockfile versions. Files are written to the ignored `dist/` directory. Local packages use the local system's glibc/libpcap versions, recorded in `BUILD-INFO.txt`; the Ubuntu 24.04 baseline applies to GitHub runner builds.
