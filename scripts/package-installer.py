#!/usr/bin/env python3
"""Build a native Packetread installer from a locked, target-specific release build."""
import hashlib
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Windows", "amd64"): "x86_64-pc-windows-msvc",
}


def build_pkg(binaries, version, work, output):
    payload = work / "payload"
    (payload / "bin").mkdir(parents=True)
    for name in ("packetread", "packetread-capture"):
        shutil.copy2(binaries / name, payload / "bin" / name)
    docs = payload / "share/doc/packetread"
    docs.mkdir(parents=True)
    shutil.copy2(ROOT / "LICENSE", docs)
    component = work / "payload.pkg"
    subprocess.run([
        "pkgbuild", "--root", payload, "--install-location", "/usr/local",
        "--identifier", "io.github.s-a-tanjim.packetread", "--version", version,
        "--ownership", "recommended", component,
    ], check=True)
    requirements = work / "requirements.plist"
    requirements.write_bytes(plistlib.dumps({"arch": [platform.machine()]}))
    subprocess.run([
        "productbuild", "--product", requirements, "--package", component, output,
    ], check=True)


def build_msi(binaries, version, work, output):
    wix = Path(os.environ["WIX"]) / "bin"
    # Windows Installer compares the first three numeric fields. Keep the full
    # Cargo version in the filename and in the installed application's output.
    numeric_version = re.split(r"[-+]", version, maxsplit=1)[0]
    obj = work / "packetread.wixobj"
    subprocess.run([
        wix / "candle.exe", "-nologo", "-arch", "x64", f"-dBinDir={binaries}",
        f"-dLicense={ROOT / 'LICENSE'}", f"-dVersion={numeric_version}",
        "-out", obj, ROOT / "scripts/packetread.wxs",
    ], check=True)
    subprocess.run([
        wix / "light.exe", "-nologo", "-spdb", "-out", output, obj,
    ], check=True)


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: package-installer.py RUST_TARGET")
    target = sys.argv[1]
    if target != TARGETS.get((platform.system(), platform.machine().lower())):
        sys.exit(f"Build {target} on its native macOS or Windows runner")
    version = subprocess.check_output(
        [sys.executable, ROOT / "scripts/release-version.py"], text=True
    ).strip()
    binaries = ROOT / "target" / target / "release"
    windows = platform.system() == "Windows"
    binary = binaries / ("packetread.exe" if windows else "packetread")
    if subprocess.check_output([binary, "--version"], text=True).strip() != f"packetread {version}":
        sys.exit("Release binary version differs from Cargo.toml")

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    output = dist / f"packetread-{version}-{target}.{'msi' if windows else 'pkg'}"
    with tempfile.TemporaryDirectory() as work:
        if windows:
            build_msi(binaries, version, Path(work), output)
        else:
            build_pkg(binaries, version, Path(work), output)
    with output.open("rb") as package:
        digest = hashlib.file_digest(package, "sha256").hexdigest()
    output.with_suffix(output.suffix + ".sha256").write_bytes(
        f"{digest}  {output.name}\n".encode("ascii")
    )
    print(output)


if __name__ == "__main__":
    main()
