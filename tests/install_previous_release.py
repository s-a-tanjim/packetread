"""Install a synthetic older release on a disposable native installer CI runner."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


if __name__ == "__main__":
    packaging = runpy.run_path(str(ROOT / "scripts/package-installer.py"))
    version = "0.0.0"
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        windows = os.name == "nt"
        suffix = ".exe" if windows else ""
        binary = work / ("packetread" + suffix)
        source = work / "previous.rs"
        source.write_text(f'fn main() {{ println!("packetread {version}"); }}')
        subprocess.run(["rustc", source, "-o", binary], check=True)
        shutil.copy2(binary, work / ("packetread-capture" + suffix))
        if windows:
            package = work / "previous.msi"
            packaging["build_msi"](work, version, work, package)
            subprocess.run(["msiexec.exe", "/i", package, "/qn", "/norestart"], check=True)
            installed = Path(os.environ["ProgramFiles"]) / "Packetread/packetread.exe"
        else:
            package = work / "previous.pkg"
            packaging["build_pkg"](work, version, work, package)
            subprocess.run(["sudo", "/usr/sbin/installer", "-pkg", package, "-target", "/"], check=True)
            installed = Path("/usr/local/bin/packetread")
        if subprocess.check_output([installed, "--version"], text=True).strip() != f"packetread {version}":
            raise RuntimeError("The previous release was not installed")
