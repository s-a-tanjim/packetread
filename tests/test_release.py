"""Validate release versions and package archives without local-only files."""
import hashlib
import importlib.util
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "release-version.py"
SPEC = importlib.util.spec_from_file_location("release_version", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ReleaseVersionTests(unittest.TestCase):
    def inputs(self, version="0.1.0"):
        package = {"name": "packetread", "version": version}
        return {"package": package}, {"package": [dict(package)]}

    def test_matching_tag_can_publish(self):
        self.assertEqual(MODULE.release_version(*self.inputs(), "tag", "v0.1.0"), "0.1.0")

    def test_wrong_tag_cannot_publish(self):
        with self.assertRaisesRegex(ValueError, "must match"):
            MODULE.release_version(*self.inputs(), "tag", "v9.0.0")

    def test_stale_lockfile_cannot_publish(self):
        manifest, lock = self.inputs()
        lock["package"][0]["version"] = "0.0.9"
        with self.assertRaisesRegex(ValueError, "Cargo.lock"):
            MODULE.release_version(manifest, lock, "tag", "v0.1.0")

    def test_branch_and_prerelease_versions(self):
        self.assertEqual(MODULE.release_version(*self.inputs(), "branch", "feature/packages"), "0.1.0")
        self.assertEqual(MODULE.release_version(*self.inputs("0.2.0-rc.1"), "tag", "v0.2.0-rc.1"), "0.2.0-rc.1")


@unittest.skipUnless(os.name == "posix", "Requires a POSIX shell")
class ShellInstallerTests(unittest.TestCase):
    def stage_installer(self, root):
        # Relocate the system destination in a test copy. A developer's installed
        # release must never influence these tests or receive any of their files.
        script = (ROOT / "scripts/install.sh").read_text()
        self.assertIn("bindir=/usr/local/bin\n", script)
        path = root / "install.sh"
        path.write_text(script.replace("bindir=/usr/local/bin\n", 'bindir="$RELEASE/bin"\n'))
        return path

    def test_selects_and_verifies_release_before_requesting_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = self.stage_installer(root)
            for name, body in {
                "uname": 'case "$1" in -s) echo "$TEST_OS";; -m) echo "$TEST_ARCH";; esac',
                "sysctl": 'echo "$TEST_ARM64"',
                "curl": 'cp "$RELEASE/${2##*/}" "$4"',
                "sudo": 'echo "$*" >> "$RELEASE/sudo.log"',
            }.items():
                tool = root / name
                tool.write_text("#!/bin/sh\n" + body + "\n")
                tool.chmod(0o755)
            manifest = root / "SHA256SUMS"
            log = root / "sudo.log"
            for os_name, arch, arm64, suffix in (
                ("Darwin", "arm64", "1", "aarch64-apple-darwin.pkg"),
                ("Darwin", "x86_64", "1", "aarch64-apple-darwin.pkg"),
                ("Darwin", "x86_64", "0", "x86_64-apple-darwin.pkg"),
                ("Linux", "x86_64", "0", "x86_64-unknown-linux-gnu.tar.gz"),
                ("Linux", "aarch64", "0", "aarch64-unknown-linux-gnu.tar.gz"),
            ):
                with self.subTest(os=os_name, arch=arch, arm64=arm64):
                    package = root / f"packetread-0.1.1-{suffix}"
                    package.write_bytes(b"synthetic release")
                    digest = hashlib.sha256(package.read_bytes()).hexdigest()
                    env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", RELEASE=directory,
                               TEST_OS=os_name, TEST_ARCH=arch, TEST_ARM64=arm64)
                    def install():
                        return subprocess.run(["sh", script], env=env,
                                              capture_output=True, text=True, timeout=10)

                    for rows in ("", f"{'0' * 64}  {package.name}\n",
                                 f"{digest}  {package.name}\n" * 2):
                        manifest.write_text(rows)
                        result = install()
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse(log.exists())
                        if rows.startswith("0" * 64):
                            self.assertIn("SHA-256 mismatch", result.stderr)
                    if os_name == "Darwin":
                        manifest.write_text(f"{digest}  {package.name}\n")
                        result = install()
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(log.read_text().strip(),
                                         f"/usr/sbin/installer -pkg {package.name} -target /")
                        log.unlink()

    def test_update_replaces_both_linux_binaries_and_skips_current_or_newer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = self.stage_installer(root)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            app = bin_dir / "packetread"
            helper = bin_dir / "packetread-capture"
            def executable(path, body):
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o755)

            executable(root / "uname", 'case "$1" in -s) echo Linux;; -m) echo x86_64;; esac')
            executable(root / "curl", 'cp "$RELEASE/${2##*/}" "$4"')
            executable(root / "sudo", '''
echo "$*" >> "$RELEASE/sudo.log"
case "$1" in
  install) "$@" ;;
  setcap) echo "$2" > "$RELEASE/capabilities" ;;
  apt-get) exit 0 ;;
  *) exit 1 ;;
esac''')
            executable(root / "getcap", 'cat "$RELEASE/capabilities"')
            version = "1.10.0"
            payload = root / f"packetread-{version}-x86_64-unknown-linux-gnu"
            payload.mkdir()
            executable(payload / app.name, f"echo 'packetread {version}'")
            executable(payload / helper.name, "echo updated-helper")
            archive = root / (payload.name + ".tar.gz")
            with tarfile.open(archive, "w:gz") as package:
                package.add(payload, arcname=payload.name)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            (root / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", RELEASE=directory)
            def install():
                return subprocess.run(["sh", script], env=env, text=True, capture_output=True,
                                      check=True, timeout=10).stdout

            executable(app, "echo 'packetread 1.9.0'")
            executable(helper, "echo old-helper")
            install()
            self.assertEqual(app.read_bytes(), (payload / app.name).read_bytes())
            self.assertEqual(helper.read_bytes(), (payload / helper.name).read_bytes())
            self.assertIn("cap_net_raw", (root / "capabilities").read_text())

            # A second run needs only the manifest, with no privileged commands.
            archive.unlink()
            log = root / "sudo.log"
            log.unlink()
            self.assertIn("already up to date", install())
            executable(app, "echo 'packetread 1.11.0-rc.1'")
            self.assertIn("newer than", install())
            self.assertFalse(log.exists())


@unittest.skipUnless(os.getenv("PACKETREAD_INSTALLED_VERSION"), "Requires an installed release")
class InstalledPackageTests(unittest.TestCase):
    def test_installed_application_and_sibling_helper(self):
        executable = shutil.which("packetread")
        self.assertIsNotNone(executable, "Installed application is missing from PATH")
        binary = Path(executable)
        helper = binary.with_name("packetread-capture" + binary.suffix)
        self.assertTrue(helper.is_file() and os.access(helper, os.X_OK), helper)
        if os.getenv("TARGET"):
            built_helper = ROOT / "target" / os.environ["TARGET"] / "release" / helper.name
            self.assertEqual(hashlib.sha256(helper.read_bytes()).digest(),
                             hashlib.sha256(built_helper.read_bytes()).digest())
        version = subprocess.check_output([binary, "--version"], text=True).strip()
        self.assertEqual(version, "packetread " + os.environ["PACKETREAD_INSTALLED_VERSION"])
        for name in ("demo.pcap", "demo.pcapng"):
            with self.subTest(name=name):
                summary = subprocess.check_output(
                    [binary, "summary", ROOT / "tests/fixtures" / name], text=True,
                )
                self.assertEqual(summary.splitlines()[0], "Packets: 11")


@unittest.skipUnless(
    platform.system() == "Linux" and platform.machine() in ("x86_64", "aarch64"),
    "Release archives require a supported native Linux host",
)
class ReleasePackagingTests(unittest.TestCase):
    def test_archive_builds_without_local_plan(self):
        target = f"{platform.machine()}-unknown-linux-gnu"
        version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
        with tempfile.TemporaryDirectory(prefix="packetread-package-test-") as directory:
            root = Path(directory)
            for name in (
                "Cargo.toml", "Cargo.lock", "README.md", "docs/DISTRIBUTION.md", "docs/USAGE.md",
                "scripts/release-version.py", "scripts/package-release.sh",
                "tests/fixtures/demo.pcap", "tests/fixtures/demo.pcapng",
            ):
                destination = root / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, destination)

            # Exercise the real packaging script without compiling Rust or
            # requiring libpcap in the formatting/release-metadata CI job.
            binary = root / "target" / target / "release/packetread"
            binary.parent.mkdir(parents=True)
            binary.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "if sys.argv[1:] == ['--version']:\n"
                f"    print('packetread ' + {version!r})\n"
                "elif len(sys.argv) == 3 and sys.argv[1] == 'summary':\n"
                "    print('Packets: 11')\n"
                "else:\n"
                "    sys.exit(1)\n"
            )
            binary.chmod(0o755)
            helper = binary.with_name("packetread-capture")
            helper.write_text("#!/bin/sh\nexit 1\n")
            helper.chmod(0o755)
            metadata_tools = root / "metadata-tools"
            metadata_tools.mkdir()
            for tool in ("rustc", "cargo", "pkg-config"):
                executable = metadata_tools / tool
                executable.write_text("#!/bin/sh\nprintf '%s\\n' 'test-version'\n")
                executable.chmod(0o755)

            result = subprocess.run(
                ["bash", "scripts/package-release.sh", target],
                cwd=root,
                env={
                    **os.environ,
                    "PATH": f"{metadata_tools}{os.pathsep}{os.environ['PATH']}",
                    "GITHUB_REF_TYPE": "branch",
                    "GITHUB_REF_NAME": "packaging-test",
                    "SOURCE_DATE_EPOCH": "1700000000",
                },
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            stem = f"packetread-{version}-{target}"
            archive = root / "dist" / f"{stem}.tar.gz"
            with tarfile.open(archive) as package:
                self.assertIn(f"{stem}/docs/DISTRIBUTION.md", package.getnames())
                self.assertIn(f"{stem}/INSTALL.md", package.getnames())
                self.assertTrue(package.getmember(f"{stem}/packetread").mode & 0o111)
                self.assertTrue(package.getmember(f"{stem}/packetread-capture").mode & 0o111)
                self.assertTrue(all(item.mtime == 1700000000 for item in package.getmembers()))
            self.assertTrue(archive.with_suffix(".gz.sha256").is_file())


if __name__ == "__main__":
    unittest.main()
