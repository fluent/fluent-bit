"""Exercise the Windows checksum and release scripts with package fixtures."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PACKAGING = Path(__file__).resolve().parents[3] / "packaging"
VERSION = "5.2.1"
ARCHITECTURES = ("win32", "win64", "winarm64")


class WindowsReleasePackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def write_packages(self, architectures, extensions):
        packages = []
        for arch in architectures:
            for extension in extensions:
                package = self.directory / f"fluent-bit-{VERSION}-{arch}.{extension}"
                package.write_bytes(package.name.encode())
                packages.append(package)
        return packages

    def run_script(self, name, *args):
        return subprocess.run(
            ["bash", str(PACKAGING / name), *args],
            env={**os.environ, "SOURCE_DIR": str(self.directory)},
            capture_output=True,
            text=True,
            check=False,
        )

    def generate_checksums(self):
        result = self.run_script("windows-checksums.sh")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def validate_packages(self):
        return self.run_script(
            "validate-windows-release-packages.sh", VERSION, str(self.directory)
        )

    def test_generates_and_verifies_checksums_for_all_package_formats(self):
        packages = self.write_packages(ARCHITECTURES, ("exe", "zip", "msi"))
        self.generate_checksums()

        for package in packages:
            with self.subTest(package=package.name):
                checksum = package.with_suffix(package.suffix + ".sha256")
                self.assertTrue(checksum.is_file(), f"missing {checksum.name}")
                digest = hashlib.sha256(package.read_bytes()).hexdigest()
                self.assertEqual(checksum.read_text(), f"{digest}  {package.name}\n")

        result = self.validate_packages()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = self.run_script(
            "windows-release-hashes.sh", VERSION, str(self.directory)
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 6)

    def test_rejects_a_missing_msi_checksum_and_modified_msi(self):
        self.write_packages(ARCHITECTURES, ("exe", "zip"))
        package, = self.write_packages(("win64",), ("msi",))
        self.generate_checksums()
        checksum = package.with_suffix(".msi.sha256")

        with self.subTest("missing checksum"):
            checksum.unlink(missing_ok=True)
            result = self.validate_packages()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(checksum.name, result.stderr)

        with self.subTest("modified MSI"):
            digest = hashlib.sha256(package.read_bytes()).hexdigest()
            checksum.write_text(f"{digest}  {package.name}\n")
            package.write_bytes(b"modified MSI bytes")
            result = self.validate_packages()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(package.name, result.stdout + result.stderr)

    def test_allows_older_releases_with_no_msi_or_arm64_packages(self):
        self.write_packages(("win32", "win64"), ("exe", "zip"))
        self.generate_checksums()
        self.assertEqual(len(list(self.directory.glob("*.sha256"))), 4)
        result = self.validate_packages()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
