"""Unit tests for scripts/verify_nuget_package.py."""

from pathlib import Path
import tempfile
import unittest
import zipfile

from verify_nuget_package import EXPECTED_ASSEMBLY_ENTRY, EXPECTED_PDB_ENTRY, main, verify_packages


VALID_NUSPEC = """<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2012/06/nuspec.xsd">
  <metadata>
    <id>Pyloros</id>
    <version>{version}</version>
    <authors>Mateusz Klatt</authors>
    <license type="expression">{license}</license>
    <readme>README.md</readme>
    <repository type="git" url="https://github.com/mateusz-klatt/pyloros-dotnet.git" />
  </metadata>
</package>
"""


def _write_zip(path: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in entries.items():
            zf.writestr(name, content)


def _make_repo(root: Path) -> None:
    (root / "LICENSE").write_text("Apache-2.0 text\n", encoding="utf-8")
    (root / "NOTICE").write_text("Pyloros notice\n", encoding="utf-8")
    (root / "README.md").write_text("# Pyloros\n", encoding="utf-8")


class VerifyNugetPackageTest(unittest.TestCase):
    def test_accepts_valid_nupkg_and_snupkg_and_writes_checksums(self):
        version = "1.1.0-rc.1"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            pkg_dir = base / "out"
            repo.mkdir()
            pkg_dir.mkdir()
            _make_repo(repo)
            _write_zip(
                pkg_dir / f"Pyloros.{version}.nupkg",
                {
                    "Pyloros.nuspec": VALID_NUSPEC.format(version=version, license="Apache-2.0").encode(),
                    EXPECTED_ASSEMBLY_ENTRY: b"MZ-managed-dll",
                    "LICENSE": (repo / "LICENSE").read_bytes(),
                    "NOTICE": (repo / "NOTICE").read_bytes(),
                    "README.md": (repo / "README.md").read_bytes(),
                },
            )
            _write_zip(
                pkg_dir / f"Pyloros.{version}.snupkg",
                {EXPECTED_PDB_ENTRY: b"BSJB-pdb"},
            )
            checksums = pkg_dir / "checksums.txt"
            nupkg, snupkg = verify_packages(repo, pkg_dir, version, write_checksums=checksums)
            self.assertEqual(nupkg.name, f"Pyloros.{version}.nupkg")
            self.assertEqual(snupkg.name, f"Pyloros.{version}.snupkg")
            lines = checksums.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertTrue(lines[0].endswith(f"  Pyloros.{version}.nupkg"))
            self.assertTrue(lines[1].endswith(f"  Pyloros.{version}.snupkg"))

    def test_replaces_only_the_assembly_with_the_signed_file(self):
        version = "1.1.0"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, pkg_dir = base / "repo", base / "out"
            repo.mkdir()
            pkg_dir.mkdir()
            _make_repo(repo)
            entries = {
                "Pyloros.nuspec": VALID_NUSPEC.format(version=version, license="Apache-2.0").encode(),
                EXPECTED_ASSEMBLY_ENTRY: b"MZ-managed-dll",
                **{name: (repo / name).read_bytes() for name in ("LICENSE", "NOTICE", "README.md")},
            }
            package = pkg_dir / f"Pyloros.{version}.nupkg"
            _write_zip(package, entries)
            _write_zip(pkg_dir / f"Pyloros.{version}.snupkg", {EXPECTED_PDB_ENTRY: b"BSJB-pdb"})
            common = ["--repo", str(repo), "--dir", str(pkg_dir), "--version", version]

            extracted = base / "extracted.dll"
            main([*common, "--extract-assembly", str(extracted)])
            self.assertEqual(extracted.read_bytes(), b"MZ-managed-dll")

            signed = base / "signed.dll"
            signed.write_bytes(b"MZ-managed-dll-signed")
            main([*common, "--signed-assembly", str(signed)])
            with zipfile.ZipFile(package) as zf:
                self.assertEqual(
                    {name: zf.read(name) for name in zf.namelist()},
                    {**entries, EXPECTED_ASSEMBLY_ENTRY: b"MZ-managed-dll-signed"},
                )
            with self.assertRaisesRegex(ValueError, "is not the signed assembly"):
                verify_packages(repo, pkg_dir, version, assembly_sha256="0" * 64)

    def test_rejects_leaked_demo_missing_notice_bad_license_and_extra_package(self):
        version = "1.1.0"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            pkg_dir = base / "out"
            repo.mkdir()
            pkg_dir.mkdir()
            _make_repo(repo)
            base_entries = {
                "Pyloros.nuspec": VALID_NUSPEC.format(version=version, license="Apache-2.0").encode(),
                EXPECTED_ASSEMBLY_ENTRY: b"MZ-managed-dll",
                "LICENSE": (repo / "LICENSE").read_bytes(),
                "NOTICE": (repo / "NOTICE").read_bytes(),
                "README.md": (repo / "README.md").read_bytes(),
            }
            _write_zip(pkg_dir / f"Pyloros.{version}.snupkg", {EXPECTED_PDB_ENTRY: b"BSJB-pdb"})

            # Leaked demo/tray file
            leaked = dict(base_entries)
            leaked["lib/net10.0/RemoteAuthDemo.dll"] = b"demo"
            _write_zip(pkg_dir / f"Pyloros.{version}.nupkg", leaked)
            with self.assertRaisesRegex(ValueError, "Disallowed member"):
                verify_packages(repo, pkg_dir, version)

            # Missing LICENSE
            no_lic = dict(base_entries)
            del no_lic["LICENSE"]
            _write_zip(pkg_dir / f"Pyloros.{version}.nupkg", no_lic)
            with self.assertRaisesRegex(ValueError, "LICENSE missing"):
                verify_packages(repo, pkg_dir, version)

            # Wrong license expression
            bad_lic = dict(base_entries)
            bad_lic["Pyloros.nuspec"] = VALID_NUSPEC.format(version=version, license="MIT").encode()
            _write_zip(pkg_dir / f"Pyloros.{version}.nupkg", bad_lic)
            with self.assertRaisesRegex(ValueError, "Apache-2.0"):
                verify_packages(repo, pkg_dir, version)

            # Unexpected extra nupkg
            _write_zip(pkg_dir / f"Pyloros.{version}.nupkg", base_entries)
            _write_zip(pkg_dir / f"Pyloros.Tray.{version}.nupkg", {"x": b"1"})
            with self.assertRaisesRegex(ValueError, "Unexpected NuGet packages"):
                verify_packages(repo, pkg_dir, version)


if __name__ == "__main__":
    unittest.main()
