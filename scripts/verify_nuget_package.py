"""Verify staged Pyloros NuGet (.nupkg) and symbol (.snupkg) packages."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import sys
import xml.etree.ElementTree as ET
import zipfile


EXPECTED_PACKAGE_ID = "Pyloros"
EXPECTED_LICENSE = "Apache-2.0"
EXPECTED_REPO_URL = "https://github.com/mateusz-klatt/pyloros-dotnet.git"
EXPECTED_ASSEMBLY_ENTRY = "lib/net10.0/Pyloros.Managed.dll"
EXPECTED_PDB_ENTRY = "lib/net10.0/Pyloros.Managed.pdb"
DISALLOWED_ENTRY_SUBSTRINGS = (
    "RemoteAuthDemo",
    "LoopbackReader",
    "Pyloros.Tray",
    "AotSmoke",
    "Interop.Tests",
)
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SEMVER_PATTERN = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_archive_entries(zf: zipfile.ZipFile, archive_name: str) -> list[str]:
    names = zf.namelist()
    if not names:
        raise ValueError(f"NuGet archive is empty: {archive_name}")
    for name in names:
        if name.startswith("/") or name.startswith("\\") or ".." in PurePosixPath(name).parts:
            raise ValueError(f"Unsafe archive member path {name!r} in {archive_name}")
        for forbidden in DISALLOWED_ENTRY_SUBSTRINGS:
            if forbidden in name:
                raise ValueError(f"Disallowed member {name!r} leaked into {archive_name}")
    return names


def _find_nuspec_text(metadata: ET.Element, tag: str) -> str:
    for child in metadata:
        if child.tag.rsplit("}", maxsplit=1)[-1] == tag:
            return (child.text or "").strip()
    return ""


def _find_nuspec_elem(metadata: ET.Element, tag: str) -> ET.Element | None:
    for child in metadata:
        if child.tag.rsplit("}", maxsplit=1)[-1] == tag:
            return child
    return None


def _verify_nuspec(nuspec_bytes: bytes, expected_version: str) -> None:
    text = nuspec_bytes.decode("utf-8")
    if EMAIL_PATTERN.search(text):
        raise ValueError("Pyloros.nuspec unexpectedly contains an email address")
    root = ET.fromstring(text)
    metadata = None
    for child in root:
        if child.tag.rsplit("}", maxsplit=1)[-1] == "metadata":
            metadata = child
            break
    if metadata is None:
        raise ValueError("Pyloros.nuspec missing <metadata>")

    pkg_id = _find_nuspec_text(metadata, "id")
    if pkg_id != EXPECTED_PACKAGE_ID:
        raise ValueError(f"Unexpected nuspec <id>: expected {EXPECTED_PACKAGE_ID!r}, got {pkg_id!r}")
    version = _find_nuspec_text(metadata, "version")
    if version != expected_version:
        raise ValueError(f"Unexpected nuspec <version>: expected {expected_version!r}, got {version!r}")
    lic = _find_nuspec_elem(metadata, "license")
    if lic is None or lic.attrib.get("type") != "expression" or (lic.text or "").strip() != EXPECTED_LICENSE:
        raise ValueError("Pyloros.nuspec must declare Apache-2.0 license expression")
    if _find_nuspec_text(metadata, "readme") != "README.md":
        raise ValueError("Pyloros.nuspec must declare <readme>README.md</readme>")
    repo = _find_nuspec_elem(metadata, "repository")
    if (
        repo is None
        or repo.attrib.get("type") != "git"
        or repo.attrib.get("url") != EXPECTED_REPO_URL
    ):
        raise ValueError("Pyloros.nuspec missing expected git <repository> metadata")


def verify_packages(
    repo_root: Path,
    package_dir: Path,
    version: str,
    *,
    write_checksums: Path | None = None,
    assembly_sha256: str | None = None,
) -> tuple[Path, Path]:
    if not SEMVER_PATTERN.fullmatch(version):
        raise ValueError(f"Invalid NuGet package version: {version!r}")
    if not package_dir.is_dir():
        raise ValueError(f"Package directory does not exist: {package_dir}")

    expected_nupkg = package_dir / f"{EXPECTED_PACKAGE_ID}.{version}.nupkg"
    expected_snupkg = package_dir / f"{EXPECTED_PACKAGE_ID}.{version}.snupkg"
    expected_names = {expected_nupkg.name, expected_snupkg.name}
    actual_packages = sorted(
        p.name for p in package_dir.iterdir() if p.suffix in {".nupkg", ".snupkg"}
    )
    if set(actual_packages) != expected_names:
        raise ValueError(
            f"Unexpected NuGet packages in {package_dir}: expected {sorted(expected_names)}, got {actual_packages}"
        )

    required_files = {
        "LICENSE": (repo_root / "LICENSE").read_bytes(),
        "NOTICE": (repo_root / "NOTICE").read_bytes(),
        "README.md": (repo_root / "README.md").read_bytes(),
    }
    third_party = repo_root / "THIRD_PARTY_NOTICES.md"
    if third_party.is_file():
        required_files["THIRD_PARTY_NOTICES.md"] = third_party.read_bytes()

    with zipfile.ZipFile(expected_nupkg, "r") as zf:
        names = _validate_archive_entries(zf, expected_nupkg.name)
        if EXPECTED_ASSEMBLY_ENTRY not in names or len(zf.read(EXPECTED_ASSEMBLY_ENTRY)) == 0:
            raise ValueError(f"{EXPECTED_ASSEMBLY_ENTRY} missing or empty in {expected_nupkg.name}")
        if assembly_sha256 is not None:
            actual = hashlib.sha256(zf.read(EXPECTED_ASSEMBLY_ENTRY)).hexdigest()
            if actual != assembly_sha256:
                raise ValueError(f"{EXPECTED_ASSEMBLY_ENTRY} is not the signed assembly: {actual}")
        if "Pyloros.nuspec" not in names:
            raise ValueError(f"Pyloros.nuspec missing from {expected_nupkg.name}")
        _verify_nuspec(zf.read("Pyloros.nuspec"), version)
        for member, expected_bytes in required_files.items():
            if member not in names:
                raise ValueError(f"{member} missing from {expected_nupkg.name}")
            if zf.read(member) != expected_bytes:
                raise ValueError(f"{member} differs from repository file in {expected_nupkg.name}")

    with zipfile.ZipFile(expected_snupkg, "r") as zf:
        names = _validate_archive_entries(zf, expected_snupkg.name)
        if EXPECTED_PDB_ENTRY not in names or len(zf.read(EXPECTED_PDB_ENTRY)) == 0:
            raise ValueError(f"{EXPECTED_PDB_ENTRY} missing or empty in {expected_snupkg.name}")

    if write_checksums is not None:
        lines = [
            f"{sha256_file(path)}  {path.name}"
            for path in sorted([expected_nupkg, expected_snupkg], key=lambda item: item.name)
        ]
        write_checksums.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return expected_nupkg, expected_snupkg


def extract_assembly(package: Path, target: Path) -> None:
    with zipfile.ZipFile(package) as zf:
        target.write_bytes(zf.read(EXPECTED_ASSEMBLY_ENTRY))


def replace_assembly(package: Path, assembly: Path) -> None:
    """Put the signed assembly into the package and keep every other entry."""
    temporary = package.with_suffix(".tmp")
    with zipfile.ZipFile(package) as source, zipfile.ZipFile(temporary, "x", zipfile.ZIP_DEFLATED) as target:
        if source.namelist().count(EXPECTED_ASSEMBLY_ENTRY) != 1:
            raise ValueError(f"Expected one {EXPECTED_ASSEMBLY_ENTRY} in {package.name}")
        for item in source.infolist():
            signed = item.filename == EXPECTED_ASSEMBLY_ENTRY
            target.writestr(item, assembly.read_bytes() if signed else source.read(item), zipfile.ZIP_DEFLATED)
    temporary.replace(package)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--dir", dest="package_dir", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--write-checksums", type=Path, default=None)
    parser.add_argument("--extract-assembly", type=Path, default=None,
                        help="Write the verified package's assembly to this file")
    parser.add_argument("--signed-assembly", type=Path, default=None,
                        help="Replace the package's assembly with this signed file before verification")
    args = parser.parse_args(argv)

    assembly_sha256 = None
    if args.signed_assembly is not None:
        replace_assembly(args.package_dir / f"{EXPECTED_PACKAGE_ID}.{args.version}.nupkg", args.signed_assembly)
        assembly_sha256 = sha256_file(args.signed_assembly)

    nupkg, snupkg = verify_packages(
        args.repo,
        args.package_dir,
        args.version,
        write_checksums=args.write_checksums,
        assembly_sha256=assembly_sha256,
    )
    if args.extract_assembly is not None:
        extract_assembly(nupkg, args.extract_assembly)
    print(f"Verified NuGet package: {nupkg.name}")
    print(f"Verified NuGet symbols: {snupkg.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
