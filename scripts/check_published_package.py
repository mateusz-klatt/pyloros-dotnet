"""Check that the Pyloros package on NuGet.org has the contents of the package we built."""

import argparse
import hashlib
import http.client
import io
from pathlib import Path
import sys
import time
import urllib.request
import zipfile


# NuGet.org adds or extends this entry, so the published file never has the hash of our file.
SIGNATURE_ENTRY = ".signature.p7s"
MAX_PACKAGE_BYTES = 64 * 1024 * 1024
REQUEST_TIMEOUT = 60


def package_url(version: str) -> str:
    lower = version.lower()
    return f"https://api.nuget.org/v3-flatcontainer/pyloros/{lower}/pyloros.{lower}.nupkg"


def read_entries(package: bytes) -> dict[str, str]:
    """Return the SHA-256 of every entry except the package signature."""
    entries: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(package)) as zf:
        if sum(info.file_size for info in zf.infolist()) > MAX_PACKAGE_BYTES:
            raise ValueError("The unpacked package is too large")
        for info in zf.infolist():
            if info.filename == SIGNATURE_ENTRY:
                continue
            if info.filename in entries:
                raise ValueError(f"Duplicate package entry: {info.filename!r}")
            entries[info.filename] = hashlib.sha256(zf.read(info)).hexdigest()
    if not entries:
        raise ValueError("The package has no entries")
    return entries


def compare_packages(built: bytes, published: bytes) -> int:
    """Return the number of equal entries, or raise ValueError for any difference."""
    ours = read_entries(built)
    theirs = read_entries(published)
    different = sorted(name for name in ours.keys() | theirs.keys() if ours.get(name) != theirs.get(name))
    if different:
        raise ValueError(f"The published package is a different build. Entries that differ: {different}")
    return len(ours)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT) as response:
        data = response.read(MAX_PACKAGE_BYTES + 1)
    if len(data) > MAX_PACKAGE_BYTES:
        raise ValueError("The published package is too large")
    return data


def wait_for_package(url: str, wait_seconds: float, interval_seconds: float) -> bytes:
    """Download the package. NuGet.org answers 404 until it has validated a new version."""
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            return fetch(url)
        except (OSError, http.client.HTTPException) as error:
            if time.monotonic() + interval_seconds > deadline:
                raise TimeoutError(f"Could not download {url} in time. Last error: {error}") from error
            print(f"Not available yet ({error}). Next try in {interval_seconds:g} s.", flush=True)
            time.sleep(interval_seconds)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True, help="the .nupkg that was pushed")
    parser.add_argument("--version", required=True)
    parser.add_argument("--wait-seconds", type=float, default=3600)
    parser.add_argument("--interval-seconds", type=float, default=30)
    args = parser.parse_args(argv)
    try:
        built = args.package.read_bytes()
        published = wait_for_package(package_url(args.version), args.wait_seconds, args.interval_seconds)
        count = compare_packages(built, published)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    print(f"Pyloros {args.version} on NuGet.org has the same {count} entries as the package we built.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
