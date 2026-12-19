#!/usr/bin/env python3
"""Collect the files of one version in one draft GitHub release.

The NuGet package and the Windows tray are released by two workflows. The first one creates the
draft `v<version>` and the second one adds its files. Nothing is ever replaced.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote


class ReleaseError(Exception):
    pass


def gh_api(*arguments: str):
    result = subprocess.run(["gh", "api", *arguments], check=True, stdout=subprocess.PIPE)
    return json.loads(result.stdout)


def title(tag: str) -> str:
    return f"Pyloros .NET {tag[1:]}"


def find_draft(repository: str, tag: str, commit: str) -> dict | None:
    """Return the open draft of this version, or None. Refuse a version that is already used."""
    references = gh_api(f"repos/{repository}/git/matching-refs/tags/{tag}")
    if any(reference["ref"] == f"refs/tags/{tag}" for reference in references):
        raise ReleaseError(f"Tag {tag} already exists")
    releases = []
    page = 1
    while listed := gh_api(f"repos/{repository}/releases?per_page=100&page={page}"):
        releases += [release for release in listed if release["tag_name"] == tag or release["name"] == title(tag)]
        page += 1
    if not releases:
        return None
    if len(releases) > 1:
        raise ReleaseError(f"There is more than one release or draft for {tag}")
    release = releases[0]
    if release["tag_name"] != tag:
        raise ReleaseError(f"The draft {title(tag)} has the tag {release['tag_name']}, not {tag}")
    if not release["draft"]:
        raise ReleaseError(f"Release {tag} is already published")
    if release["target_commitish"] != commit:
        raise ReleaseError(f"The draft {tag} is for commit {release['target_commitish']}, not {commit}")
    return release


def check(repository: str, tag: str, commit: str, names: list[str]) -> None:
    draft = find_draft(repository, tag, commit)
    present = {asset["name"] for asset in draft["assets"]} if draft else set()
    if used := sorted(present.intersection(names)):
        raise ReleaseError(f"The draft {tag} already has {', '.join(used)}")


def add(repository: str, tag: str, commit: str, note: str, files: list[Path]) -> None:
    digests = {file.name: "sha256:" + hashlib.sha256(file.read_bytes()).hexdigest() for file in files}
    if not digests or len(digests) != len(files):
        raise ReleaseError("Expected files with different names")

    prerelease = "-" in tag
    state = ("--field", "draft=true", "--field", f"prerelease={json.dumps(prerelease)}")
    draft = find_draft(repository, tag, commit)
    if draft is None:
        draft = gh_api(
            "--method", "POST", f"repos/{repository}/releases",
            "--raw-field", f"tag_name={tag}", "--raw-field", f"target_commitish={commit}",
            "--raw-field", f"name={title(tag)}", "--raw-field", f"body={note}",
            *state,
        )
    url = f"repos/{repository}/releases/{draft['id']}"

    # A repeated job finds the files that it has already uploaded.
    present = {asset["name"]: asset["digest"] for asset in draft["assets"]}
    for name, digest in digests.items():
        if present.get(name, digest) != digest:
            raise ReleaseError(f"The draft {tag} has a different {name}")
    for file in files:
        if file.name not in present:
            gh_api(
                "--method", "POST", f"https://uploads.github.com/{url}/assets?name={quote(file.name)}",
                "--header", "Content-Type: application/octet-stream", "--input", str(file),
            )
    body = draft["body"] or ""
    if note not in body:
        # Without the tag name, GitHub removes it from the draft.
        gh_api(
            "--method", "PATCH", url, *state,
            "--raw-field", f"tag_name={tag}", "--raw-field", f"target_commitish={commit}",
            "--raw-field", f"body={body}\n\n{note}".strip(),
        )

    # GitHub computes these digests from the files it received.
    result = gh_api(url)
    uploaded = {asset["name"]: asset["digest"] for asset in result["assets"]}
    expected = present | digests
    if (
        uploaded != expected
        or not result["draft"]
        or result["prerelease"] != prerelease
        or result["tag_name"] != tag
        or result["target_commitish"] != commit
        or note not in result["body"]
    ):
        raise ReleaseError(f"The draft {tag} is not as expected. Do not publish it.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "add"])
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--note", help="release note for these files (add only)")
    parser.add_argument("files", nargs="+", help="file names (check) or paths (add)")
    args = parser.parse_args(argv)
    if args.command == "add" and not args.note:
        parser.error("add needs --note")

    repository = os.environ["GITHUB_REPOSITORY"]
    tag = f"v{args.version}"
    try:
        if args.command == "check":
            check(repository, tag, args.commit, args.files)
        else:
            add(repository, tag, args.commit, args.note, [Path(file) for file in args.files])
    except ReleaseError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
