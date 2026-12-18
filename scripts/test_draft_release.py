"""Tests for draft_release.py with a small GitHub in memory."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import draft_release

COMMIT = "a" * 40
NUGET = ["Pyloros.1.2.0.nupkg", "Pyloros.1.2.0.snupkg", "checksums-nuget.txt"]
TRAY = ["Pyloros.Tray-1.2.0-win-x64-setup.exe", "Pyloros.Tray-1.2.0-win-x64-setup.exe.sha256"]


class FakeGitHub:
    """Answers the `gh api` calls of the script and rejects all others."""

    def __init__(self):
        self.tags: list[str] = []
        self.releases: list[dict] = []
        self.damage = ""
        self.fail_upload = ""

    def run(self, command, check, stdout):
        assert command[:2] == ["gh", "api"] and check
        options, path = {}, None
        arguments = iter(command[2:])
        fields = {}
        for argument in arguments:
            if argument in ("--raw-field", "--field"):
                key, value = next(arguments).split("=", 1)
                fields[key] = value if argument == "--raw-field" else json.loads(value)
            elif argument in ("--method", "--header", "--input"):
                options[argument] = next(arguments)
            else:
                path = argument
        answer = self.answer(options.get("--method", "GET"), path, fields, options.get("--input"))
        return mock.Mock(stdout=json.dumps(answer).encode())

    def answer(self, method, path, fields, source):
        base = "repos/owner/repo/"
        if path.startswith(base + "git/matching-refs/tags/"):
            prefix = "refs/tags/" + path.rsplit("/", 1)[1]
            return [{"ref": tag} for tag in self.tags if tag.startswith(prefix)]
        if method == "GET" and path.startswith(base + "releases?per_page=100&page="):
            start = 100 * (int(path.rsplit("=", 1)[1]) - 1)
            return self.releases[start : start + 100]
        if (method, path) == ("POST", base + "releases"):
            self.releases.append({"id": len(self.releases) + 1, "assets": [], **fields})
            return self.releases[-1]
        uploads = "https://uploads.github.com/"
        release = self.releases[int(path.removeprefix(uploads).split("/")[4]) - 1]
        if method == "POST" and path.startswith(uploads):
            name = path.split("?name=")[1]
            if name == self.fail_upload:
                raise RuntimeError("connection lost")
            assert name not in [asset["name"] for asset in release["assets"]]
            data = Path(source).read_bytes() + (b"x" if name == self.damage else b"")
            release["assets"].append({"name": name, "digest": "sha256:" + hashlib.sha256(data).hexdigest()})
            return release["assets"][-1]
        assert method in ("GET", "PATCH") and path == f"{base}releases/{release['id']}"
        if method == "PATCH":
            # GitHub does this to a draft when the request has no tag name.
            release["tag_name"] = f"untagged-{release['id']}"
            release["prerelease"] = False
            release.update(fields)
        return release


class DraftReleaseTest(unittest.TestCase):
    def setUp(self):
        self.github = FakeGitHub()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in NUGET + TRAY:
            (self.root / name).write_text(name)
        for patch in (
            mock.patch.object(draft_release.subprocess, "run", self.github.run),
            mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "owner/repo"}),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def call(self, command, names, commit=COMMIT, version="1.2.0"):
        arguments = [command, "--version", version, "--commit", commit]
        if command == "add":
            arguments += ["--note", f"Note for {names[0]}"]
            names = [str(self.root / name) for name in names]
        self.errors = io.StringIO()
        with contextlib.redirect_stderr(self.errors):
            return draft_release.main(arguments + names)

    def refused(self, message, command, names, **options):
        before = copy.deepcopy(self.github.releases)
        self.assertEqual(self.call(command, names, **options), 1)
        self.assertIn(message, self.errors.getvalue())
        self.assertEqual(self.github.releases, before)

    def test_both_orders_make_one_draft(self):
        for first, second in ((TRAY, NUGET), (NUGET, TRAY)):
            with self.subTest(first=first[0]):
                self.github.releases.clear()
                for names in (first, second):
                    self.assertEqual(self.call("check", names), 0)
                    self.assertEqual(self.call("add", names), 0, self.errors.getvalue())
                [release] = self.github.releases
                self.assertEqual({asset["name"] for asset in release["assets"]}, set(NUGET + TRAY))
                self.assertEqual(release["body"], f"Note for {first[0]}\n\nNote for {second[0]}")
                self.assertEqual(release["tag_name"], "v1.2.0")
                self.assertEqual(release["target_commitish"], COMMIT)
                self.assertEqual(release["name"], "Pyloros .NET 1.2.0")
                self.assertIs(release["draft"], True)
                self.assertIs(release["prerelease"], False)

    def test_version_with_a_hyphen_is_a_prerelease(self):
        for names in (TRAY, NUGET):
            self.assertEqual(self.call("add", names, version="1.2.0-rc.1"), 0, self.errors.getvalue())
        self.assertIs(self.github.releases[0]["prerelease"], True)

    def test_other_tags_and_releases_do_not_matter(self):
        self.github.tags = ["refs/tags/v1.2.0-rc.1"]
        self.github.releases = [{"tag_name": "tray-v0.1.0", "name": "Pyloros Tray 0.1.0", "draft": True}]
        self.assertEqual(self.call("check", TRAY), 0)

    def test_draft_after_a_full_page_of_releases_is_found(self):
        self.github.releases = [{"tag_name": f"v0.{n}.0", "name": ""} for n in range(100)]
        self.github.releases.append(
            {"id": 101, "tag_name": "v1.2.0", "name": "", "draft": True, "target_commitish": "b" * 40}
        )
        self.refused("is for commit", "check", TRAY)

    def test_used_version_is_refused(self):
        for command in ("check", "add"):
            with self.subTest(command=command):
                self.github.tags = ["refs/tags/v1.2.0"]
                self.refused("Tag v1.2.0 already exists", command, TRAY)
                self.github.tags = []
                release = {"id": 1, "tag_name": "v1.2.0", "name": "", "draft": False, "target_commitish": COMMIT}
                self.github.releases = [release]
                self.refused("already published", command, TRAY)
                self.github.releases[0]["draft"] = True
                self.refused("is for commit", command, TRAY, commit="b" * 40)
                self.github.releases.append(dict(self.github.releases[0], id=2))
                self.refused("more than one", command, TRAY)
                # An edit in the browser can remove the tag name from a draft.
                self.github.releases = [dict(release, name="Pyloros .NET 1.2.0", tag_name="untagged-1")]
                self.refused("has the tag untagged-1", command, TRAY)
                self.github.releases = []

    def test_check_refuses_files_that_are_already_there(self):
        self.assertEqual(self.call("add", TRAY), 0)
        self.refused(f"already has {TRAY[0]}", "check", TRAY)

    def test_repeated_job_finishes_an_interrupted_upload(self):
        self.github.fail_upload = NUGET[1]
        with self.assertRaises(RuntimeError):
            self.call("add", NUGET)
        self.github.fail_upload = ""
        for _ in range(2):
            self.assertEqual(self.call("add", NUGET), 0, self.errors.getvalue())
        [release] = self.github.releases
        self.assertEqual([asset["name"] for asset in release["assets"]], NUGET)
        self.assertEqual(release["body"], f"Note for {NUGET[0]}")

    def test_different_file_is_never_replaced(self):
        self.assertEqual(self.call("add", TRAY), 0)
        (self.root / TRAY[0]).write_text("another build")
        self.refused(f"has a different {TRAY[0]}", "add", TRAY)

    def test_damaged_upload_is_reported(self):
        self.github.damage = TRAY[0]
        self.assertEqual(self.call("add", TRAY), 1)
        self.assertIn("Do not publish it", self.errors.getvalue())


if __name__ == "__main__":
    unittest.main()
