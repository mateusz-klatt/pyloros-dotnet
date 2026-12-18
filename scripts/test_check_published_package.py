import contextlib
import http.client
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_published_package as check

ENTRIES = {"Pyloros.nuspec": b"nuspec", "lib/net10.0/Pyloros.Managed.dll": b"MZ-signed"}


def make_package(entries: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buffer.getvalue()


def not_found() -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://api.nuget.org", 404, "Not Found", None, None)


class ComparePackagesTest(unittest.TestCase):
    def test_ignores_the_signature_order_and_compression(self):
        published = dict(reversed(ENTRIES.items())) | {".signature.p7s": b"repository signature"}
        self.assertEqual(
            check.compare_packages(make_package(ENTRIES), make_package(published, zipfile.ZIP_STORED)), 2
        )

    def test_rejects_any_other_difference(self):
        dll = "lib/net10.0/Pyloros.Managed.dll"
        cases = {
            "changed": ENTRIES | {dll: b"MZ-other"},
            "missing": {"Pyloros.nuspec": b"nuspec"},
            "extra": ENTRIES | {"tools/install.ps1": b"x"},
            "nested signature name": ENTRIES | {"lib/.signature.p7s": b"x"},
        }
        for name, published in cases.items():
            with self.subTest(name), self.assertRaisesRegex(ValueError, "different build"):
                check.compare_packages(make_package(ENTRIES), make_package(published))

    def test_rejects_empty_and_duplicate_entries(self):
        with self.assertRaisesRegex(ValueError, "no entries"):
            check.read_entries(make_package({".signature.p7s": b"x"}))
        buffer = io.BytesIO()
        with self.assertWarns(UserWarning), zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr("a", b"1")
            zf.writestr("a", b"2")
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            check.read_entries(buffer.getvalue())

    def test_limits_the_unpacked_size(self):
        package = make_package({"a": b"0" * 600, "b": b"0" * 600})
        with mock.patch.object(check, "MAX_PACKAGE_BYTES", 1000), self.assertRaisesRegex(ValueError, "too large"):
            check.read_entries(package)


class MainTest(unittest.TestCase):
    def run_main(self, answers: list, wait: str = "60") -> tuple[int, str, mock.Mock, mock.Mock]:
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "Pyloros.1.0.0-RC.1.nupkg"
            package.write_bytes(make_package(ENTRIES))
            with (
                mock.patch.object(check, "fetch", side_effect=answers) as fetch,
                mock.patch.object(check.time, "sleep") as sleep,
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(output),
            ):
                code = check.main(["--package", str(package), "--version", "1.0.0-RC.1", "--wait-seconds", wait])
        return code, output.getvalue(), fetch, sleep

    def test_waits_until_the_package_is_available(self):
        errors = [not_found(), TimeoutError("read timed out"), http.client.IncompleteRead(b"")]
        code, output, fetch, sleep = self.run_main([*errors, make_package(ENTRIES)])
        self.assertEqual((code, fetch.call_count, sleep.call_count), (0, 4, 3), output)
        fetch.assert_called_with(
            "https://api.nuget.org/v3-flatcontainer/pyloros/1.0.0-rc.1/pyloros.1.0.0-rc.1.nupkg"
        )

    def test_fails_when_the_package_never_appears(self):
        code, output, fetch, _ = self.run_main([not_found()], wait="0")
        self.assertEqual((code, fetch.call_count), (1, 1))
        self.assertIn("::error::Could not download", output)

    def test_fails_at_once_on_a_different_or_broken_package(self):
        for published in (make_package(ENTRIES | {"Pyloros.nuspec": b"other"}), b"<html>"):
            with self.subTest(published=published[:6]):
                code, output, fetch, _ = self.run_main([published])
                self.assertEqual((code, fetch.call_count), (1, 1))
                self.assertIn("::error::", output)


class FetchTest(unittest.TestCase):
    def test_limits_the_download_size(self):
        with (
            mock.patch.object(check, "MAX_PACKAGE_BYTES", 4),
            mock.patch.object(check.urllib.request, "urlopen") as urlopen,
        ):
            urlopen.side_effect = lambda *_, **__: io.BytesIO(b"1234")
            self.assertEqual(check.fetch("https://example.invalid"), b"1234")
            urlopen.side_effect = lambda *_, **__: io.BytesIO(b"12345")
            with self.assertRaisesRegex(ValueError, "too large"):
                check.fetch("https://example.invalid")


if __name__ == "__main__":
    unittest.main()
