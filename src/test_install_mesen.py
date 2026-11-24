import hashlib
import io
import json
import runpy
import stat
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import install_mesen


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.destination = self.root / "mesen"
        self.root_patch = patch.object(install_mesen, "ROOT", self.root)
        self.dest_patch = patch.object(install_mesen, "DEST", self.destination)
        self.root_patch.start()
        self.dest_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.addCleanup(self.dest_patch.stop)
        self.addCleanup(self.temp.cleanup)

    def test_existing_binary_is_not_replaced_or_downloaded(self):
        self.destination.mkdir()
        binary = self.destination / "Mesen"
        binary.write_bytes(b"already installed")
        binary.chmod(0o755)
        with patch.dict("os.environ", {}, clear=True), patch.object(install_mesen, "request") as request:
            install_mesen.install()
            request.assert_not_called()
        self.assertEqual(binary.read_bytes(), b"already installed")

    def test_override_skips_installation(self):
        binary = self.root / "custom-Mesen"
        binary.write_bytes(b"custom")
        binary.chmod(0o755)
        with patch.dict("os.environ", {"MESEN_BIN": str(binary)}), \
                patch.object(install_mesen, "request") as request:
            install_mesen.install()
            request.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_invalid_existing_directory_is_preserved(self):
        self.destination.mkdir()
        (self.destination / "personal.txt").write_text("keep")
        with patch.dict("os.environ", {}, clear=True), \
                self.assertRaisesRegex(ValueError, "inspect it manually"):
            install_mesen.install()
        self.assertEqual((self.destination / "personal.txt").read_text(), "keep")

    def test_verified_archive_installs_only_into_empty_destination(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            member = zipfile.ZipInfo("Mesen")
            member.external_attr = (stat.S_IFREG | 0o755) << 16
            bundle.writestr(member, b"emulator")
        data = archive.getvalue()
        release = {
            "tag_name": "2.2.1",
            "assets": [{
                "name": "Mesen_2.2.1_Linux_x64.zip",
                "browser_download_url": "https://github.com/nesdev-org/MesenCE/releases/download/2.2.1/Mesen_2.2.1_Linux_x64.zip",
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            }],
        }
        def fetch(url):
            return io.BytesIO(json.dumps(release).encode() if url == install_mesen.API else data)
        with patch.dict("os.environ", {}, clear=True), patch.object(install_mesen, "request", side_effect=fetch), \
                patch.object(install_mesen.platform, "machine", return_value="x86_64"), \
                patch.object(install_mesen.sys, "platform", "linux"):
            install_mesen.install()
        binary = self.destination / "Mesen"
        self.assertEqual(binary.read_bytes(), b"emulator")
        self.assertTrue(binary.stat().st_mode & 0o111)

    def test_platform_asset_selection(self):
        cases = (
            ("linux", "aarch64", "Linux_ARM64", Path("Mesen")),
            ("darwin", "arm64", "macOS_ARM64_AppleSilicon", Path("Mesen.app/Contents/MacOS/Mesen")),
            ("darwin", "x86_64", "macOS_x64_Intel", Path("Mesen.app/Contents/MacOS/Mesen")),
            ("win32", "AMD64", "Windows", Path("Mesen.exe")),
        )
        for system, machine, suffix, binary in cases:
            with self.subTest(system=system, machine=machine), \
                    patch.object(install_mesen.sys, "platform", system), \
                    patch.object(install_mesen.platform, "machine", return_value=machine):
                self.assertEqual(install_mesen.platform_release(), (suffix, binary))

    def test_macos_nested_app_and_windows_binary_archives(self):
        for system, machine, suffix, executable in (
                ("darwin", "arm64", "macOS_ARM64_AppleSilicon", "Mesen.app/Contents/MacOS/Mesen"),
                ("win32", "AMD64", "Windows", "Mesen.exe")):
            with self.subTest(system=system):
                destination = self.root / system
                archive = io.BytesIO()
                with zipfile.ZipFile(archive, "w") as outer:
                    if system == "darwin":
                        app = io.BytesIO()
                        with zipfile.ZipFile(app, "w") as inner:
                            member = zipfile.ZipInfo(executable)
                            member.external_attr = (stat.S_IFREG | 0o755) << 16
                            inner.writestr(member, b"emulator")
                        outer.writestr("Mesen.app.zip", app.getvalue())
                    else:
                        member = zipfile.ZipInfo(executable)
                        member.external_attr = (stat.S_IFREG | 0o755) << 16
                        outer.writestr(member, b"emulator")
                data = archive.getvalue()
                name = f"Mesen_2.2.1_{suffix}.zip"
                release = {
                    "tag_name": "2.2.1",
                    "assets": [{
                        "name": name,
                        "browser_download_url": f"https://github.com/nesdev-org/MesenCE/releases/download/2.2.1/{name}",
                        "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                    }],
                }
                def fetch(url, release=release, data=data):
                    return io.BytesIO(json.dumps(release).encode() if url == install_mesen.API else data)
                with patch.dict("os.environ", {}, clear=True), \
                        patch.object(install_mesen, "DEST", destination), \
                        patch.object(install_mesen, "request", side_effect=fetch), \
                        patch.object(install_mesen.sys, "platform", system), \
                        patch.object(install_mesen.platform, "machine", return_value=machine):
                    install_mesen.install()
                self.assertEqual((destination / executable).read_bytes(), b"emulator")

    def archive(self, *members):
        """Build a real ZIP, including Unix file types where specified."""
        output = io.BytesIO()
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name: 'Mesen'", category=UserWarning)
            with zipfile.ZipFile(output, "w") as bundle:
                for name, data, mode in members:
                    info = zipfile.ZipInfo(name)
                    info.external_attr = mode << 16
                    bundle.writestr(info, data)
        return output.getvalue()

    def release(self, data, **changes):
        name = "Mesen_2.2.1_Linux_x64.zip"
        asset = {
            "name": name,
            "browser_download_url": f"https://github.com/nesdev-org/MesenCE/releases/download/2.2.1/{name}",
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
        }
        release = {"tag_name": "2.2.1", "assets": [asset]}
        release.update(changes)
        return release

    def install_from(self, release, data):
        def fetch(url):
            return io.BytesIO(json.dumps(release).encode() if url == install_mesen.API else data)

        with patch.dict("os.environ", {}, clear=True), \
                patch.object(install_mesen, "request", side_effect=fetch) as request, \
                patch.object(install_mesen.platform, "machine", return_value="x86_64"), \
                patch.object(install_mesen.sys, "platform", "linux"):
            install_mesen.install()
        return request

    def assert_no_installation(self):
        self.assertFalse(self.destination.exists())
        self.assertEqual(list(self.root.glob(".mesen-setup-*")), [])

    def test_unsupported_platforms_do_not_request_releases(self):
        for system, machine in (("freebsd", "x86_64"), ("linux", "i386"),
                                ("darwin", "ppc"), ("win32", "i386")):
            with self.subTest(system=system, machine=machine), \
                    patch.object(install_mesen.sys, "platform", system), \
                    patch.object(install_mesen.platform, "machine", return_value=machine), \
                    patch.object(install_mesen, "request") as request:
                with self.assertRaisesRegex(ValueError, "no official MesenCE binary"):
                    install_mesen.install()
                request.assert_not_called()
        self.assert_no_installation()

    def test_invalid_override_does_not_download(self):
        for kind in ("missing", "directory", "nonexecutable"):
            with self.subTest(kind=kind):
                target = self.root / kind
                if kind == "directory":
                    target.mkdir()
                elif kind == "nonexecutable":
                    target.write_bytes(b"not runnable")
                    target.chmod(0o644)
                with patch.dict("os.environ", {"MESEN_BIN": str(target)}), \
                        patch.object(install_mesen, "request") as request, \
                        self.assertRaisesRegex(ValueError, "not an executable file"):
                    install_mesen.install()
                request.assert_not_called()
        self.assert_no_installation()

    def test_symlinked_destination_is_never_followed(self):
        actual = self.root / "personal"
        actual.mkdir()
        (actual / "Mesen").write_bytes(b"personal executable")
        self.destination.symlink_to(actual, target_is_directory=True)
        with patch.dict("os.environ", {}, clear=True), \
                patch.object(install_mesen, "request") as request, \
                self.assertRaisesRegex(ValueError, "refusing symlinked"):
            install_mesen.install()
        request.assert_not_called()
        self.assertEqual((actual / "Mesen").read_bytes(), b"personal executable")

    def test_request_rejects_untrusted_original_and_redirect_urls(self):
        for url in ("http://github.com/release", "https://github.com.evil.test/release",
                    "https://example.org/release", "file:///tmp/release"):
            with self.subTest(url=url), patch.object(install_mesen.urllib.request, "urlopen") as open_url:
                with self.assertRaisesRegex(ValueError, "official GitHub HTTPS"):
                    install_mesen.request(url)
                open_url.assert_not_called()

        class Response(io.BytesIO):
            def __init__(self, final_url):
                super().__init__(b"payload")
                self.final_url = final_url

            def geturl(self):
                return self.final_url

        for final in ("http://github.com/release", "https://evil.example/release",
                      "https://release-assets.githubusercontent.com.evil.test/release"):
            response = Response(final)
            with self.subTest(final=final), \
                    patch.object(install_mesen.urllib.request, "urlopen", return_value=response), \
                    self.assertRaisesRegex(ValueError, "redirected outside GitHub HTTPS"):
                install_mesen.request(install_mesen.API)
            self.assertTrue(response.closed)
        response = Response("https://release-assets.githubusercontent.com/download")
        with patch.object(install_mesen.urllib.request, "urlopen", return_value=response) as open_url:
            self.assertIs(install_mesen.request(install_mesen.API), response)
        request = open_url.call_args.args[0]
        self.assertEqual(request.get_header("User-agent"), "mesen-mcp-setup")
        self.assertEqual(open_url.call_args.kwargs["timeout"], 45)
        response.close()

    def test_unpack_rejects_unsafe_paths_and_file_types(self):
        for name, mode in (
                ("../escape", stat.S_IFREG | 0o644),
                ("/absolute", stat.S_IFREG | 0o644),
                ("dir\\escape", stat.S_IFREG | 0o644),
                ("link", stat.S_IFLNK | 0o777),
                ("device", stat.S_IFCHR | 0o600)):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.root) as temp:
                destination = Path(temp)
                data = self.archive((name, b"malicious", mode))
                with zipfile.ZipFile(io.BytesIO(data)) as bundle, \
                        self.assertRaisesRegex(ValueError, "unsafe archive member"):
                    install_mesen.unpack(bundle, destination)
                self.assertEqual(list(destination.rglob("*")), [])
        self.assertFalse((self.root / "escape").exists())

    def test_unpack_rejects_duplicate_members_and_oversize_contents(self):
        data = self.archive(("Mesen", b"first", stat.S_IFREG | 0o755),
                            ("Mesen", b"second", stat.S_IFREG | 0o755))
        with tempfile.TemporaryDirectory(dir=self.root) as temp:
            with zipfile.ZipFile(io.BytesIO(data)) as bundle, \
                    self.assertRaisesRegex(ValueError, "duplicate archive member"):
                install_mesen.unpack(bundle, Path(temp))
            self.assertEqual((Path(temp) / "Mesen").read_bytes(), b"first")
        data = self.archive(("Mesen", b"too big", stat.S_IFREG | 0o755))
        with tempfile.TemporaryDirectory(dir=self.root) as temp, \
                patch.object(install_mesen, "MAX_UNPACKED", 3), \
                zipfile.ZipFile(io.BytesIO(data)) as bundle, \
                self.assertRaisesRegex(ValueError, "release contents exceed size limit"):
            install_mesen.unpack(bundle, Path(temp))
        self.assert_no_installation()

    def test_unpack_creates_nested_directories(self):
        data = self.archive(("nested/", b"", stat.S_IFDIR | 0o755),
                            ("nested/Mesen", b"ok", stat.S_IFREG | 0o755))
        with tempfile.TemporaryDirectory(dir=self.root) as temp:
            with zipfile.ZipFile(io.BytesIO(data)) as bundle:
                install_mesen.unpack(bundle, Path(temp))
            self.assertEqual((Path(temp) / "nested/Mesen").read_bytes(), b"ok")

    def test_untrusted_release_metadata_never_downloads_asset(self):
        data = self.archive(("Mesen", b"ok", stat.S_IFREG | 0o755))
        for label, release in (
                ("draft", self.release(data, draft=True)),
                ("prerelease", self.release(data, prerelease=True)),
                ("missing tag", self.release(data, tag_name=None)),
                ("unsafe tag", self.release(data, tag_name="../../bad")),
                ("no asset", self.release(data, assets=[])),
                ("duplicate asset", self.release(data, assets=self.release(data)["assets"] * 2)),
                ("untrusted URL", self.release(data, assets=[
                    dict(self.release(data)["assets"][0], browser_download_url="https://evil.example/asset")])),
                ("missing digest", self.release(data, assets=[
                    dict(self.release(data)["assets"][0], digest="")])),
                ("bad digest format", self.release(data, assets=[
                    dict(self.release(data)["assets"][0], digest="sha256:NOT_HEX")]))):
            with self.subTest(label=label), \
                    patch.dict("os.environ", {}, clear=True), \
                    patch.object(install_mesen.platform, "machine", return_value="x86_64"), \
                    patch.object(install_mesen.sys, "platform", "linux"), \
                    patch.object(install_mesen, "request",
                                 return_value=io.BytesIO(json.dumps(release).encode())) as request:
                with self.assertRaises(ValueError):
                    install_mesen.install()
                request.assert_called_once_with(install_mesen.API)
            self.assert_no_installation()

    def test_bad_digest_and_archive_size_leave_no_installation(self):
        data = self.archive(("Mesen", b"ok", stat.S_IFREG | 0o755))
        mismatched = self.release(data)
        mismatched["assets"][0]["digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "SHA-256 does not match"):
            self.install_from(mismatched, data)
        self.assert_no_installation()
        with patch.object(install_mesen, "MAX_ARCHIVE", len(data) - 1), \
                self.assertRaisesRegex(ValueError, "archive exceeds size limit"):
            self.install_from(self.release(data), data)
        self.assert_no_installation()

    def test_malformed_archive_and_missing_binary_leave_no_installation(self):
        for data, error in (
                (b"not a ZIP", zipfile.BadZipFile),
                (self.archive(("readme.txt", b"not executable", stat.S_IFREG | 0o644)), ValueError),
                (self.archive(("../escape", b"bad", stat.S_IFREG | 0o644)), ValueError)):
            with self.subTest(error=error), self.assertRaises(error):
                self.install_from(self.release(data), data)
            self.assert_no_installation()

    def test_macos_rejects_unexpected_outer_archive(self):
        data = self.archive(("readme.txt", b"unexpected", stat.S_IFREG | 0o644))
        with patch.object(install_mesen.sys, "platform", "darwin"), \
                patch.object(install_mesen.platform, "machine", return_value="arm64"), \
                patch.dict("os.environ", {}, clear=True), \
                patch.object(install_mesen, "request") as request, \
                self.assertRaisesRegex(ValueError, "must contain only Mesen.app.zip"):
            name = "Mesen_2.2.1_macOS_ARM64_AppleSilicon.zip"
            release = {"tag_name": "2.2.1", "assets": [{
                "name": name,
                "browser_download_url": f"https://github.com/nesdev-org/MesenCE/releases/download/2.2.1/{name}",
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            }]}
            request.side_effect = lambda url: io.BytesIO(
                json.dumps(release).encode() if url == install_mesen.API else data)
            install_mesen.install()
        self.assert_no_installation()

    def test_destination_appearing_during_install_is_preserved(self):
        data = self.archive(("Mesen", b"download", stat.S_IFREG | 0o755))
        original_unpack = install_mesen.unpack

        def race(bundle, contents):
            original_unpack(bundle, contents)
            self.destination.mkdir()
            (self.destination / "personal.txt").write_text("keep")

        with patch.object(install_mesen, "unpack", side_effect=race), \
                self.assertRaisesRegex(ValueError, "appeared during installation"):
            self.install_from(self.release(data), data)
        self.assertEqual((self.destination / "personal.txt").read_text(), "keep")
        self.assertFalse((self.destination / "Mesen").exists())
        self.assertEqual(list(self.root.glob(".mesen-setup-*")), [])

    def test_entrypoint_returns_blocked_exit_status_on_failure(self):
        import contextlib

        error_output = io.StringIO()
        with patch.dict("os.environ", {"MESEN_BIN": str(self.root / "missing")}), \
                contextlib.redirect_stderr(error_output), \
                self.assertRaises(SystemExit) as exit_status:
            runpy.run_path(str(Path(install_mesen.__file__)), run_name="__main__")
        self.assertEqual(exit_status.exception.code, 2)
        self.assertIn("BLOCKED: Mesen setup: MESEN_BIN is not an executable file", error_output.getvalue())
        self.assert_no_installation()


if __name__ == "__main__":
    unittest.main()
