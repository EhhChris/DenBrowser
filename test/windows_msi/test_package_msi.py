"""Run from the repo root with python3 -m unittest discover -s test/windows_msi."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree

from scripts import package_msi as msi


class ProductVersionTests(unittest.TestCase):
    def test_revision_orders_rebuilds_below_the_next_patch(self):
        self.assertEqual(msi.product_version("153.0esr", 0), "153.0.0")
        self.assertEqual(msi.product_version("153.9.0", 99), "153.9.99")
        self.assertEqual(msi.product_version("153.9.1esr", 0), "153.9.100")

    def test_invalid_version_or_revision(self):
        for version, revision in [
            ("153.9.0", -1), ("153.9.0", 100), ("153.0b1", 0),
            ("256.0", 0), ("153.256", 0), ("153.0.655", 36),
        ]:
            with self.subTest(version=version, revision=revision), self.assertRaises(ValueError):
                msi.product_version(version, revision)


class WixTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="DenBrowser test ")
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name) / "staged browser"
        self.stage.mkdir()
        (self.stage / "application.ini").write_text("[App]\nVersion=153.9.0\n")
        self.output = Path(temp.name) / "output"
        self.output.mkdir()

    def test_start_menu_shortcut_belongs_to_executable_key_path(self):
        ns = {"": "http://wixtoolset.org/schemas/v4/wxs"}
        doc = ElementTree.parse(msi.WXS)
        component = doc.find(".//Component[@Id='BrowserExe']", ns)
        exe = component.find("File[@KeyPath='yes']", ns)
        self.assertEqual(exe.get("Source"), r"$(Payload)\denbrowser.exe")
        shortcut = exe.find("Shortcut[@Directory='ProgramMenuFolder']", ns)
        self.assertEqual(shortcut.get("Advertise"), "yes")
        self.assertNotIn("Target", shortcut.attrib)
        feature = doc.find(".//Feature[@Id='Browser']", ns)
        self.assertIsNotNone(feature.find("ComponentRef[@Id='BrowserExe']", ns))
        excluded = {item.get("Files") for item in feature.findall("Files/Exclude", ns)}
        self.assertIn(exe.get("Source"), excluded)

    def test_den_protocol_matches_the_windows_launcher(self):
        ns = {"": "http://wixtoolset.org/schemas/v4/wxs"}
        doc = ElementTree.parse(msi.WXS)
        root = doc.find(".//Component[@Id='BrowserExe']/RegistryKey", ns)
        self.assertEqual(root.attrib, {"Root": "HKLM", "Key": "$(DenKey)"})
        self.assertIn(r'<?define DenKey="SOFTWARE\Classes\den" ?>', msi.WXS.read_text())
        values = root.findall("RegistryValue", ns)
        # The registry actions are conditional, so unrelated rows would be
        # skipped too. Revisit the guard before adding any other registration.
        self.assertEqual(doc.findall(".//RegistryValue", ns), values)
        self.assertTrue(all(v.get("Type") == "string" for v in values))
        self.assertEqual({(v.get("Key"), v.get("Name")): v.get("Value") for v in values}, {
            (None, None): "URL:DenBrowser Link",
            (None, "URL Protocol"): "",
            ("DefaultIcon", None): "[DenIcon]",
            (r"shell\open\command", None): "[DenCommand]",
        })
        command = doc.find(".//SetProperty[@Id='DenCommand']", ns)
        self.assertEqual(command.get("After"), "CostFinalize")
        self.assertEqual(command.get("Value"), '"[InstallFolder]denbrowser.exe" -osint -url "%1"')
        icon = doc.find(".//SetProperty[@Id='DenIcon']", ns)
        self.assertEqual(icon.get("Value"), "[InstallFolder]denbrowser.exe,0")

    def test_den_protocol_checks_ownership_on_write_and_removal(self):
        ns = {"": "http://wixtoolset.org/schemas/v4/wxs"}
        doc = ElementTree.parse(msi.WXS)
        for action in ("WriteRegistryValues", "RemoveRegistryValues"):
            step = doc.find(f".//InstallExecuteSequence/{action}", ns)
            self.assertEqual(step.get("Condition"), "ManageDenProtocol")
        guard = doc.find(".//SetProperty[@Id='ManageDenProtocol']", ns)
        self.assertEqual(guard.get("Value"), "1")
        condition = " ".join(guard.get("Condition").split())
        for prop, key, name, expected in [
            ("DEN_COMMAND", r"$(DenKey)\shell\open\command", None, "DEN_COMMAND ~= DenCommand"),
            ("DEN_DELEGATE", r"$(DenKey)\shell\open\command", "DelegateExecute", "NOT DEN_DELEGATE"),
            ("DEN_DESCRIPTION", "$(DenKey)", None, 'DEN_DESCRIPTION = "URL:DenBrowser Link"'),
            ("DEN_MARKER", "$(DenKey)", "URL Protocol", "NOT DEN_MARKER"),
            ("DEN_ICON", r"$(DenKey)\DefaultIcon", None, "DEN_ICON ~= DenIcon"),
        ]:
            with self.subTest(prop=prop):
                search = doc.find(f".//Property[@Id='{prop}'][@Secure='yes']/RegistrySearch", ns)
                self.assertEqual((search.get("Key"), search.get("Name")), (key, name))
                self.assertEqual((search.get("Root"), search.get("Bitness"), search.get("Type")),
                                 ("HKLM", "always64", "raw"))
                self.assertIn(expected, condition)

    def test_private_font_has_a_neutral_language_when_present(self):
        ns = {"": "http://wixtoolset.org/schemas/v4/wxs"}
        doc = ElementTree.parse(msi.WXS)
        font = doc.find(".//File[@Source='$(EmojiFont)']", ns)
        self.assertEqual(font.get("DefaultLanguage"), "0")
        self.assertEqual(font.get("Subdirectory"), "fonts")
        self.assertIsNotNone(doc.find(".//Files/Exclude[@Files='$(EmojiFont)']", ns))
        path = self.stage / "fonts/TwemojiMozilla.ttf"
        path.parent.mkdir()
        path.write_bytes(b"test font")
        with mock.patch.object(msi.subprocess, "run", side_effect=subprocess.CalledProcessError(1, [])) as cli:
            with self.assertRaises(subprocess.CalledProcessError):
                msi.build_msi(self.stage, False, 0, self.output)
        self.assertIn(f"EmojiFont={path.resolve()}", cli.call_args.args[0])

    def test_build_and_validate_with_local_tool(self):
        def run(args, *, cwd, check):
            self.assertEqual(cwd, msi.ROOT)
            self.assertTrue(check)
            self.assertEqual(args[:5], ["dotnet", "tool", "run", "wix", "--"])
            self.assertNotIn("-acceptEula", args)
            if args[5] == "build":
                self.assertEqual(args[args.index("-arch") + 1], "x64")
                self.assertIn(f"Payload={self.stage.resolve()}", args)
                self.assertNotIn("-sw1101", args)
                self.assertIn("Dev=1", args)
                self.assertIn("Version=153.9.2", args)
                self.assertIn(msi.WXS, args)
                args[args.index("-o") + 1].write_bytes(b"candidate")
            else:
                self.assertEqual(args[5:7], ["msi", "validate"])
                self.assertEqual(args[-1].read_bytes(), b"candidate")

        with mock.patch.object(msi.subprocess, "run", side_effect=run) as cli:
            result = msi.build_msi(self.stage, True, 2, self.output)
        self.assertEqual(cli.call_count, 2)
        self.assertEqual(result.name, "DenBrowser-Dev-153.9.2-x64.msi")
        self.assertEqual(result.read_bytes(), b"candidate")

    def test_failed_validation_preserves_previous_msi(self):
        dest = self.output / "DenBrowser-153.9.0-x64.msi"
        dest.write_bytes(b"previous")

        def run(args, **kwargs):
            if "validate" in args:
                raise subprocess.CalledProcessError(1, args)
            args[args.index("-o") + 1].write_bytes(b"unvalidated")

        with mock.patch.object(msi.subprocess, "run", side_effect=run):
            with self.assertRaises(subprocess.CalledProcessError):
                msi.build_msi(self.stage, False, 0, self.output)
        self.assertEqual(dest.read_bytes(), b"previous")
        self.assertEqual(list(self.output.iterdir()), [dest])


class PayloadTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.obj = Path(temp.name)
        self.bin = self.obj / "dist/bin"
        self.stage = self.obj / "dist/stage"
        (self.bin / "distribution").mkdir(parents=True)
        (self.bin / "defaults/pref").mkdir(parents=True)
        (self.stage / "browser").mkdir(parents=True)
        (self.stage / "uninstall").mkdir()
        for name in ("denbrowser.exe", "xul.dll", "omni.ja", "browser/omni.ja",
                     "application.ini", "uninstall/helper.exe"):
            (self.stage / name).write_bytes(b"staged")
        (self.bin / "application.ini").write_bytes(b"staged")
        (self.bin / "site-config.json").write_bytes(b"build only")
        (self.bin / "xpcshell.exe").write_bytes(b"build tool")
        (self.bin / msi.POLICY).write_bytes(b'{"policies":{"DisableDeveloperTools":true}}')

    def test_use_firefox_packager_in_an_isolated_directory(self):
        (self.obj / "config").mkdir()
        (self.obj / "config/autoconf.mk").write_text(
            "GMAKE = C:/build tools/mozmake.exe\nMOZ_APP_NAME = denbrowser\n"
        )
        with mock.patch.object(msi.subprocess, "run") as run:
            msi.stage_browser(self.obj, self.stage)
        run.assert_called_once_with(
            ["C:/build tools/mozmake.exe", "stage-package", "MOZ_PKG_DIR=stage"],
            cwd=self.obj / "browser/installer", check=True,
        )

    def test_release_uses_only_the_effective_policy_from_dist_bin(self):
        msi.prepare_payload(self.bin, self.stage, False)
        self.assertEqual((self.stage / msi.POLICY).read_bytes(), (self.bin / msi.POLICY).read_bytes())
        for name in (*msi.AUTOCONFIG, "uninstall/helper.exe", "xpcshell.exe", "site-config.json"):
            self.assertFalse((self.stage / name).exists(), name)

    def test_dev_uses_exact_step_six_files(self):
        (self.bin / msi.POLICY).write_bytes(b'{"policies":{"DisableTelemetry":true}}')
        for name in msi.AUTOCONFIG:
            (self.bin / name).write_bytes(b"dev version")
        msi.prepare_payload(self.bin, self.stage, True)
        for name in (msi.POLICY, *msi.AUTOCONFIG):
            self.assertEqual((self.stage / name).read_bytes(), (self.bin / name).read_bytes())

    def test_reject_missing_or_relaxed_production_policy(self):
        (self.bin / msi.POLICY).unlink()
        with self.assertRaises(FileNotFoundError):
            msi.prepare_payload(self.bin, self.stage, False)
        (self.bin / msi.POLICY).write_bytes(b'{"policies":{}}')
        with self.assertRaises(ValueError):
            msi.prepare_payload(self.bin, self.stage, False)
        with self.assertRaises(ValueError):
            msi.prepare_payload(self.bin, self.stage, True)  # Missing dev AutoConfig

    def test_reject_stale_config_or_incomplete_stage(self):
        (self.bin / "mozilla.cfg").write_bytes(b"left over")
        with self.assertRaisesRegex(ValueError, "mozilla.cfg"):
            msi.prepare_payload(self.bin, self.stage, False)
        (self.stage / "browser/omni.ja").unlink()
        with self.assertRaisesRegex(ValueError, "browser/omni.ja"):
            msi.prepare_payload(self.bin, self.stage, False)

    def test_reject_wrong_build_type_or_architecture(self):
        info = dict(appname="denbrowser", os="win", processor="x86_64", crashreporter=False)
        path = self.obj / "mozinfo.json"
        path.write_text(json.dumps(info))
        msi.check_build(self.obj, False)
        with self.assertRaises(ValueError):
            msi.check_build(self.obj, True)
        path.write_text(json.dumps(dict(info, processor="x86")))
        with self.assertRaises(ValueError):
            msi.check_build(self.obj, False)
