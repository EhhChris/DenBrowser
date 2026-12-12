#!/usr/bin/env python3
"""Package a completed build.sh Windows x64 build as a per-machine MSI."""

import argparse
import configparser
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OBJDIR = ROOT / "src/denbrowser-obj"
WXS = ROOT / "installer/windows/DenBrowser.wxs"
WIX = ("dotnet", "tool", "run", "wix", "--")
OUTPUT = ROOT / "build/msi"
POLICY = "distribution/policies.json"
AUTOCONFIG = ("mozilla.cfg", "defaults/pref/autoconfig.js")


def product_version(version, revision):
    # MSI compares three integers. Reserve two digits for DenBrowser rebuilds.
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?(?:esr)?", version)
    if not match or not 0 <= revision <= 99:
        raise ValueError("Expected a numeric Firefox ESR version and revision 0-99")
    major, minor, patch = map(int, match.groups("0"))
    build = patch * 100 + revision
    if major > 255 or minor > 255 or build > 65535:
        raise ValueError(f"{version} revision {revision} exceeds MSI version limits")
    return f"{major}.{minor}.{build}"


def check_wix():
    if sys.platform != "win32":
        raise ValueError("MSI packaging requires Windows and MozillaBuild")
    # Always resolve the tool manifest in this checkout, even when build.sh
    # runs from the Firefox source tree or uses a different object directory.
    try:
        subprocess.run([*WIX, "--version"], cwd=ROOT, check=True)
    except FileNotFoundError as exc:
        raise ValueError("Install the .NET SDK for Windows. See docs/windows-msi.md.") from exc
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"WiX unavailable. Run 'dotnet tool restore' in {ROOT}.") from exc


def check_build(objdir, dev):
    info = json.loads((objdir / "mozinfo.json").read_text(encoding="utf-8"))
    if (info["appname"], info["os"], info["processor"]) != ("denbrowser", "win", "x86_64"):
        raise ValueError("Expected a Windows x64 DenBrowser build")
    # build.sh enables the crash reporter only in dev mode.
    if info["crashreporter"] != dev:
        raise ValueError("Requested mode differs from the compiled build. Check --dev.")


def stage_browser(objdir, payload):
    # Use Firefox's release manifest and omnijar packager. The configured
    # mozmake may live under .mozbuild rather than on the shell's PATH.
    config = (objdir / "config/autoconf.mk").read_text(encoding="utf-8")
    make = re.search(r"^GMAKE[ \t]*=[ \t]*(\S.*)$", config, re.MULTILINE)
    if not make:
        raise ValueError("Missing GMAKE in config/autoconf.mk. Run build.sh first.")
    subprocess.run(
        [make[1].strip(), "stage-package", f"MOZ_PKG_DIR={payload.name}"],
        cwd=objdir / "browser/installer", check=True,
    )


def prepare_payload(dist_bin, payload, dev):
    for name in ("denbrowser.exe", "xul.dll", "omni.ja", "browser/omni.ja", "application.ini"):
        if not (payload / name).is_file():
            raise ValueError(f"Firefox staging did not produce {name}")
    if (payload / "application.ini").read_bytes() != (dist_bin / "application.ini").read_bytes():
        raise ValueError("Staged application.ini differs from the build")

    # Only Step 6 knows the effective configuration. Don't ship site-config,
    # key material, the source mozilla.cfg, or a second (NSIS) uninstaller.
    (payload / "uninstall/helper.exe").unlink(missing_ok=True)
    policy = json.loads((dist_bin / POLICY).read_text(encoding="utf-8"))["policies"]
    if dev and "DisableDeveloperTools" in policy:
        raise ValueError("Dev build still has a Developer Tools policy")
    if not dev and policy.get("DisableDeveloperTools") is not True:
        raise ValueError("Developer tools policy does not match the requested mode")
    for name in AUTOCONFIG:
        if (dist_bin / name).is_file() != dev or (not dev and (payload / name).exists()):
            raise ValueError(f"Unexpected or missing {name} for this build mode")
    runtime_files = (POLICY, *AUTOCONFIG) if dev else (POLICY,)
    for name in runtime_files:
        target = payload / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dist_bin / name, target)


def build_msi(payload, dev, revision, output):
    ini = configparser.ConfigParser(interpolation=None)
    ini.read(payload / "application.ini", encoding="utf-8")
    version = product_version(ini["App"]["Version"], revision)
    name = "DenBrowser-Dev" if dev else "DenBrowser"
    dest = output / f"{name}-{version}-x64.msi"
    output.mkdir(parents=True, exist_ok=True)
    font = payload.resolve() / "fonts/TwemojiMozilla.ttf"
    # WIX1101 reports use of an explicit language fallback. Twemoji has a
    # version but no language resource, so its neutral LANGID is intentional.
    font_args = ["-d", f"EmojiFont={font}", "-sw1101"] if font.is_file() else []
    with tempfile.TemporaryDirectory(dir=output) as work:
        candidate = Path(work).resolve() / dest.name
        subprocess.run([
            *WIX, "build", "-arch", "x64", "-dcl", "mszip",
            "-d", f"Payload={payload.resolve()}", "-d", f"Dev={int(dev)}",
            "-d", f"Version={version}", *font_args, WXS, "-o", candidate,
        ], cwd=ROOT, check=True)
        # The WiX CLI runs ICE validation separately from compilation.
        subprocess.run([*WIX, "msi", "validate", candidate], cwd=ROOT, check=True)
        candidate.replace(dest)
    return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objdir", type=Path, default=OBJDIR,
                        help="existing Firefox object directory (default: src/denbrowser-obj)")
    parser.add_argument("--dev", action="store_true", help="package a --dev build")
    parser.add_argument("--revision", type=int, default=0, help="release within the ESR patch (0-99)")
    parser.add_argument("--check", action="store_true", help="check dependencies before compiling")
    args = parser.parse_args()
    if not 0 <= args.revision <= 99:
        parser.error("--revision must be between 0 and 99")
    check_wix()
    if args.check:
        return

    objdir = args.objdir.resolve()
    check_build(objdir, args.dev)
    dist = objdir / "dist"
    with tempfile.TemporaryDirectory(prefix="denbrowser-msi-", dir=dist) as tmp:
        payload = Path(tmp)
        stage_browser(objdir, payload)
        prepare_payload(dist / "bin", payload, args.dev)
        dest = build_msi(payload, args.dev, args.revision, OUTPUT)
    print(f"[msi] Created {dest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, configparser.Error, subprocess.CalledProcessError) as exc:
        sys.exit(f"[msi] ERROR: {exc}")
