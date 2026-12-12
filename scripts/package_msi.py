#!/usr/bin/env python3
"""Package a completed build.sh Windows x64 build as a per-machine MSI."""

import argparse
import configparser
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OBJDIR = ROOT / "src/denbrowser-obj"
WXS = ROOT / "installer/windows/DenBrowser.wxs"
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


def wix_bin():
    if sys.platform != "win32":
        raise ValueError("MSI packaging requires Windows and MozillaBuild")
    wix = Path(os.environ.get("WIX", r"C:\Program Files (x86)\WiX Toolset v3.14")).resolve() / "bin"
    for tool in ("heat.exe", "candle.exe", "light.exe"):
        if not (wix / tool).is_file():
            raise ValueError(f"Missing {wix / tool}. Install WiX 3.14.1 or set WIX to its root.")
    banner = subprocess.check_output([wix / "candle.exe", "-?"])
    if b"3.14.1." not in banner:
        raise ValueError(f"Expected WiX 3.14.1 in {wix}")
    return wix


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


def build_msi(wix, payload, dev, revision, output):
    ini = configparser.ConfigParser(interpolation=None)
    ini.read(payload / "application.ini", encoding="utf-8")
    version = product_version(ini["App"]["Version"], revision)
    name = "DenBrowser-Dev" if dev else "DenBrowser"
    dest = output / f"{name}-{version}-x64.msi"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as work:
        # Never load DLLs or register COM servers when harvesting this tree.
        subprocess.run([
            wix / "heat.exe", "dir", payload, "-nologo", "-ag", "-scom", "-sreg",
            "-srd", "-sfrag", "-cg", "BrowserFiles", "-dr", "InstallFolder",
            "-var", "var.Payload", "-out", "Files.wxs",
        ], cwd=work, check=True)
        subprocess.run([
            wix / "candle.exe", "-nologo", "-arch", "x64", f"-dPayload={payload}",
            f"-dDev={int(dev)}", f"-dVersion={version}", WXS, "Files.wxs",
        ], cwd=work, check=True)
        subprocess.run([
            wix / "light.exe", "-nologo", "-spdb", "-dcl:mszip",
            "-out", dest.name, "DenBrowser.wixobj", "Files.wixobj",
        ], cwd=work, check=True)
        (Path(work) / dest.name).replace(dest)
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
    wix = wix_bin()
    if args.check:
        print(f"[msi] Using {wix}")
        return

    objdir = args.objdir.resolve()
    check_build(objdir, args.dev)
    dist = objdir / "dist"
    with tempfile.TemporaryDirectory(prefix="denbrowser-msi-", dir=dist) as tmp:
        payload = Path(tmp)
        stage_browser(objdir, payload)
        prepare_payload(dist / "bin", payload, args.dev)
        dest = build_msi(wix, payload, args.dev, args.revision, OUTPUT)
    print(f"[msi] Created {dest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, configparser.Error, subprocess.CalledProcessError) as exc:
        sys.exit(f"[msi] ERROR: {exc}")
