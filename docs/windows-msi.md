# Building the Windows MSI

Run the commands below from the repository root in a **MozillaBuild shell** on
Windows. Start with the [normal Firefox build prerequisites](../README.md#prerequisites).
The MSI is optional. Without `--msi`, the usual build needs no installer tools.

## One-time setup

Install [WiX Toolset 3.14.1](https://github.com/wixtoolset/wix3/releases/tag/wix3141rtm)
on the build machine and reopen MozillaBuild. The script looks for
`bin/heat.exe`, `bin/candle.exe` and `bin/light.exe` under `WIX`, falling back to
`C:\Program Files (x86)\WiX Toolset v3.14`. For a portable install, extract
`wix314-binaries.zip` into a `bin` directory and set its parent as the WiX root.

```bash
# Only for a portable install with tools in C:\tools\wix3141\bin
export WIX='C:\tools\wix3141'
```

```bash
python3 scripts/package_msi.py --check
```

WiX is the only extra toolchain. Packaging uses the Firefox build's configured
`mozmake` and Python's standard library. WiX requires the Windows Installer
service for its database validation checks. Use a Windows build host with
that service available. No WiX installation is needed on client machines.

The pinned version matches the existing Windows build environment.
[WiX v3 is out of community support](https://www.firegiant.com/wixtoolset/).
Use trusted build inputs. The MSI uses standard Windows Installer actions
and contains no WiX bootstrapper or custom action.

## Build or repackage

```bash
# Production, with an explicit ESR version
./build.sh --msi --ffversion 153.9.0

# Alternatively, package the last successful build.sh output without recompiling
python3 scripts/package_msi.py

# For a new release on the same ESR, increase the revision
./build.sh --msi --msi-revision 1 --ffversion 153.9.0

# Development only
./build.sh --dev --msi
```

The first example produces **`build/msi/DenBrowser-153.9.0-x64.msi`**.
The single file includes all cabinets and is unsigned. A dev MSI has
`DenBrowser-Dev-` in its filename. When repackaging, pass `--dev` for a dev
build and `--revision N` for a nonzero release number. To reuse a build from
another checkout on the same machine, pass `--objdir C:/path/to/src/denbrowser-obj`.
Keep the original source tree and object directory in place. Run the full build
after changing configuration, patches, or branding.

Firefox's `stage-package` target selects the runtime files from the release
manifest and builds both `omni.ja` archives in a fresh staging directory.
The MSI omits the NSIS uninstall helper. Windows Installer manages removal.
The packager copies the effective files from `src/denbrowser-obj/dist/bin`
after Step 6 of `build.sh`.

| Installed under the application directory | Production | Development |
| --- | --- | --- |
| `distribution/policies.json` | Full policy | DevTools lock removed |
| `mozilla.cfg` and `defaults/pref/autoconfig.js` | Absent, locks compiled by patch 017 | Step 6 AutoConfig files |
| Site rules, proxy configuration and new-tab shortcuts | Built into the browser | Built into the browser |

The installer never needs the source `site-config.json` or private key files.
It installs for all users in the native 64-bit Program Files folder, normally
`C:\Program Files\DenBrowser`, and adds a Start menu shortcut. Registration of
the [optional den: link handler](../README.md#opening-links-from-other-applications-den-links)
remains a separate deployment step.

## Upgrades

Windows Installer [compares three version fields](https://learn.microsoft.com/en-us/windows/win32/msi/productversion).
The MSI uses `major.minor.(patch * 100 + revision)`. The revision defaults to 0
and ranges from 0 to 99. For example, ESR 153.9.0 revision 1 gives MSI
153.9.1, and ESR 153.9.1 revision 0 gives MSI 153.9.100. The browser still
displays its original ESR version.

Keep the published MSI for repair and removal. Each packaging run generates
a new product code. Increase the revision for each different deployment of
the same ESR patch, including policy-only releases. A newer MSI replaces the
older version in the installation transaction. A different MSI with the same
or lower version is blocked. Production and dev share the installation path
and require an explicit uninstall to switch variants. Keep the two upgrade
codes in `installer/windows/DenBrowser.wxs` stable across releases.

## Verification

Run the packaging tests without building Firefox or installing WiX.

```bash
python3 -B -m unittest discover -s test/windows_msi -v
```

For release testing, close DenBrowser and use an elevated PowerShell prompt
on a disposable Windows x64 machine. Place the MSI in the current directory.

```powershell
msiexec.exe /i ".\DenBrowser-153.9.0-x64.msi" /qn /norestart /L*v ".\install.log"
```

1. Confirm the Start menu launches `C:\Program Files\DenBrowser\denbrowser.exe`.
   Compare the SHA-256 of the installed `distribution\policies.json` with the
   corresponding Step 6 file. Check the AutoConfig files against the table above.
2. Install the next revision with the same command and its new filename.
   Confirm there is one Installed Apps entry and the new policy is present.
   Verify that the older MSI and an opposite-mode MSI are rejected.
3. Uninstall with the **currently installed** MSI. Verify that the shortcut
   and package-owned files were removed.

```powershell
msiexec.exe /x ".\DenBrowser-153.9.1-x64.msi" /qn /norestart /L*v ".\uninstall.log"
```
