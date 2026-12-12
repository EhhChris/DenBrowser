# Building the Windows MSI

Run the commands below from the repository root in a **MozillaBuild shell** on
Windows. Start with the [normal Firefox build prerequisites](../README.md#prerequisites).
The MSI is optional. Without `--msi`, the usual build needs no installer tools.

## One-time setup

Use the [Windows x64 .NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
and a build host with the Windows Installer service available for validation.
The repository pins [WiX 7.0.1](https://www.nuget.org/packages/wix/7.0.1) as a
local .NET tool in `.config/dotnet-tools.json`. The manifest allows it to run
on the newer .NET runtime included with that SDK. Neither dependency is
needed on the client. A global WiX installation can remain in place.

Before using the official binaries, review the [WiX 7 agreement](https://github.com/wixtoolset/wix/blob/v7.0.1/src/setup/OSMFEULA.rtf).
Its maintenance fee applies to revenue-generating use by users with at least
US$10,000 in annual gross revenue, subject to the exemptions in the agreement.
The license of the software being packaged does not decide this.

If you agree, run these commands once per build account on each machine.
The initial restore requires access to NuGet or a configured package mirror.

```bash
dotnet tool restore
dotnet tool run wix -- eula accept wix7
python3 scripts/package_msi.py --check
```

Run `dotnet tool restore` again if the manifest changes. The build never
accepts the agreement on your behalf. The preflight prints the local tool
version. WiX checks [EULA acceptance](https://docs.firegiant.com/wix/osmf/)
when building the MSI.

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

WiX collects files only from that staging directory. The packager runs
`wix build` followed by `wix msi validate` and replaces the output MSI only
when both succeed. If validation fails, any previous MSI stays in place.

| Installed under the application directory | Production | Development |
| --- | --- | --- |
| `distribution/policies.json` | Full policy | DevTools lock removed |
| `mozilla.cfg` and `defaults/pref/autoconfig.js` | Absent, locks compiled by patch 017 | Step 6 AutoConfig files |
| Site rules, proxy configuration and new-tab shortcuts | Built into the browser | Built into the browser |

The installer never needs the source `site-config.json` or private key files.
It installs for all users in the native 64-bit Program Files folder, normally
`C:\Program Files\DenBrowser`, and adds a Start menu shortcut.

## Den links

Both MSI variants register [`den:` links](../README.md#opening-links-from-other-applications-den-links)
for all users under `HKLM\SOFTWARE\Classes\den`. The installer uses the installed
executable path and the existing launcher arguments `-osint -url "%1"`. No
PowerShell deployment script or extra build dependency is required.

The MSI checks the machine registration during install, repair, upgrade and
uninstall. It manages a free scheme or matching DenBrowser values, including
a matching registration created by `scripts/register-den-protocol.ps1`.
Uninstall removes those values. If another program owns the command or the
registration conflicts, the MSI leaves it alone and the browser installation
can proceed. Per-user registrations take precedence and remain untouched.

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
2. Check the default value of `HKLM\SOFTWARE\Classes\den\shell\open\command`.
   Expect `"C:\Program Files\DenBrowser\denbrowser.exe" -osint -url "%1"`.
   From a **non-elevated** PowerShell session without a per-user override,
   run `Start-Process 'den:https://example.com/'` with a URL allowed by your
   site policy. Check that DenBrowser opens the wrapped URL.
3. Install the next revision with the same command and its new filename.
   Confirm there is one Installed Apps entry and the new policy is present.
   Check the link again. Verify that the older MSI and an opposite-mode
   MSI are rejected.
4. Uninstall with the **currently installed** MSI. Verify that the shortcut,
   package-owned files and DenBrowser protocol values were removed.

```powershell
msiexec.exe /x ".\DenBrowser-153.9.1-x64.msi" /qn /norestart /L*v ".\uninstall.log"
```

Repeat with a different handler registered before installation, then with
one that takes over after installation. In both cases verify that repair,
upgrade and uninstall preserve the other handler's registry values.
