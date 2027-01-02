# Pyloros Windows System Tray (`Pyloros.Tray`)

`Pyloros.Tray` is a per-user Windows `.NET 10` WinForms tray supervisor for
`pylorosctl.exe serve-proxy`. It is marked `<IsPackable>false</IsPackable>` and
is **not** shipped inside the `Pyloros` NuGet client library package.

![Pyloros Tray dialog for client github-java with code 4YZ6-MZW3, 54 seconds remaining and a Reject button](images/tray-approval.png)

A live request from GitHub Actions on 17 December 2026, approved with a YubiKey
(PIV) in [this reader check](https://github.com/mateusz-klatt/pyloros-java/actions/runs/50047697807).
The comparison code is valid for one request only.

![Pyloros Tray dialog for client home-wsl with code 35GX-TEAZ, 15 seconds remaining and a Reject button](images/tray-approval-hand.png)

A Linux PAM test on the same day, approved by hand with a Mastercard CDA implant
after the account password. The terminal showed the same code:

```text
Pyloros: request code 35GX-TEAZ via reader reader.home.internal (15s). Tap your token only if the reader shows the same code.
pamtester: successfully authenticated
```

## Architecture & Security Properties

- **User session (no Session 0 Windows Service):** Windows Smart Card access is
  already handled by the built-in `SCardSvr` service. Running `pylorosctl.exe
  serve-proxy` as a supervised child process inside the logged-in user's desktop
  session binds approvals to physical user presence and avoids cross-session IPC.
- **Session lock protection:** On `SessionLock`, `SessionLogoff`,
  `ConsoleDisconnect`, or `RemoteDisconnect`, `Pyloros.Tray` automatically
  rejects any active approval request and rejects incoming requests until
  `SessionUnlock`.
- **Per-user autostart (zero UAC):** The tray context menu offers a
  **Start with Windows** toggle backed by
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\PylorosTray` with an
  explicitly quoted local path. Autostart registration is refused for binaries or
  configuration files located in temporary directories, UNC paths, Win32 device
  paths, or alternate data streams. A custom proxy executable disables
  the tray's autostart toggle.
- **No secrets in activity logs or tooltips:** Only sanitized status text and
  client host names appear in history; comparison codes and operation details
  are shown only while an approval dialog is active and cleared immediately when
  the request ends.

## Machine-Readable Proxy IPC (`--approval-mode jsonl`)

`Pyloros.Tray` launches:

```text
pylorosctl.exe serve-proxy --config <path> --approval-mode jsonl --jsonl-events 4 --hello-in-handle <handle> --hello-out-handle <handle>
```

UTF-8 JSON Lines (one object per line, max 4096 bytes):

- **Proxy → Tray (`stdout`):**
  - `{"type":"ready","listen":"0.0.0.0:8443"}`
  - `{"type":"requested","id":1,"client":"holzera","code":"ABCD-EFGH","remaining_ms":15000,"protocol":3}`
  - `{"type":"requested","id":2,"client":"holzera","code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sudo","account":"alice","requester":"alice","tty":"/dev/pts/3"},"op_digest":"348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7"}`
    (`protocol` is `2`, `3`, `4`, or `5`; `op` and `op_digest` appear for protocols `4` and `5`, and protocol `5` adds `"method":"hello"` and `"purpose":"auth"` or `"enroll"` with `op: {"kind":"enroll","account":"..."}` for enrollment)
  - `{"type":"approved","id":1,"client":"holzera"}`
  - `{"type":"rejected","id":1,"client":"holzera"}`
  - `{"type":"expired","id":1,"client":"holzera"}`
  - `{"type":"failed","id":1,"client":"holzera","reason":"card removed during exchange","pcsc":"0x80100016"}`
    (`reason` and `pcsc` are optional; `pcsc` is the PC/SC status of the reader)
  - `{"type":"tap_again","id":1,"client":"holzera","remaining_ms":9000,"reason":"card removed during exchange","pcsc":"0x80100016"}`
    (the tap broke off, and the same request waits for another one; the dialog asks for it)
  - `{"type":"busy","client":"other-host"}`
- **Tray → Proxy (`stdin`):**
  - `{"type":"displayed","id":1}` (protocols 2 and 3)
  - `{"type":"displayed","id":2,"op_digest":"<64 lowercase hex characters>"}` (protocol 4; fields are emitted strictly in `type`, `id`, `op_digest` order)
  - `{"type":"reject","id":1}`
  - `{"type":"shutdown"}`

For protocol 4 requests, the tray validates every operation field against the
allowed character and length rules, rebuilds the canonical operation description
from the plain-text values it shows (`UseMnemonic = false`), verifies
`SHA-256(D) == op_digest`, and sends that digest in `displayed`. If verification
fails, the tray shows nothing from the request, rejects it immediately, and
reports `Request from <host> rejected: the operation could not be checked.`
For protocol 2 and 3 requests, the dialog shows
`Operation: not stated (older client)` and sends a plain `displayed` command.

The tray acknowledges a request after rendering its dialog in an active, unlocked
Windows session. The proxy waits for the matching acknowledgment before polling
for a token. While a UAC prompt or the Ctrl+Alt+Del screen covers the desktop,
the tray does not acknowledge the request. It checks again twice a second until
the request expires. If such a screen appears after the acknowledgment, the tray
rejects the request, because the proxy cannot take an acknowledgment back.
If UAC prompts are set to appear without dimming the desktop, such a prompt is an
ordinary window and the tray does not notice it. Closing the dialog rejects the
request. The tray stops its child proxy if the event stream ends unexpectedly or
contains invalid data.

For protocol 5 (Windows Hello), the tray additionally uses the inherited
anonymous pipe handles (`--hello-in-handle` / `--hello-out-handle`, restricted
via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). Enable Hello per client with
repeatable `allow_windows_hello = <host_alias>` entries in `proxy.conf`
(recommended `request_timeout_ms = 35000`); `Pyloros.Tray` 1.6.0 has no UI
toggle or manual Hello key-deletion button. The dialog shows **Approve** with
no initial focus, no implicit `Enter` activation, and a 1-second guard delay;
it re-verifies `op_digest` before calling Windows Hello, refuses Remote Desktop
sessions, and attempts to delete newly created credentials automatically if an
enrollment fails or is cancelled. Hardware protection of 1.6.0 Hello keys is
not verified. See the
[Pyloros Windows Hello guide](https://github.com/mateusz-klatt/pyloros/blob/master/docs/windows-hello.md)
(available with Pyloros 1.6.0).

## Windows package

The **Windows tray package** GitHub Actions workflow runs the tray tests on
Windows x64 and stages the tray application as a ZIP with a SHA-256 manifest.
Use the x64 .NET 10 Desktop Runtime and extract the ZIP before starting the
application. `REVISION.txt` records the source commit used to build the ZIP.

Download and unpack the Pyloros command-line tool separately. The tray
requires an existing proxy configuration and a build of `pylorosctl.exe` that
supports `serve-proxy --jsonl-events 4` and the `--hello-in-handle` /
`--hello-out-handle` flags (Pyloros 1.6.0 or newer). Older releases do not
support level 4. The tray cannot use them and shows `Error (pylorosctl.exe does
not support this tray; install both from the same release)`. Check the proxy
build before launching the tray.

```powershell
.\pylorosctl.exe serve-proxy --help
```

## Windows installer

The **Release Windows tray** workflow (`.github/workflows/tray-release.yml`)
builds the installer from `master` and a published Pyloros release. In that
installer, every program file has the Pyloros Authenticode signature and a
timestamp: the tray and its helper, `pylorosctl.exe`, the uninstaller, and the
installer itself.
The workflow installs the package on a clean runner, checks each installed
file, and leaves a draft release. The [release guide](../../docs/releasing.md)
lists the steps.

`scripts/build_tray_installer.ps1` does the packaging. It runs twice: with
`-PrepareSigning` it exports the tray files and the uninstaller for signing,
and with `-SignedDirectory` it compiles the installer from the signed copies.
It rejects files without a valid, timestamped signature from the Pyloros
certificate. It needs PowerShell 7.3 or later and
[Inno Setup](https://jrsoftware.org/inno-setup/downloads).

The application is installed under Program Files with a Start Menu shortcut.
The .NET 10 Desktop Runtime is installed separately. Set or clear
**Start with Windows** from the tray menu. Clear it before uninstalling if it was
enabled. The installer leaves the firewall and external proxy configuration,
certificates, and data in place.

CI also builds a separately named preview installer from the exact tray ZIP.
The preview includes the tray application only. It has its own Program Files
directory and entry in Installed Apps. The preview is not signed. Use `-Preview`
and omit the proxy and signing arguments to compile that variant locally.

## Adding a client

**Add Client...** in the tray menu issues a certificate for a new client and adds
it to `proxy.conf`. Windows asks for administrator rights, because only
administrators can read the CA key. The tray and the proxy never open it. A small
native program, `Pyloros.Tray.AddClient.exe`, does this step and then exits. It
shows the client name and asks once more before it issues a certificate. Choose
**No** if you did not just add that client.

The tray saves `ca.pem`, `client.pem` and `client.key` in a new `pyloros-<name>`
folder that only your account and SYSTEM can open. Move the files to the client
over a channel you trust, then delete the folder. Until then, any program running
under your account can read the key. The certificate is valid for 365 days. The
tray restarts the proxy after any open request has ended.

The new folder goes into `%LOCALAPPDATA%\Pyloros\clients`, which the tray creates
when it is needed. Explorer hides `AppData`, so paste the path into its address
bar. **Browse...** selects another place. Do not choose a folder that OneDrive or
another cloud program synchronizes, because it would upload the private key. With
OneDrive folder backup, that includes Documents, Pictures and the desktop. The
tray does not check this.

If the proxy rejects the proposed configuration or the client files cannot be
saved, the helper leaves `proxy.conf` alone. It also checks for edits made
during approval and before replacing the file. The lock coordinates Add Client
requests only. Another program can still rename a new file over `proxy.conf`
between the final check and replacement. Wait for Add Client to finish before
editing the configuration.

The tray checks whether the restarted proxy reports that it is ready. If it
cannot confirm the restart, the new entry and credentials are already saved.
Keep the files and check the proxy status before using the client.

After an interrupted operation, an administrator can inspect the `issue-<id>`
directory under `ca` and the `proxy.conf.<id>.new` file in the data directory.
The helper only cleans up files it created for the current request.

### Where the CA key lives

| Path | Who can open it |
| --- | --- |
| `C:\ProgramData\Pyloros` with `proxy.conf`, `ca.pem`, `server.pem`, `server.key` | Administrators and SYSTEM. The tray's account can read. |
| `C:\ProgramData\Pyloros\ca` with `ca.pem` and `ca.key` | Administrators and SYSTEM only |

Keeping `ca.key` on the reader host has a cost: anyone with administrator rights
there can issue certificates, including one for the reader's name. Keep an
offline backup. To keep the key offline instead, leave out the `ca` folder and
issue certificates with `pylorosctl pki issue-client` on another machine.

The installer does not create a CA. Run these commands in PowerShell as
administrator to create both folders with the right permissions. Set `$account`
to the account that runs the tray:

```powershell
$account = "$env:USERDOMAIN\$env:USERNAME"
$data = "$env:ProgramData\Pyloros"
New-Item -ItemType Directory $data
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${account}:(OI)(CI)RX"
icacls $data /setowner '*S-1-5-32-544'
New-Item -ItemType Directory "$data\ca"
icacls "$data\ca" /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
icacls "$data\ca" /setowner '*S-1-5-32-544'
```

Only then copy the files from the table into them, from the same window. Copy
instead of moving: a copied file gets the folder's permissions, a moved file can
keep its old ones.

Do not open the `ca` folder in File Explorer. Its **Continue** button
[permanently gives your account full control](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/dont-have-permission-access-folder)
of the folder and its files. Any program that you run could then read the CA key,
and **Add Client...** refuses to run.

To check, run the first command in PowerShell as administrator. For the folder
and for each file it should list only SYSTEM and Administrators. If it lists
another account, put that name into the second command, and then run the first
one again:

```powershell
icacls "$env:ProgramData\Pyloros\ca" /t
icacls "$env:ProgramData\Pyloros\ca" /remove:g 'COMPUTER\account' /t
```

**Add Client...** refuses to run if other accounts can change these files or read
the `ca` folder. It works only in a tray installed by the installer and with the
default paths, so it is disabled when the tray was started with another
`--config` or `--proxy-exe`. Paths in `proxy.conf` must be full paths.

## Usage

```powershell
# Default paths: sibling pylorosctl.exe and %ProgramData%\Pyloros\proxy.conf
.\Pyloros.Tray.exe

# Explicit paths (e.g. pilot directory)
.\Pyloros.Tray.exe --proxy-exe "C:\Program Files\Pyloros Tray\pylorosctl.exe" --config "C:\ProgramData\Pyloros\proxy.conf"
```
