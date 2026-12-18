# RDP Launcher

A small Windows app that keeps your Remote Desktop, SSH and web connections in one searchable list and starts `mstsc` (RDP), `ssh` or the browser with the saved credentials, without a password prompt. It also runs on macOS, with some differences (see **macOS**). Connections can be stored locally and, optionally, read from a [Passbolt](https://www.passbolt.com/) server.

## Installation

The app is published on Nexus as the npm package `@utility/rdp-launcher`, for Windows 10/11 x64. It needs [Node.js](https://nodejs.org/) (for npm). SSH connections need the Windows OpenSSH client 8.4 or newer (for `SSH_ASKPASS_REQUIRE`); Windows 10 and 11 ship a newer one.

Tell npm where the `@utility` packages live (once per PC):

```
npm config set @utility:registry https://nexus.tapmylife.com/repository/npm-hosted/
```

If Nexus asks for credentials, sign in first with `npm login --registry https://nexus.tapmylife.com/repository/npm-hosted/`. Then install it:

```
npm install -g @utility/rdp-launcher
```

Start it with `rdp-launcher` from any terminal. The exe is not code-signed, so the first time you run it Windows SmartScreen may show "Windows protected your PC". Choose **More info**, then **Run anyway**.

## macOS

There is no package for macOS: build the app on the Mac that will run it. You need [Rust](https://rustup.rs/) and the Xcode command line tools (`xcode-select --install`). Then run:

```
scripts/bundle-macos.sh
```

It creates `target/release/RDP Launcher.app`, which you can move to **Applications**. The app is signed ad hoc, so macOS sees every new build as a different app: the first time it asks for access to the keychain item `rdp-launcher`, choose **Always Allow**.

The rest of this README describes Windows. On macOS:

- **RDP** connections open in Microsoft's [Windows App](https://apps.apple.com/app/windows-app/id1295203466) or, without it, in the default app for `.rdp` files. These apps cannot read a saved password from the `.rdp` file, so it is copied to the clipboard for 30 seconds: paste it when asked. Open sessions are not tracked: there is no "session open" indicator, and connecting again opens the connection again.
- **SSH** connections open in Terminal, and a saved password is entered automatically as on Windows. The command goes through a temporary script readable only by your user, which holds the password encrypted and deletes itself when it starts.
- Copied passwords stay on this Mac (no Universal Clipboard) and are marked as concealed, so clipboard managers that follow [nspasteboard.org](https://nspasteboard.org/) skip them.
- Files are in `~/Library/Application Support/rdp-launcher`. Instead of DPAPI they are encrypted (XChaCha20-Poly1305) with a random key in your login keychain. `config.toml` still says `"dpapi"`. Without that keychain item the files cannot be read.
- Shortcuts use `⌘` instead of `Ctrl`.
- There is no update check: pull the new version and build it again.

## Updates

At start-up the app asks npm for the latest version on Nexus (with the credentials npm already has). When there is a newer one, the status bar at the bottom says so: click **Update** and confirm. The app closes, installs the update with npm and opens again; npm's output is saved in `%APPDATA%\rdp-launcher\update.log`. Sessions already open stay open.

To update by hand, close the app and run:

```
npm update -g @utility/rdp-launcher
```

To remove the app: `npm uninstall -g @utility/rdp-launcher` (your connections stay in `%APPDATA%\rdp-launcher`, see **Starting over**).

## First start

The first time the app runs it opens the Passbolt setup (see below). **Skip** to use local connections only; you can connect Passbolt later from **Settings**.

Local connections are protected with your Windows account (DPAPI): no password to remember, and the data can only be opened by your Windows user on this PC. Installations set up with a **master password** by an earlier version keep asking for it at every start and after the Windows session is locked.

## Local connections

Local connections are secondary to Passbolt: add one with `Ctrl+N` in the list or **Settings → Add local connection**, then save a name, type (RDP, SSH or Web), address, username, folder and password. The address is `host` or `host:port` for RDP and SSH, a full `http://` or `https://` URL for Web. **Edit** (right-click a row, or **Edit connection** in the right panel) opens the editor for local rows; for Passbolt rows **Open in Passbolt** opens the resource page in the Passbolt web app; **Delete** works on local rows only. When editing, an empty password keeps the current one; tick **Clear password** to remove it (mstsc will then ask for it; ssh asks in the terminal; for Web nothing is copied).

In the list: type to search all folders (name, address, username), click a column header to sort, use the arrow keys, `Enter` or a double click to connect, `F5` to refresh.

## Types

Connections are of three types: **RDP**, **SSH** and **Web**; any other Passbolt resource is of type **Other**. The toolbar has a chip for each type, **Other** included; they filter the list, the search, **Recent** and the folder counts. With no chip on, every connection shows; with some on, only those types show. The choice is saved as `visible_kinds` in `config.toml`. The **Type** column shows the type of each row. Only RDP rows show the "session open" indicator.

### SSH

Connecting opens `ssh` in a new Windows Terminal window (`wt.exe`), or in a classic console window if Windows Terminal is not installed.

- With a saved password the login is automatic: the app is used as `SSH_ASKPASS` helper and answers the password prompt once (`NumberOfPasswordPrompts=1`, so a wrong password does not retry). The saved password is offered only to the target host's own password prompt; jump hosts (`ProxyJump`) prompt in the terminal. Without a saved password ssh behaves as usual (keys, agent).
- Host key confirmation, 2FA codes and key passphrases are typed in the terminal; non-ASCII input there may not be read correctly (console code page).
- Host and username are refused if they start with `-` or contain spaces, control characters or `;`. Entries of `ssh_options` (see **Configuration**) are refused if they contain control characters or `;`.
- Extra ssh arguments can be set with `ssh_options`.

### Web

Connecting opens the URL in the default browser; only `http://` and `https://` URLs are opened. The password is copied to the clipboard, excluded from the clipboard history and the cloud clipboard, and cleared after 30 seconds unless you copied something else in the meantime. If you close the app within those 30 seconds the password stays on the clipboard.

The row menu has **Copy username** (normal clipboard) and **Copy password** (same protection as above).

## Folders and recent

Folders are listed on the left: **Recent** (the last 10 connections you started), **All**, and your folder tree. Create folders with **New folder**; right-click a folder to add a subfolder, rename or delete it (only an empty folder can be deleted). Move a connection by dragging its row onto a folder (drop it on **All** for the root) or with **Move to folder** in the row menu.

- Passbolt folders are mirrored in the tree.
- Moving a Passbolt connection only changes it in this app; nothing is written to the Passbolt server.
- Folders, moves and recent connections are stored encrypted together with the local connections. An older version of the app can still read `connections.bin` but does not know the type: local SSH and Web connections show up as RDP, and saving with the older version makes that permanent.

The theme follows the Windows light/dark setting; **Settings → Appearance** can force light or dark.

The panel on the right shows the selected connection. For Passbolt rows it shows the description and, with **Show notes**, the encrypted notes (decrypted on request, cleared when you select another row or Windows locks).

## Passbolt (optional)

Open **Settings** (shown automatically at the first start) and enter the server URL, your private key file (`.asc`, exported from Passbolt; type the path or pick it with **Browse…**) and its passphrase. After connecting you can delete the `.asc` file: the key is stored encrypted by the app.

- Every resource is shown with source `Passbolt`. A URI `rdp://host[:port]`, `ssh://[user@]host[:port]` or `http://` / `https://` sets its type; the resource username and password are used to connect; the user in an `ssh://` URI is used only when the resource username is empty.
- With several URIs the first by priority wins: rdp, then ssh, then web. Without any of them (no URI, no scheme, another scheme) the resource is of type **Other**: it opens nothing, and launching it copies its password for 30 s.
- If the server asks for a second factor, only **TOTP** (the 6-digit code) is supported. The device is remembered when the server allows it.
- The server's key fingerprint is pinned when you connect: the check detects a server key change and the app then refuses to connect. Transport security relies on HTTPS (the URL must start with `https://`).
- When Passbolt is connected, its passphrase is asked on a dedicated screen after each start and after each Windows lock (the passphrase is never stored). **Skip** shows the list with an inline prompt instead.
- Passbolt is always optional: if it is unreachable or the passphrase is wrong, local connections keep working.
- Resources with encrypted metadata (Passbolt v5) are implemented but untested.

Example: server `https://passbolt.example.com`, resource URI `rdp://10.0.0.5:3390` (or `ssh://10.0.0.5:22`), username `alice`.

## Configuration

All app files live in `%APPDATA%\rdp-launcher` (`config.toml`, `connections.bin`, `key.bin`, `mfa.bin`). `config.toml` is plain text and holds no secrets:

- `local_protection`: `"dpapi"` or `"master"`, chosen at first start.
- `[passbolt]` table (written by Settings): `url` and `server_fingerprint`.
- `visible_kinds`: the types shown in the list, set by the toolbar chips; empty by default, which shows every type.
- `ssh_options`: extra arguments passed to `ssh`, none by default.
- `rdp_options`: the lines are added as they are to every generated `.rdp` file:

```toml
rdp_options = [
    "screen mode id:i:2",
    "use multimon:i:0",
    "redirectclipboard:i:1",
]
```

Any [RDP file setting](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/rdp-files) can be added here.

```toml
ssh_options = ["-o", "ServerAliveInterval=30"]
```

## Security model

Files in `%APPDATA%\rdp-launcher\`:

| File | Content | Protection |
|------|---------|------------|
| `config.toml` | protection mode, Passbolt URL and server fingerprint, `visible_kinds`, `rdp_options`, `ssh_options` | none (no secrets) |
| `connections.bin` | local connections and passwords, plus folders, moves and recent connections | DPAPI, or XChaCha20-Poly1305 with an Argon2id-derived key (master password) |
| `key.bin` | your Passbolt private key (still passphrase-protected) | DPAPI |
| `mfa.bin` | Passbolt "remember device" cookie | DPAPI |

- Passwords, passphrases, the master password and tokens are never written to disk in clear text and never logged. The Passbolt passphrase and the master key are kept in memory only.
- To connect, a temporary `rdp-launcher-*.rdp` file is created in `%TEMP%` with the password as a DPAPI blob (not clear text). It is deleted 10 seconds after mstsc starts; any left over (the app closed within 10 seconds, or a crash) are removed at the next start. mstsc shows its "unknown publisher" consent dialog for unsigned `.rdp` files.
- To log in over SSH the password is passed to ssh as a DPAPI blob in the `RDP_LAUNCHER_ASKPASS` environment variable of the ssh process, for the whole ssh session, so it is in the environment of the Windows Terminal and ssh processes started for it; only your Windows user on this PC can read it. ssh does not forward local variables unless configured: never add it to `SendEnv`.
- For Web connections the password sits on the clipboard for up to 30 seconds (see **Web**).
- When the Windows session is locked (`Win+L`) the master key and the Passbolt passphrase are dropped from memory; unlock again on return.

## Starting over

Close the app and delete `%APPDATA%\rdp-launcher` (local connections are lost). DPAPI-protected data cannot be read on another PC or Windows profile.

## Fonts

The UI uses [Inter](https://rsms.me/inter/), under the SIL Open Font License; the license text is in `assets/fonts/OFL.txt`. Icons come from [Lucide](https://lucide.dev/), under the ISC license; the license text is in `assets/fonts/LUCIDE-LICENSE.txt`.

## License

MIT OR Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
