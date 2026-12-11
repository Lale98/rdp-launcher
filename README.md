# RDP Launcher

A small Windows app that keeps your Remote Desktop connections in one searchable list and starts `mstsc` with the saved credentials, without a password prompt. Connections can be stored locally and, optionally, read from a [Passbolt](https://www.passbolt.com/) server.

## Installation

The app is published on Nexus as the npm package `@utility/rdp-launcher`, for Windows 10/11 x64. It needs [Node.js](https://nodejs.org/) (for npm).

Tell npm where the `@utility` packages live (once per PC):

```
npm config set @utility:registry https://nexus.tapmylife.com/repository/npm-hosted/
```

If Nexus asks for credentials, sign in first with `npm login --registry https://nexus.tapmylife.com/repository/npm-hosted/`. Then install it:

```
npm install -g @utility/rdp-launcher
```

Start it with `rdp-launcher` from any terminal. The exe is not code-signed, so the first time you run it Windows SmartScreen may show "Windows protected your PC". Choose **More info**, then **Run anyway**.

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

Local connections are secondary to Passbolt: add one with `Ctrl+N` in the list or **Settings → Add local connection**, then save a name, address (`host` or `host:port`), username, folder and password. **Edit** and **Delete** (right-click a row) work on local rows only. When editing, an empty password keeps the current one; tick **Clear password** to remove it (mstsc will then ask for it).

In the list: type to search all folders (name, address, username), click a column header to sort, use the arrow keys, `Enter` or a double click to connect, `F5` to refresh.

## Folders and recent

Folders are listed on the left: **Recent** (the last 10 connections you started), **All**, and your folder tree. Create folders with **New folder**; right-click a folder to add a subfolder, rename or delete it (only an empty folder can be deleted). Move a connection by dragging its row onto a folder (drop it on **All** for the root) or with **Move to folder** in the row menu.

- Passbolt folders are mirrored in the tree.
- Moving a Passbolt connection only changes it in this app; nothing is written to the Passbolt server.
- Folders, moves and recent connections are stored encrypted together with the local connections. After the first save with this version, an older version of the app can no longer read `connections.bin`.

The theme follows the Windows light/dark setting; **Settings → Appearance** can force light or dark.

The panel on the right shows the selected connection. For Passbolt rows it shows the description and, with **Show notes**, the encrypted notes (decrypted on request, cleared when you select another row or Windows locks).

## Passbolt (optional)

Open **Settings** (shown automatically at the first start) and enter the server URL, your private key file (`.asc`, exported from Passbolt; type the path or pick it with **Browse…**) and its passphrase. After connecting you can delete the `.asc` file: the key is stored encrypted by the app.

- Only resources whose URI has the form `rdp://host[:port]` are shown, with source `Passbolt`. The resource username and password are used to connect.
- If the server asks for a second factor, only **TOTP** (the 6-digit code) is supported. The device is remembered when the server allows it.
- The server's key fingerprint is pinned when you connect: the check detects a server key change and the app then refuses to connect. Transport security relies on HTTPS (the URL must start with `https://`).
- When Passbolt is connected, its passphrase is asked on a dedicated screen after each start and after each Windows lock (the passphrase is never stored). **Skip** shows the list with an inline prompt instead.
- Passbolt is always optional: if it is unreachable or the passphrase is wrong, local connections keep working.
- Resources with encrypted metadata (Passbolt v5) are implemented but untested.

Example: server `https://passbolt.example.com`, resource URI `rdp://10.0.0.5:3390`, username `alice`.

## Configuration

All app files live in `%APPDATA%\rdp-launcher` (`config.toml`, `connections.bin`, `key.bin`, `mfa.bin`). `config.toml` is plain text and holds no secrets:

- `local_protection`: `"dpapi"` or `"master"`, chosen at first start.
- `[passbolt]` table (written by Settings): `url` and `server_fingerprint`.
- `rdp_options`: the lines are added as they are to every generated `.rdp` file:

```toml
rdp_options = [
    "screen mode id:i:2",
    "use multimon:i:0",
    "redirectclipboard:i:1",
]
```

Any [RDP file setting](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/rdp-files) can be added here.

## Security model

Files in `%APPDATA%\rdp-launcher\`:

| File | Content | Protection |
|------|---------|------------|
| `config.toml` | protection mode, Passbolt URL and server fingerprint, `rdp_options` | none (no secrets) |
| `connections.bin` | local connections and passwords, plus folders, moves and recent connections | DPAPI, or XChaCha20-Poly1305 with an Argon2id-derived key (master password) |
| `key.bin` | your Passbolt private key (still passphrase-protected) | DPAPI |
| `mfa.bin` | Passbolt "remember device" cookie | DPAPI |

- Passwords, passphrases, the master password and tokens are never written to disk in clear text and never logged. The Passbolt passphrase and the master key are kept in memory only.
- To connect, a temporary `rdp-launcher-*.rdp` file is created in `%TEMP%` with the password as a DPAPI blob (not clear text). It is deleted 10 seconds after mstsc starts; any left over (the app closed within 10 seconds, or a crash) are removed at the next start. mstsc shows its "unknown publisher" consent dialog for unsigned `.rdp` files.
- When the Windows session is locked (`Win+L`) the master key and the Passbolt passphrase are dropped from memory; unlock again on return.

## Starting over

Close the app and delete `%APPDATA%\rdp-launcher` (local connections are lost). DPAPI-protected data cannot be read on another PC or Windows profile.

## Fonts

The UI uses [Inter](https://rsms.me/inter/), under the SIL Open Font License; the license text is in `assets/fonts/OFL.txt`. Icons come from [Lucide](https://lucide.dev/), under the ISC license; the license text is in `assets/fonts/LUCIDE-LICENSE.txt`.

## License

MIT OR Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
