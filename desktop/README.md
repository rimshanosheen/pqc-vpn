# QryptVPN desktop app

Tauri 2 (Rust, `src-tauri/`) with a React + TypeScript interface (`src/`).
For macOS, see [MACOS.md](MACOS.md).

## Look at the interface without a server

```bash
npm install
npm run dev     # then open http://localhost:1420/?demo
```

`?demo` plays a scripted session (`src/demo.ts`), so it needs no server,
WireGuard, admin rights or Rust.

## Run the real app

```bash
npm run tauri dev
```

The WireGuard tunnel needs WireGuard installed and an elevated terminal.

## Windows installer

CI builds it on request: on GitHub, **Actions → CI → Run workflow**, open that run, then **Artifacts →
QryptVPN-windows-x64**. To build it yourself (Rust MSVC, Visual Studio C++
Build Tools and Node needed), from the repo root:

```powershell
powershell -ExecutionPolicy Bypass -File desktop\scripts\build-installer.ps1
```

It runs on 64-bit Windows 10 and 11 and installs WireGuard and WebView2 if
the PC lacks them. It isn't code-signed, so SmartScreen warns on first run:
**More info → Run anyway**.

## Kill switch (Windows)

While connected, everything outside the tunnel is blocked
(`src-tauri/src/killswitch.rs`). **Settings → Allow local devices** exempts
printers and file shares. The block stays if the app stops without a
Disconnect. To get back online, any of these works:

- open the app and choose **Reconnect** or **Restore internet without the VPN**
- in an admin terminal: `& "C:\Program Files\QryptVPN\desktop.exe" --restore-internet`
- restart the computer

Uninstalling the app also removes the block. macOS has no kill switch yet,
and the app says so there.

## Where things are

| Path | What |
|---|---|
| `src/App.tsx` | the window: sidebar and the open tab |
| `src/pages/` | one file per tab |
| `src/useVpn.ts` | all talk with the Rust side: commands and the 5 s tick events |
| `src/settings.ts` | saved choices and the theme |
| `src/App.css` | styles; the colours are the variables at the top |
| `branding/` | the brand's original files |
| `src/Logo.tsx` | the mark and wordmark used in the app |
| `public/logo.svg` | the app icon |

After changing the app icon, run `npx tauri icon public/logo.svg` to rebuild
`src-tauri/icons`. The `ios` and `android` folders it adds aren't used.
