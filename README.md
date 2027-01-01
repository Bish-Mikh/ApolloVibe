<div align="center">
  <h1>ApolloVibe (Native Companion Bridge Edition)</h1>
  <p><strong>Windows game &amp; desktop streaming host built on <a href="https://github.com/vibesoftwarecoder/ApolloVibe">vibesoftwarecoder/ApolloVibe</a> (<code>v2026.6.1-ms8</code>) — featuring a 100% native C++ Companion Bridge inside <code>sunshine.exe</code> for 2-way live clipboard (text + images), unlimited file sharing, granular Web UI permissions, and low-latency USB/IP forwarding.</strong></p>

  <p>
    <a href="https://github.com/Bish-Mikh/ApolloVibe/releases/latest">
      <img src="https://img.shields.io/github/v/release/Bish-Mikh/ApolloVibe?label=Download%20Windows%20x64&color=7C4DFF&style=for-the-badge" alt="Download Latest Release" />
    </a>
    <a href="https://github.com/Bish-Mikh/Super-Artemis/releases/latest">
      <img src="https://img.shields.io/badge/Android%20Client-Super--Artemis-2EA44F?style=for-the-badge" alt="Super-Artemis Android Client" />
    </a>
    <img src="https://img.shields.io/badge/Platform-Windows%20x64-5865F2?style=for-the-badge" alt="Windows x64" />
    <img src="https://img.shields.io/badge/License-GPL--3.0-blue?style=for-the-badge" alt="GPL-3.0" />
  </p>
</div>

---

## Key Engineering Highlights

Designed to pair natively with **[Super-Artemis](https://github.com/Bish-Mikh/Super-Artemis/releases/latest)** — **zero Python**, **zero external helper scripts**, and **~20 MB RAM** footprint.

### ⚙️ Native C++ Companion Bridge (`--companion-worker`)
- **Nested Job Object Supervision**: Spawned automatically by `Sunshine.exe` (`NT AUTHORITY\SYSTEM`) inside a Nested Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and launched into the active logged-in desktop session (`Session 1`, Medium IL) for direct interactive clipboard and Desktop access.
- **Event-Driven Win32 Clipboard Listener**: Hidden top-level STA `HWND` using `AddClipboardFormatListener` (`WM_CLIPBOARDUPDATE`) with retry-safe `OpenClipboard`, `WM_ENDSESSION` handling, and permissive stop-event DACL for instant (<50 ms) clean teardown when `ApolloService` stops.

### 📋 2-Way Live Clipboard Sync (Text + Images + Screenshots)
- **PC → Android**: Syncs consecutive text copies and Windows `Win+Shift+S` screenshots directly into Android/Samsung Clipboard History in exact order.
- **Android → PC**: Writes incoming text and hardware screenshots in both `PNG` and `CF_DIB` formats with automatic 24-bit RGB normalization (`1600px` max dimension, `<= 2.2 MB` PNG cap) so Windows 11 `Win+V` clipboard history never drops high-resolution phone/tablet screenshots.

### 📁 2-Way Unlimited-Size File Sharing
- Streams files of any size in **512 KB** chunks directly over LAN/Wi-Fi.
- Automatically registers a Windows right-click **`Send to → Super-Artemis`** shortcut (`sunshine.exe --send-file`) for instant PC-to-Android transfers.
- Saves incoming Android files directly to the active user's `Desktop`.

### 🔐 Granular Web UI Permissions & USB/IP Polish
- **Per-Client Web UI Controls**: Enforces `Clipboard Images`, `File Upload`, and `File Download` permissions per paired client live inside the Companion Bridge.
- **Low-Latency, Persistent USB/IP Tunnel**: Enables `tcp::no_delay(true)` on the encrypted USB/IP reverse tunnel, removes the intrusive yellow USB warning banner, and keeps USB/IP forwarding alive across temporary stream disconnects until the session is explicitly quit.
- **Prep-Command Safe Audio & Microphone Redirection**: Automatically re-probes `audio_control` and `Steam Streaming Microphone` after `global_prep_cmd` enables virtual audio devices, preventing `Client microphone redirection is unavailable` / no-audio lockouts when virtual displays disconnect physical HDMI audio before prep commands run.

---

## Quick Install (Windows x64)

1. Download **`apollovibe-windows-x64.zip`** from [**Releases**](https://github.com/Bish-Mikh/ApolloVibe/releases/latest).
2. Stop `ApolloService` (ensure `sunshine.exe` and `sunshinesvc.exe` are stopped).
3. Extract into `C:\Program Files\Apollo\` (keep your existing `config\` folder intact).
4. Start `ApolloService` and pair with **[Super-Artemis](https://github.com/Bish-Mikh/Super-Artemis/releases/latest)**.

---

## Upstream Base & Credits

Built on [**vibesoftwarecoder/ApolloVibe**](https://github.com/vibesoftwarecoder/ApolloVibe) (`v2026.6.1-ms8`), which builds on [**ClassicOldSong/Apollo**](https://github.com/ClassicOldSong/Apollo) and [**LizardByte/Sunshine**](https://github.com/LizardByte/Sunshine).

Licensed under the **GNU General Public License v3.0 (GPL-3.0)**.