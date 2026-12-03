<p align="center">
  <img src="assets/netbridge-icon.png" alt="NetBridge icon" width="112" height="112">
</p>

<h1 align="center">NetBridge</h1>

<p align="center">A portable Wi-Fi Network Tap and transparent traffic inspector for the M5Stack Cardputer Zero.</p>

NetBridge turns a Cardputer Zero into a pocket-sized **inline Wi-Fi Network Tap** for inspecting and understanding the traffic of the devices and software you use. Launch it from APPLaunch to bring up an isolated Wi-Fi tap bridged to Ethernet; press **ESC** to shut down all NetBridge services and restore your previous Wi-Fi. It stays off at boot and leaves the stock desktop, launcher, and audio untouched.

<p align="center">
  <img src="assets/screen-preview.png" alt="NetBridge Cardputer Zero 320x170 screen" width="420">
</p>

<p align="center">
  <img src="assets/inspector-preview.jpg" alt="NetBridge Traffic & Application Inspector" width="860">
</p>

## Highlights

- **Unredacted, memory-bounded visibility**: Captures application traffic without redaction within fixed memory bounds, with explicit indicators for partial and streamed payloads.
- **Server-enforced export confirmation**: Authenticated `JSONL`, `HAR`, `CSV (Safe)`, `CSV (Raw)`, raw payload, and hex exports warn in the UI and require explicit server-side confirmation (`confirm=unredacted`).
- **Capture Ingest Filters & Noise Control**: Toggle 8 traffic categories (`HTML / Text`, `JSON / API`, `Scripts & CSS`, `Images & Media`, `Fonts & Binary`, `WebSockets`, `Raw TCP`, `TLS / Errors`), filter by `Ingest host…`, or enable **Skip OS/Browser Noise** inside `mitmdump` *before* payloads are read or stored.
- **Deep Search & Ephemeral Encrypted Browser Archive**: Search on-demand across all headers, URLs, and payloads (`/api/flows-search`), with an opt-in **Browser Capture Archive** (`IndexedDB`, `256 MiB` default configurable limit) encrypted with a RAM-only non-extractable `AES-256-GCM` key (`128-bit` tag, `96-bit` unique IV, bound via AAD to device/CA/session/archive/sequence IDs), protected by Web Locks, 30-minute operator inactivity expiration, and cross-tab session invalidation.
- **Opt-in & Fail-open**: Uses a persistent device-local RSA-2048 CA (`/trust`), per-client approval expiring on disconnect (`/admin`), and automatic `nftables` fail-open pass-through if `netbridge-proxy.service` stops.
- **Tuned for 352 MiB RAM**: Bounded `100`-flow / `6 MiB` ring, bounded `zlib` (and optional `zstd`) decompression, `64 KiB` HTTP previews, and a one-shot framebuffer screen (`[R/5]` toggles password visibility).
- **Unprivileged launcher & streamlined onboarding**: Runs as your normal user with an in-app `sudo` password prompt on launch (`[TAB]` show/hide, `[ENT]` unlock, `[ESC]` exit), memorable `word-4digits` pairing codes, and side-by-side CA download and HTTPS trust verification.

## Capture Limits, Scope & Export Policy

NetBridge records unredacted traffic within fixed memory bounds suited to the Cardputer Zero (`352 MiB` RAM):

- **Ring & storage**: Up to `100` retained flows and `6 MiB` total staged/ring storage (`MAX_FLOWS = 100`, `MAX_FLOW_STORAGE_BYTES = 6 MiB`), with oldest entries evicted when full.
- **HTTP payloads**: `64 KiB` (`65536` bytes) retained per request/response body (`32 KiB` inline preview in the browser); `mitmdump` streams bodies over `512 KiB` (`streamed` status).
- **Compressed payloads**: Decompression is bounded (`256 KiB` max compressed input; `2 MiB` `zstd` decoder window when `zstandard` is installed). Truncated, unsupported (`br`, or `zstd` when `zstandard` is absent), oversized, or malformed payloads fall back to bounded raw retention and report `decoded_size_known: false` instead of guessing an exact decoded size.
- **WebSocket & TCP streams**: Up to `32 KiB` (`32768` bytes) retained per direction and `128` frame/chunk metadata entries; connections exceeding `128` messages report `partial` status with `total_messages`, `retained_messages`, and `omitted_messages`.
- **Headers & URLs**: Up to `96` headers per message (`2048` chars/value) and `2048` chars per URL.
- **Protocol coverage & fail-open**: Captures HTTP, HTTPS (for trust-confirmed, approved clients), WebSockets, raw TCP, and TLS/connection errors. UDP/QUIC (`443/udp`) is blocked for inspected clients so browsers fall back to TCP/TLS. If `netbridge-proxy.service` stops or fails consecutive local `/__netbridge_healthz` checks, `nftables` redirection is flushed automatically.
- **Capture loss accounting**: The inspector `LOSS //` indicator and exported metadata track observed, retained, intentionally filtered, evicted, queue-dropped, stage-dropped, worker-error, and IPC-failure counts.
- **Browser Capture Archive (ephemeral encrypted storage)**:
  - Opt-in (`Off` by default) and limited to one active writer tab per origin via Web Locks (`navigator.locks`).
  - Encrypts records in `IndexedDB` using a RAM-only non-extractable `AES-256-GCM` key (no plaintext fallback if WebCrypto/IndexedDB/Web Locks are unavailable).
  - Reloading, closing the tab, logging out, session expiration/revocation, CA/device identity mismatch, or 30 minutes of operator inactivity destroys access to the RAM key and attempts database deletion.
  - **Security boundaries & limitations**: Ephemeral encryption protects against accidental persistence of readable records, browser crashes, and post-close disk inspection without the key; it does **not** guarantee physical secure erasure on SSDs, nor does it protect against XSS in the origin, privileged browser extensions, host malware, memory acquisition while active, OS swap/hibernation, or browser crash dumps.
- **Exports**:
  - `JSONL` is the canonical lossless-within-bounds export format.
  - `HAR` exports only HTTP/HTTPS flows (`timings` fields unavailable from `mitmdump` are `-1`) and includes `_netbridge` completeness metadata.
  - `CSV (Safe)` escapes leading spreadsheet formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`); `CSV (Raw)` preserves exact captured values (open raw CSVs only in trusted tools, not directly in spreadsheet apps).
  - Bulk exports and raw/hex downloads require explicit `confirm=unredacted` (or `X-NetBridge-Confirm-Export: unredacted`).

## Installation

Review the source and network policy before installing on a device you own or are authorized to administer.

### Option 1: CardputerZero Store — Recommended

Open the **Store** app on your Cardputer Zero, search for **NetBridge** (or enter Share Code **`NTAP`**), and install directly from the device.

### Option 2: Debian Package (`.deb`)

Download the latest ARM64 `.deb` from [GitHub Releases](https://github.com/adversaryicu/Netbridge/releases) and install it via `apt` on your Cardputer Zero:

```sh
wget -O netbridge_0.1.0-2_arm64.deb https://github.com/adversaryicu/Netbridge/releases/download/v0.1.0-2/netbridge_0.1.0-2_arm64.deb
sudo apt install -y ./netbridge_0.1.0-2_arm64.deb
```

To remove or fully purge the `.deb` install later:

```sh
sudo apt remove netbridge   # Remove app/services (retains CA, admin account & config)
sudo apt purge netbridge    # Remove everything including CA, admin, and service users
```

### Option 3: Manual Install from Source

Over Ethernet SSH on the Cardputer Zero:

```sh
git clone https://github.com/adversaryicu/Netbridge.git
cd Netbridge
chmod +x install.sh
sudo ./install.sh --apt
```

`install.sh` checks prerequisites (`--apt` installs missing Debian packages), runs the test suite, configures the `netbridge-ap` NetworkManager profile (generating a `Noun-Noun-4Digit` Wi-Fi passphrase), provisions `/usr/lib/netbridge/mitm-venv` (`mitmdump`), compiles the native watchdog, and adds **NetBridge** to APPLaunch.

```sh
sudo ./install.sh update             # Pull latest, test, update with automatic rollback (preserves config & CA)
sudo ./install.sh status             # Show install state, services, and CA fingerprint
sudo ./install.sh uninstall          # Remove services/app (retains CA & config)
sudo ./install.sh uninstall --purge  # Remove everything including CA, admin, and service users
```

### First-Time Usage

1. Open **NetBridge** from APPLaunch and enter your `sudo` password when prompted (`[TAB]` toggles visibility; press `[R]` or `[5]` once live to reveal the Wi-Fi password).
2. Connect your test device to the AP, open `http://192.168.50.1/`, download and trust the CA, then confirm browser trust over HTTPS right beside it.
3. Pair the administrator account at `https://192.168.50.1/admin` using the `word-4digits` pairing code shown on the Cardputer screen, approve the client, and enable inspection.
4. Inspect live traffic at `https://192.168.50.1/inspector`. Press **ESC** on the Cardputer to stop and restore your previous Wi-Fi.

## Security & Distribution

- **Authorized use only**: Device-local secrets (CA private key, Wi-Fi passphrase, admin credentials) never leave the device; NetBridge does not bypass certificate pinning or silently install CAs.
- **No ambient root privileges**: Ships no `setuid` binaries, no `sudoers.d` rules, and no root-running boot services; network elevation happens only when you launch the app and authenticate at runtime.

## License

NetBridge is available under the [PolyForm Noncommercial License 1.0.0](LICENSE) (noncommercial use only).
