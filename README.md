# Basalt

[![Chrome Web Store](https://img.shields.io/badge/Chrome%20Web%20Store-Install%20Basalt-4285F4?logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/mppbjajeejbhhdheahbocpdkbginkdhg)
[![License: MIT](https://img.shields.io/badge/License-MIT-5B7A92.svg)](./LICENSE)

Lightweight, pure-behavioral Chrome Manifest V3 security extension that blocks malicious runtime behaviors on compromised webpages—with zero cloud blocklists, zero plaintext inspection, and RAM-only session logs.

Basalt 是一款純行為式、零雲端規則庫、零明文讀取、純記憶體紀錄（`chrome.storage.session`）的 Chrome Manifest V3 網頁執行期安全擴充功能，內建繁體中文與英文介面。

- **Chrome Web Store**: https://chromewebstore.google.com/detail/mppbjajeejbhhdheahbocpdkbginkdhg
- **Security Policy & Threat Model**: [SECURITY.md](./SECURITY.md)
- **Privacy Policy**: [PRIVACY_POLICY.md](./PRIVACY_POLICY.md)

---

## Core Modules / 防護模組

1. **Overlay & Hostage-Lock Guard (`overlayHijack`)**
   - Neutralizes deceptive fake browser update, fake video codec, and virus scareware overlays (including Shadow DOM and CSS `#top-layer` `<dialog>` / `popover` elements).
   - Blocks non-video fullscreen spoofing, `PointerLock` cursor traps, `KeyboardLock` Escape-key hijacking, repetitive `window.print()` freeze loops, and coerced notification or screen/camera capture prompts.

2. **Clipboard Injection & Swap Guard (`clipboardGuard`)**
   - Blocks ClickFix shell/interpreter injection (`writeText`, `ClipboardItem`, `DataTransfer`, `execCommand`) while allowing visible developer code snippets on documentation sites.
   - Detects silent clipboard swapping of bank transfer accounts, IBANs, and crypto wallet addresses/URIs, and strips hidden Unicode Bidi/Tag control characters.

3. **Behavioral Download Gate (`downloadGate`)**
   - Evaluates newly initiated downloads locally for double-extension masquerading (`.pdf.exe`, `.mp4.scr`), Unicode RTLO filename spoofing, anomalous in-memory `blob:` / `data:` HTML/SVG smuggling, and high-risk script/shortcut formats (`.hta`, `.lnk`, `.xll`, `.library-ms`, `.msix`), plus `showSaveFilePicker` direct-to-disk droppers.

4. **Zero-Plaintext Cross-Site Skimmer Defense (`skimmerGuard`)**
   - Blocks Magecart formjacking and cross-site exfiltration across `fetch`, `Request`, `fetchLater`, `XMLHttpRequest`, `sendBeacon`, `WebSocket`, `WebTransport`, `EventSource`, `Cache`, `Worklet`, `RTCPeerConnection`, dynamic DOM/HTML/CSS subresources, and `Storage` / `BroadcastChannel` / `window.name` dead-drop relays—without reading input values, cookies, or request bodies.

5. **Credential Storage Access Notice (`tokenExfilWarn`)**
   - Passively logs cross-site transmissions immediately following `document.cookie`, `cookieStore`, or token-key `localStorage` reads in RAM without reading credential strings or interrupting SSO flows.

6. **Local Network & Runtime Isolation (`runtimeIsolation`)**
   - Blocks public websites from probing `localhost` / RFC1918 / DNS-rebinding daemon ports, blocks dangerous OS URI protocols (`search-ms:`, `ms-msdt:`), isolates parasitic pop-unders and Tab-Under redirects, guards `WebUSB` / `WebHID` / `WebSerial` / `WebBluetooth` peripheral access and transparent `webkitdirectory` traps, and terminates hidden-tab multi-worker compute hijacking.

---

## Privacy Architecture / 隱私設計

- **Zero External Network Access**: Extension pages enforce `connect-src 'none'` via Manifest V3 CSP. No servers, telemetry, or analytics.
- **Zero-Plaintext Inspection**: Never reads or stores plaintext passwords, card numbers, cookie contents, storage values, or HTTP/WebSocket bodies.
- **RAM-Only Activity Logs**: Session interception logs and per-tab temporary allow flags live strictly in `chrome.storage.session` and are cleared automatically when Chrome closes (and skipped in Incognito mode). See [PRIVACY_POLICY.md](./PRIVACY_POLICY.md).

---

## Development & Packaging / 開發與建置

```bash
npm install
npm run typecheck
npm test
npm run pack
```

- Unpacked extension output: `dist/` (load via `chrome://extensions` -> **Load unpacked**).
- Chrome Web Store bundle: `release/basalt-v2.1.0.zip` (reproducible deterministic ZIP verified by `scripts/pack.mjs` security gates).
- Local test harness: `npm run simulator` (`http://127.0.0.1:4173`).
