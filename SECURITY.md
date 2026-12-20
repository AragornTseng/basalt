# Security Policy

## Architecture & Security Invariants

Basalt is designed as a least-privilege, client-side runtime security extension for Chromium Manifest V3 browsers. Every release is verified by automated packaging gates (`scripts/pack.mjs`) enforcing the following invariants:

1. **Zero External Network Access (`connect-src 'none'`)**: Extension pages enforce `default-src 'none'; script-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. Basalt never phones home, never fetches remote rule feeds, and includes zero telemetry or analytics SDKs.
2. **Zero-Plaintext Inspection**: Sensitive-field protection (`skimmerGuard` and `tokenExfilWarn`) never reads, hashes, copies, or stores plaintext input values, cookies, storage contents, or request bodies. Decisions rely strictly on DOM attribute metadata, getter timing, V8 call-stack origin boundaries, and cross-site network boundaries.
3. **Volatile RAM-Only Session Logs**: Interception logs, tab risk state, and pending download confirmations are stored exclusively in `chrome.storage.session` (cleared automatically on browser exit and skipped in Incognito mode). `chrome.storage.local` stores only boolean module toggles, UI preferences, and user-managed trusted domains.
4. **Minimal Permission Footprint**: Basalt requests only `downloads`, `storage`, and standard web host matches (`http://*/*`, `https://*/*`). It never requests `tabs`, `cookies`, `history`, `clipboardRead`, `debugger`, or `file:///*` access.
5. **No Dynamic Code Execution**: Production bundles forbid `eval()` and `new Function()`, and content scripts are built as self-contained IIFE bundles with no remote script loading.

---

## Threat Model & Non-Goals

### In Scope
- Watering-hole and compromised-website client-side payloads (fake browser/system updates, fake codecs, scareware overlays, top-layer `<dialog>` / `popover` hijacking)
- ClickFix / FileFix clipboard shell-command injection, clipboard identifier/account swapping, unauthorized background clipboard reads, and invisible Unicode Bidi/Tag smuggling
- High-risk behavioral downloads (double-extension masquerading, Unicode Bidi/RTLO spoofing, in-memory `blob:`/`data:` HTML/SVG smuggling, LoTL/script/RDP/shortcut formats, and `showSaveFilePicker` direct-to-disk droppers)
- Zero-plaintext Magecart / form-skimmer cross-site exfiltration across network, subresource, CSS, WebRTC, Worker, and dead-drop relay channels
- Public-to-private localhost/LAN daemon probing, DNS-rebinding port probes, dangerous OS URI protocols (`search-ms:`, `ms-msdt:`, `ms-appinstaller:`, `ms-its:`), parasitic pop-unders, and hidden-tab compute hijacking

### Out of Scope (Non-Goals)
- URL/domain reputation blocklists, phishing-site content classification, or ad/tracker list filtering
- Defending against an already compromised operating system or malicious native binaries outside the browser sandbox
- Inspecting downloaded binary internals (antivirus/EDR static or sandbox scanning)

---

## Reproducible Build Verification

Independent auditors can verify that a published Chrome Web Store or GitHub Release package matches this repository byte-for-byte:

```bash
git clone https://github.com/AragornTseng/basalt.git
cd basalt
git checkout v2.1.0
npm ci
npm run typecheck
npm test
npm run pack
```

Compare the printed `SHA-256` checksum of `release/basalt-v2.1.0.zip` against the release notes.

---

## Reporting a Vulnerability

If you discover a security vulnerability, bypass in Basalt's runtime guards, or privilege boundary issue:

- **Preferred**: Open a private [GitHub Security Advisory](https://github.com/AragornTseng/basalt/security/advisories/new) on this repository with reproduction steps, affected Chrome version, and Basalt version.
- **False Positives / Non-Security Bugs**: Open a regular GitHub Issue describing the affected site and action.

Please allow reasonable time to verify and release a fix before public disclosure.
