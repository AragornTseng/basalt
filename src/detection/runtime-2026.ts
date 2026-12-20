import { extractHostname } from '../shared/domain';
import { pick } from '../shared/i18n';
import type { ResolvedLocale } from '../shared/types';

const NativeURL = globalThis.URL;

// ============================================================================
// 1. Public-to-Private Network Boundary Guard (Pure RFC Topology, Zero Hardcoded Domains)
// ============================================================================

const COMMON_LOCAL_DAEMON_PORTS = new Set([
  11434, // Local inference HTTP API
  1234,  // Local dev inference server
  8188,  // Local workflow UI
  7860,  // Local web UI
  8888,  // Local notebook server
  9222,  // Browser remote debugging protocol
  9229,  // JS runtime inspector
  2375,  // Container daemon
  6379,  // In-memory KV store
  5432,  // SQL daemon
  3306,  // SQL daemon
  27017  // Document DB daemon
]);

const SPECIAL_LOCAL_IPS = new Set([
  '0.0.0.0',
  '169.254.169.254',
  '192.168.0.1',
  '192.168.1.1',
  '192.168.1.254',
  '10.0.0.1'
]);

function isPrivateIpv4Octets(a: number, b: number): boolean {
  if (a === 127 || a === 10 || a === 0) return true; // 127/8 loopback, 10/8 RFC1918, 0/8 POSIX this-host
  if (a === 192 && b === 168) return true;           // 192.168/16 RFC1918
  if (a === 169 && b === 254) return true;           // 169.254/16 Link-Local & Cloud IMDS
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16/12 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64/10 RFC6598 CGNAT / Tailscale / Cloud Metadata
  return false;
}

export function isLocalOrPrivateHost(hostname: string): boolean {
  const h = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h === '0.0.0.0' ||
    h === '::' ||
    h === '::1' ||
    h === '0:0:0:0:0:0:0:1' ||
    h === '0:0:0:0:0:0:0:0'
  ) {
    return true;
  }

  // IPv6 Unique Local (fc00::/7) & IPv6 Link-Local (fe80::/10)
  if (/^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h)) {
    return true;
  }

  // IPv6-mapped IPv4 (`::ffff:127.0.0.1` or WHATWG canonicalized hex `::ffff:7f00:1`)
  if (h.startsWith('::ffff:')) {
    const rest = h.slice(7);
    const dotted = rest.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
    if (dotted) {
      return isPrivateIpv4Octets(Number(dotted[1]), Number(dotted[2]));
    }
    const hexPair = rest.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexPair) {
      const hi = parseInt(hexPair[1], 16);
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      return isPrivateIpv4Octets(a, b);
    }
  }

  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    return isPrivateIpv4Octets(a, b);
  }
  return false;
}

export interface LocalProbeInput {
  pageHostname: string;
  pagePort?: number;
  targetUrl: string;
  distinctLocalTargetsCount: number;
}

export interface LocalProbeResult {
  shouldBlock: boolean;
  targetHostPort: string;
  reason: string;
}

export function analyzeLocalNetworkProbe(
  input: LocalProbeInput,
  locale: ResolvedLocale = 'zh_TW'
): LocalProbeResult {
  const pageHost = extractHostname(input.pageHostname);
  if (!pageHost || isLocalOrPrivateHost(pageHost)) {
    return { shouldBlock: false, targetHostPort: '', reason: '' };
  }

  let parsed: URL;
  try {
    parsed = new NativeURL(input.targetUrl);
  } catch {
    return { shouldBlock: false, targetHostPort: '', reason: '' };
  }

  const targetHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' || parsed.protocol === 'wss:' ? 443 : 80;
  const hostPort = `${targetHost}:${port}`;

  // DNS-Rebinding Defense: a public website loaded on a standard web port (80/443) suddenly
  // connecting to a known localhost daemon port (e.g. http://rebind.evil.xyz:11434 or :9222 or :2375)
  if (!isLocalOrPrivateHost(targetHost)) {
    const originPort = input.pagePort || 443;
    if (COMMON_LOCAL_DAEMON_PORTS.has(port) && originPort !== port) {
      return {
        shouldBlock: true,
        targetHostPort: hostPort,
        reason: pick(
          locale,
          `已靜默攔截疑似 DNS 重新綁定探測本機背景服務埠號（${hostPort}）`,
          `Silently blocked suspected DNS-rebinding probe targeting local daemon port (${hostPort})`
        )
      };
    }
    return { shouldBlock: false, targetHostPort: '', reason: '' };
  }

  if (SPECIAL_LOCAL_IPS.has(targetHost)) {
    return {
      shouldBlock: true,
      targetHostPort: hostPort,
      reason: pick(
        locale,
        `已靜默攔截公開外網（${pageHost}）跨界連線本機或內網閘道位址（${hostPort}）`,
        `Silently blocked public site (${pageHost}) from connecting to local/LAN gateway address (${hostPort})`
      )
    };
  }

  if (COMMON_LOCAL_DAEMON_PORTS.has(port)) {
    return {
      shouldBlock: true,
      targetHostPort: hostPort,
      reason: pick(
        locale,
        `已靜默攔截公開外網（${pageHost}）探測本機背景服務埠號（${hostPort}）`,
        `Silently blocked public site (${pageHost}) from probing local daemon port (${hostPort})`
      )
    };
  }

  if (input.distinctLocalTargetsCount >= 3) {
    return {
      shouldBlock: true,
      targetHostPort: hostPort,
      reason: pick(
        locale,
        `已靜默攔截公開外網（${pageHost}）對本機與內網進行多埠號掃描行為（${hostPort}）`,
        `Silently blocked public site (${pageHost}) from scanning multiple localhost/LAN ports (${hostPort})`
      )
    };
  }

  return { shouldBlock: false, targetHostPort: hostPort, reason: '' };
}

// ============================================================================
// 2. Copy-Paste Hidden Control / Tag / Bidi Character Sanitizer
// ============================================================================

const UNICODE_TAGS_REGEX = /[\u{E0000}-\u{E007F}]/gu;
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
// Exclude U+200D (ZWJ) so compound emojis (👨‍👩‍👧‍👦, 👩‍💻, 🏳️‍🌈, ❤️‍🔥) in social media posts are never broken on copy!
const ZERO_WIDTH_REGEX = /[\u200B\u200C\u2060\uFEFF]/g;

export interface CopySanitizeResult {
  hasSmuggling: boolean;
  cleanedText: string;
  removedCount: number;
  indicators: string[];
}

export function sanitizeCopySmuggling(text: string): CopySanitizeResult {
  if (!text || text.length < 4) {
    return { hasSmuggling: false, cleanedText: text || '', removedCount: 0, indicators: [] };
  }

  const indicators: string[] = [];
  let cleaned = text;
  let removedCount = 0;

  const tagMatches = cleaned.match(UNICODE_TAGS_REGEX);
  if (tagMatches && tagMatches.length > 0) {
    removedCount += tagMatches.length;
    indicators.push(`unicode-tags(${tagMatches.length})`);
    cleaned = cleaned.replace(UNICODE_TAGS_REGEX, '');
  }

  const bidiMatches = cleaned.match(BIDI_OVERRIDE_REGEX);
  if (bidiMatches && bidiMatches.length > 0) {
    removedCount += bidiMatches.length;
    indicators.push(`bidi-override(${bidiMatches.length})`);
    cleaned = cleaned.replace(BIDI_OVERRIDE_REGEX, '');
  }

  const zwMatches = cleaned.match(ZERO_WIDTH_REGEX);
  if (zwMatches && zwMatches.length >= 8) {
    removedCount += zwMatches.length;
    indicators.push(`dense-zero-width(${zwMatches.length})`);
    cleaned = cleaned.replace(ZERO_WIDTH_REGEX, '');
  }

  return {
    hasSmuggling: removedCount > 0,
    cleanedText: cleaned,
    removedCount,
    indicators
  };
}

// ============================================================================
// 3. Dangerous OS Shell / Search / AppInstaller Protocol Invocation
// ============================================================================

const DANGEROUS_URI_SCHEME_REGEX =
  /^\s*(search-ms|search|ms-msdt|ms-officecmd|ms-appinstaller|ms-cxh|ms-its|its|mhtml):/i;

export function detectDangerousProtocol(url: string): string | null {
  const m = (url || '').match(DANGEROUS_URI_SCHEME_REGEX);
  return m ? m[1].toLowerCase() : null;
}

// ============================================================================
// 4. Hidden / Off-Screen Password Autofill Trap Geometry
// ============================================================================

export interface HiddenInputGeometry {
  width: number;
  height: number;
  left: number;
  top: number;
  opacity: number;
  visibilityHidden: boolean;
  isFocused: boolean;
}

export function isHiddenAutofillTrap(geo: HiddenInputGeometry): boolean {
  if (geo.isFocused) return false;
  if (geo.visibilityHidden || geo.opacity <= 0.02) return true;
  if (geo.width <= 3 || geo.height <= 3) return true;
  if (geo.left < -200 || geo.top < -200) return true;
  return false;
}

// ============================================================================
// 5. File System Access API Direct-to-Disk Executable Dropper Guard
//    (`window.showSaveFilePicker` bypasses `chrome.downloads`!)
// ============================================================================

const DIRECT_SAVE_DANGEROUS_EXT = new Set([
  'exe', 'msi', 'msp', 'bat', 'cmd', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'vba', 'jse',
  'wsf', 'wsh', 'hta', 'lnk', 'scr', 'pif', 'com', 'cpl', 'reg', 'jar', 'apk',
  'dmg', 'pkg', 'command', 'appimage', 'iso', 'img', 'vhd', 'vhdx', 'vhds',
  'library-ms', 'search-ms', 'searchconnector-ms', 'scf', 'url', 'settingcontent-ms', 'diagcab', 'inf', 'msc',
  'rdp', 'appref-ms', 'sct', 'wsc', 'iqy', 'slk',
  'xll', 'xlam', 'docm', 'xlsm', 'pptm', 'dotm', 'chm', 'one',
  'mobileconfig', 'terminal', 'webloc', 'inetloc', 'crx',
  'appx', 'msix', 'appxbundle', 'msixbundle', 'application', 'xbap', 'gadget',
  'pyw', 'scpt', 'applescript', 'workflow'
]);

const SAVE_PICKER_BIDI_REGEX = /[\u202A-\u202E\u2066-\u2069]/;
const SAVE_PICKER_INVISIBLE_REGEX = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;

export interface SavePickerCheckResult {
  shouldBlock: boolean;
  reason: string;
  detail: string;
}

export function analyzeSaveFilePickerRequest(
  options: unknown,
  tabRiskScore: number,
  locale: ResolvedLocale = 'zh_TW'
): SavePickerCheckResult {
  const candidateExts: string[] = [];
  let suggestedName = '';

  if (options && typeof options === 'object') {
    const opt = options as Record<string, unknown>;
    if (typeof opt.suggestedName === 'string') {
      suggestedName = opt.suggestedName.trim();
      if (SAVE_PICKER_BIDI_REGEX.test(suggestedName)) {
        return {
          shouldBlock: true,
          reason: pick(
            locale,
            '已阻斷網頁透過檔案儲存介面寫入夾藏反轉字元（RTLO）的偽裝檔案',
            'Blocked showSaveFilePicker attempt using hidden RTLO filename spoofing'
          ),
          detail: 'Blocked showSaveFilePicker with RTLO U+202E in suggestedName'
        };
      }
      const cleanedName = suggestedName.replace(SAVE_PICKER_INVISIBLE_REGEX, '').replace(/[\s.]+$/g, '');
      const parts = cleanedName.toLowerCase().split('.').map((p) => p.trim()).filter(Boolean);
      if (parts.length >= 2) {
        candidateExts.push(parts[parts.length - 1]);
      }
    }

    // Only inspect `opt.types` when `suggestedName` has no explicit file extension, and only block if EVERY
    // offered file-type filter extension is dangerous (so web IDEs like vscode.dev offering `.bat`/`.ps1` alongside
    // `.md`/`.txt` in a generic Save-As dropdown never block saving normal files!).
    if (candidateExts.length === 0 && Array.isArray(opt.types)) {
      const typeExts: string[] = [];
      for (const item of opt.types) {
        if (!item || typeof item !== 'object') continue;
        const accept = (item as Record<string, unknown>).accept;
        if (!accept || typeof accept !== 'object') continue;
        for (const extList of Object.values(accept as Record<string, unknown>)) {
          if (Array.isArray(extList)) {
            for (const rawExt of extList) {
              const cleaned = String(rawExt || '').toLowerCase().replace(/^\.+/, '');
              if (cleaned) typeExts.push(cleaned);
            }
          }
        }
      }
      if (typeExts.length > 0 && typeExts.every((e) => DIRECT_SAVE_DANGEROUS_EXT.has(e))) {
        candidateExts.push(typeExts[0]);
      }
    }
  }

  for (const ext of candidateExts) {
    if (DIRECT_SAVE_DANGEROUS_EXT.has(ext)) {
      return {
        shouldBlock: true,
        reason: pick(
          locale,
          `已阻斷網頁繞過瀏覽器下載機制直接寫入高風險可執行檔（.${ext}）`,
          `Blocked webpage from bypassing standard downloads to write an executable/script file (.${ext}) directly to disk`
        ),
        detail: `Blocked showSaveFilePicker targeting executable format .${ext} (suggested="${suggestedName.slice(0, 60)}")`
      };
    }
  }

  if (tabRiskScore >= 30) {
    return {
      shouldBlock: true,
      reason: pick(
        locale,
        '此頁面已出現異常行為訊號，已阻止其直接呼叫本機磁碟寫入介面',
        'Blocked direct local disk write dialog on a page that already triggered suspicious behavioral signals'
      ),
      detail: `Blocked showSaveFilePicker on high-risk tab (score=${tabRiskScore})`
    };
  }

  return { shouldBlock: false, reason: '', detail: '' };
}

// ============================================================================
// 6. Background Hidden-Tab / High-Risk-Tab Compute Hijacking (Cryptojacking)
// ============================================================================

export interface ComputeHijackInput {
  workerCount: number;
  wasmOrWebGpuUsed: boolean;
  isHiddenTab: boolean;
  tabRiskScore: number;
}

export function shouldBlockComputeHijacking(input: ComputeHijackInput): boolean {
  if (!input.wasmOrWebGpuUsed || input.workerCount < 3) return false;
  return input.isHiddenTab || input.tabRiskScore >= 40;
}
