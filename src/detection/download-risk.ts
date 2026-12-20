import { getRegistrableDomain, isSameSite } from '../shared/domain';
import { pick } from '../shared/i18n';
import type { ResolvedLocale } from '../shared/types';

export interface DownloadRiskInput {
  filename: string;
  downloadUrl: string;
  pageUrl: string;
  mime?: string;
  tabRiskScore: number;
  isBlobOrData?: boolean;
  recentBlobTrigger?: boolean;
}

export interface DownloadRiskResult {
  shouldPause: boolean;
  score: number;
  reasons: string[];
  technicalDetails: string[];
}

// Standard everyday OS software installer & disk-image formats routinely served via cross-domain CDNs
// (e.g. visualstudio.com -> microsoft.com, github.com -> githubusercontent.com, discord.com -> discordapp.net).
// Clean static HTTPS downloads on 0-risk pages score < 60 (no false-positive interruption), while still pausing (>= 60)
// whenever paired with double-extension spoofing, RTLO, Blob/Data in-memory synthesis, or page risk signals!
const STANDARD_INSTALLER_EXTENSIONS = new Set([
  'exe', 'msi', 'dmg', 'pkg', 'iso', 'img', 'apk', 'appimage', 'deb', 'rpm', 'py', 'sh'
]);

// OS-level executable, script, shortcut, disk-image, AppX/MSIX, ClickOnce, RDP, and LoTL / MDM / Office DLL formats
const EXECUTABLE_AND_SCRIPT_EXTENSIONS = new Set([
  'exe', 'msi', 'msp', 'bat', 'cmd', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'vba', 'js', 'jse',
  'wsf', 'wsh', 'hta', 'lnk', 'scr', 'pif', 'com', 'cpl', 'reg', 'iso', 'img',
  'vhd', 'vhdx', 'vhds', 'dmg', 'pkg', 'apk', 'appimage', 'deb', 'rpm', 'sh', 'command', 'jar',
  'library-ms', 'search-ms', 'searchconnector-ms', 'scf', 'url', 'settingcontent-ms', 'diagcab', 'inf', 'msc',
  'rdp', 'appref-ms', 'sct', 'wsc', 'iqy', 'slk',
  'xll', 'xlam', 'docm', 'xlsm', 'pptm', 'dotm', 'chm', 'one',
  'mobileconfig', 'terminal', 'webloc', 'inetloc', 'crx',
  'appx', 'msix', 'appxbundle', 'msixbundle', 'application', 'xbap', 'gadget',
  'py', 'pyw', 'scpt', 'applescript', 'workflow'
]);

const ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'cab', 'gz', 'tar', 'xz', 'bz2']);

// HTML / SVG Smuggling containers: local active-script markup used in APT watering-hole Blob/Data drops
const SMUGGLING_CONTAINER_EXTENSIONS = new Set([
  'html', 'htm', 'shtml', 'xhtml', 'mht', 'mhtml', 'svg'
]);

const DOCUMENT_AND_MEDIA_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg',
  'png', 'gif', 'webp', 'mp4', 'mkv', 'avi', 'mov', 'mp3', 'wmv', 'flv', 'zip'
]);

const BIDI_SPOOF_REGEX = /[\u202A-\u202E\u2066-\u2069]/;
const INVISIBLE_FILENAME_CHARS_REGEX = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;

function getBasename(filepath: string): string {
  const normalized = (filepath || '').replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

function getExtensions(basename: string): string[] {
  // Strip invisible control/zero-width chars and trailing spaces/dots that attackers append to evade extension checks
  const cleaned = basename
    .replace(INVISIBLE_FILENAME_CHARS_REGEX, '')
    .replace(/[\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/[\s.]+$/g, '');
  const parts = cleaned
    .toLowerCase()
    .split('.')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length <= 1) return [];
  return parts.slice(1);
}

/**
 * 100% Pure Behavioral & File-Structure Download Risk Scorer (ZERO hardcoded domain or brand lists).
 */
export function evaluateDownloadRisk(
  input: DownloadRiskInput,
  locale: ResolvedLocale = 'zh_TW'
): DownloadRiskResult {
  const basename = getBasename(input.filename || input.downloadUrl.split('?')[0]);
  const exts = getExtensions(basename);
  const lastExt = exts.length > 0 ? exts[exts.length - 1] : '';
  const prevExt = exts.length >= 2 ? exts[exts.length - 2] : '';

  const pageDomain = getRegistrableDomain(input.pageUrl);
  const downloadDomain = getRegistrableDomain(input.downloadUrl);
  const isBlobOrData =
    Boolean(input.isBlobOrData) ||
    input.downloadUrl.startsWith('blob:') ||
    input.downloadUrl.startsWith('data:');

  let score = 0;
  const reasons: string[] = [];
  const technicalDetails: string[] = [];

  // 1. Structural filename spoofing: Unicode Bidirectional (RTLO/LRO/RLI) character reversal
  if (BIDI_SPOOF_REGEX.test(basename)) {
    score += 90;
    reasons.push(
      pick(
        locale,
        '檔名包含隱藏的反轉控制字元（RTLO），專門用來偽裝真實副檔名',
        'Filename contains a hidden Right-to-Left Override (RTLO) character used to disguise its real extension'
      )
    );
    technicalDetails.push('Unicode U+202E RTLO filename spoofing');
  } else if (INVISIBLE_FILENAME_CHARS_REGEX.test(basename)) {
    INVISIBLE_FILENAME_CHARS_REGEX.lastIndex = 0;
    if (EXECUTABLE_AND_SCRIPT_EXTENSIONS.has(lastExt)) {
      score += 45;
      reasons.push(
        pick(
          locale,
          '可執行檔名中夾藏不可見的零寬字元，疑似用來規避副檔名檢查',
          'Executable filename embeds invisible zero-width characters commonly used to evade extension inspection'
        )
      );
      technicalDetails.push('Zero-width obfuscation in executable filename');
    }
  }
  INVISIBLE_FILENAME_CHARS_REGEX.lastIndex = 0;

  // 2. Structural filename spoofing & HTML/SVG Smuggling detection
  const isExecutable = EXECUTABLE_AND_SCRIPT_EXTENSIONS.has(lastExt);
  const isStandardInstaller = STANDARD_INSTALLER_EXTENSIONS.has(lastExt);
  const isArchive = ARCHIVE_EXTENSIONS.has(lastExt);
  const isSmugglingContainer = SMUGGLING_CONTAINER_EXTENSIONS.has(lastExt);

  if (prevExt && DOCUMENT_AND_MEDIA_EXTENSIONS.has(prevExt) && (isExecutable || isSmugglingContainer)) {
    score += 85;
    reasons.push(
      pick(
        locale,
        `檔案使用雙重副檔名（.${prevExt}.${lastExt}）偽裝成一般文件或影音，實際上是可執行程式或腳本網頁`,
        `File uses a double extension (.${prevExt}.${lastExt}) to masquerade as a document or media file while executing code`
      )
    );
    technicalDetails.push(`Double extension masquerade: .${prevExt}.${lastExt}`);
  } else if (isExecutable) {
    score += isStandardInstaller ? 35 : 45;
    reasons.push(
      pick(
        locale,
        `檔案屬於可直接執行或安裝的系統程式格式（.${lastExt}）`,
        `File uses a directly executable or system installer format (.${lastExt})`
      )
    );
    technicalDetails.push(`Executable/script format: .${lastExt}`);
  } else if (isSmugglingContainer && (isBlobOrData || input.recentBlobTrigger) && input.tabRiskScore >= 20) {
    score += 35;
    reasons.push(
      pick(
        locale,
        `網頁於異常狀態下在記憶體動態合成可執行腳本容器檔（.${lastExt}，常見於 HTML / SVG 偷渡攻擊）`,
        `Anomalous page dynamically synthesized an active script container (.${lastExt}, HTML/SVG smuggling pattern)`
      )
    );
    technicalDetails.push(`HTML/SVG smuggling container via Blob/Data on risky tab (.${lastExt})`);
  } else if (isArchive && (isBlobOrData || input.recentBlobTrigger || input.tabRiskScore >= 20)) {
    score += 30;
    reasons.push(
      pick(
        locale,
        `壓縮檔（.${lastExt}）伴隨網頁異常腳本或誘導行為觸發下載`,
        `Archive (.${lastExt}) download was triggered alongside anomalous script or lure activity on the page`
      )
    );
    technicalDetails.push(`Archive download correlated with anomalous page behavior`);
  }

  // 3. Behavioral delivery & kill-chain correlation signals
  if (isExecutable || isArchive || score > 0) {
    if (isBlobOrData || input.recentBlobTrigger) {
      score += 25;
      reasons.push(
        pick(
          locale,
          '檔案並非一般靜態連結，而是由網頁腳本在記憶體中（Blob / Data URL）動態合成觸發',
          'File was synthesized dynamically in browser memory (Blob / Data URL) rather than downloaded from a standard link'
        )
      );
      technicalDetails.push('Synthesized in-memory via blob:/data: script trigger');
    }

    if (pageDomain && downloadDomain && !isSameSite(input.pageUrl, input.downloadUrl)) {
      score += 20;
      reasons.push(
        pick(
          locale,
          `檔案實際來源網域（${downloadDomain}）與目前瀏覽網站（${pageDomain}）不同`,
          `File delivery host (${downloadDomain}) differs from the website you are browsing (${pageDomain})`
        )
      );
      technicalDetails.push(`Cross-origin payload delivery: page=${pageDomain} -> file=${downloadDomain}`);
    }

    if (input.tabRiskScore >= 20) {
      const bonus = Math.max(25, Math.min(45, Math.round(input.tabRiskScore * 0.75)));
      score += bonus;
      reasons.push(
        pick(
          locale,
          '來源頁面在下載前已出現異常行為（如硬體指紋偵察、偽造彈窗或腳本劫持）',
          'Originating page exhibited suspicious behaviors (such as fingerprinting, fake overlays, or script hijacking) prior to download'
        )
      );
      technicalDetails.push(`Correlated tab behavioral risk score: ${input.tabRiskScore} (+${bonus})`);
    }
  }

  return {
    shouldPause: score >= 60,
    score: Math.min(100, score),
    reasons,
    technicalDetails
  };
}
