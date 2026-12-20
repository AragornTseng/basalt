import { pick } from '../shared/i18n';
import type { ResolvedLocale } from '../shared/types';

export interface ClickFixResult {
  suspicious: boolean;
  shouldBlock: boolean;
  score: number;
  reasons: string[];
  matchedIndicators: string[];
}

const HIGH_RISK_INTERPRETERS: Array<{ name: string; regex: RegExp; weight: number }> = [
  {
    name: 'powershell-exec',
    regex: /\b(powershell|pwsh)(\.exe)?\b[^\n]{0,160}(\s-(w|windowstyle)\s+(hidden|h|1)|\s-(e|en|enc|encodedcommand)\b|\biex\b|\binvoke-expression\b|\binvoke-webrequest\b|\biwr\b|\bdownloadstring\b|\bfrombase64string\b|\birm\b)/i,
    weight: 85
  },
  {
    name: 'mshta-remote',
    regex: /\bmshta(\.exe)?\b[^\n]{0,140}(https?:\/\/|javascript:|vbscript:|\.hta\b)/i,
    weight: 90
  },
  {
    name: 'cmd-exec-download',
    regex: /\bcmd(\.exe)?\b[^\n]{0,80}\/[ck]\b[^\n]{0,180}(powershell|mshta|curl|bitsadmin|certutil|https?:\/\/)/i,
    weight: 80
  },
  {
    name: 'certutil-download',
    regex: /\bcertutil(\.exe)?\b[^\n]{0,120}(-urlcache|-decode|https?:\/\/)/i,
    weight: 85
  },
  {
    name: 'bitsadmin-download',
    regex: /\bbitsadmin(\.exe)?\b[^\n]{0,120}(\/transfer|https?:\/\/)/i,
    weight: 80
  },
  {
    name: 'script-host-lolbin',
    regex: /\b(wscript|cscript|rundll32|regsvr32)(\.exe)?\b[^\n]{0,140}(https?:\/\/|\.vbs|\.js|\.hta|\.dll|scrobj)/i,
    weight: 80
  },
  {
    name: 'unix-pipe-shell',
    regex: /\b(curl|wget)(\.exe)?\b[^\n]{0,200}\|\s*((ba|z|da|k)?sh|python3?|perl|ruby|node|powershell|pwsh|cmd)(\.exe)?\b/i,
    weight: 55
  },
  {
    name: 'powershell-backtick-obfuscation',
    regex:
      /(?:p`+o|po`+w|pow`+e|powe`+r|power`+s|powers`+h|powersh`+e|powershe`+l|powershel`+l|p`+w`?s`?h|pw`+s`?h|pws`+h|\bi`+e`?x\b|\bi`?e`+x\b|i`+nvoke-expression|in`+voke-expression|inv`+oke-expression|invoke-`+expression|invoke-ex`+pression)/i,
    weight: 90
  },
  {
    name: 'macos-osascript-exec',
    regex: /\bosascript\b[^\n]{0,140}-e\b[^\n]{0,160}(do shell script|curl|base64|https?:\/\/)/i,
    weight: 80
  },
  {
    name: 'base64-pipe-shell',
    regex: /\bbase64\b[^\n]{0,60}(-d|--decode)\b[^\n]{0,60}\|\s*(ba|z|da)?sh\b/i,
    weight: 80
  },
  {
    name: 'msiexec-remote',
    regex: /\bmsiexec(\.exe)?\b[^\n]{0,120}(\/i|\/package)\s+['"]?(https?:\/\/|\\\\)/i,
    weight: 90
  },
  {
    name: 'conhost-wt-lolbin',
    regex: /\b(conhost|wt|pcalua|forfiles)(\.exe)?\b[^\n]{0,140}(--headless|powershell|pwsh|cmd|mshta|curl|https?:\/\/)/i,
    weight: 85
  },
  {
    name: 'macos-gatekeeper-bypass',
    regex: /\b(xattr\s+-(c|cr|rd|d)\s+(com\.apple\.quarantine\s+)?|spctl\s+--master-disable\b)/i,
    weight: 85
  },
  {
    name: 'unix-subshell-exec',
    regex: /\b((?:ba|z|da|k)?sh\s+-[a-z]*c|eval)\s+['"]?\$\(\s*(?:curl|wget)\b[^\n]{0,200}\)/i,
    weight: 70
  },
  {
    name: 'filefix-unc-remote-exec',
    regex: /(?:^|[\s'"])\\\\[a-z0-9.-]+(?:@ssl)?(?:@\d+)?\\[^\n]{2,140}(?:\.(?:exe|bat|cmd|ps1|vbs|hta|msi|lnk|scr)\b|davwwwroot)/i,
    weight: 80
  },
  {
    name: 'finger-or-netuse-lolbin',
    regex: /\b(?:finger(\.exe)?\s+[^\s@]+@[^\s|]+[^\n]{0,40}\|\s*(?:cmd|powershell|pwsh)|net(\.exe)?\s+use\s+\\\\[^\s]+[^\n]{0,120}(?:&&|;|\b(?:cmd|powershell|mshta|start)\b))/i,
    weight: 85
  }
];

const SAFE_DEV_CLI_PREFIX =
  /^\s*(npm|pnpm|yarn|npx|bun|bunx|deno|git|gh|docker|kubectl|helm|terraform|pip|pip3|uv|conda|poetry|cargo|go|dotnet|composer|mvn|gradle|gcloud|aws|az|wrangler|vercel|supabase|brew|winget|choco|scoop|apt|sudo\s+apt|dnf|yum|pacman)\s+/i;
const SHELL_CHAIN_OR_SUBSHELL_REGEX = /(?:&&|\|\||[;&\r\n]|`|\$\()/;
const INVISIBLE_OBFUSCATION_CHARS_REGEX = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;
const CMD_CARET_OBFUSCATION_REGEX = /(?:\b[a-z]\^[a-z]|\^[a-z]\^)/i;
const TRAILING_DECEPTIVE_COMMENT =
  /(#|REM\s+|::)\s*(i am not a robot|verify|human|fix|update|c:\\users\\|documents\\|驗證|我不是機器人|確認)/i;
const HIDDEN_WHITESPACE_PADDING = /\s{24,}/;
const HAS_URL = /https?:\/\/[^\s'"]+/i;
const STEALTH_POWERSHELL_FLAGS =
  /\s-(w|windowstyle)\s+(hidden|h|1)\b|\s-(e|en|enc|encodedcommand)\b|\bfrombase64string\b/i;
const STEALTH_ONLY_INDICATORS = new Set([
  'powershell-backtick-obfuscation',
  'cmd-caret-obfuscation',
  'invisible-char-obfuscation',
  'mshta-remote',
  'certutil-download',
  'bitsadmin-download',
  'script-host-lolbin',
  'msiexec-remote',
  'conhost-wt-lolbin',
  'macos-gatekeeper-bypass',
  'filefix-unc-remote-exec',
  'finger-or-netuse-lolbin',
  'whitespace-padding',
  'deceptive-trailing-comment'
]);

export interface ClickFixContext {
  userSelectedText?: string;
  pageHasCommandExecutionCue?: boolean;
  visibleInCleanCodeBlock?: boolean;
}

export function analyzeClipboardPayload(
  text: string,
  ctx: ClickFixContext = {},
  locale: ResolvedLocale = 'zh_TW'
): ClickFixResult {
  const safeInput = typeof text === 'string' ? text.slice(0, 8192) : '';
  const trimmed = safeInput.trim();
  if (!trimmed || trimmed.length < 8) {
    return { suspicious: false, shouldBlock: false, score: 0, reasons: [], matchedIndicators: [] };
  }

  // Only exempt benign developer CLI commands when there is ZERO shell chaining (`&&`, `;`, `|`, `$(`, backticks)
  // and ZERO whitespace padding so attackers cannot smuggle `npm test && powershell -w hidden ...`!
  if (
    SAFE_DEV_CLI_PREFIX.test(trimmed) &&
    !HIDDEN_WHITESPACE_PADDING.test(safeInput) &&
    !SHELL_CHAIN_OR_SUBSHELL_REGEX.test(trimmed) &&
    !/\|\s*(ba|z|da|k)?sh\b/i.test(trimmed)
  ) {
    return { suspicious: false, shouldBlock: false, score: 0, reasons: [], matchedIndicators: [] };
  }

  // Deobfuscate invisible zero-width/soft-hyphen insertions and Windows `cmd.exe` caret escapes (`p^o^w^e^r^s^h^e^l^l`)
  const hasInvisibleChars = INVISIBLE_OBFUSCATION_CHARS_REGEX.test(trimmed);
  INVISIBLE_OBFUSCATION_CHARS_REGEX.lastIndex = 0;
  const withoutInvisible = hasInvisibleChars ? trimmed.replace(INVISIBLE_OBFUSCATION_CHARS_REGEX, '') : trimmed;
  const hasCmdCaretObfuscation = CMD_CARET_OBFUSCATION_REGEX.test(withoutInvisible);
  const deobfuscated = hasCmdCaretObfuscation
    ? withoutInvisible.replace(/([a-z0-9])\^+(?=[a-z0-9])/gi, '$1')
    : withoutInvisible;

  let score = 0;
  const reasons: string[] = [];
  const matchedIndicators: string[] = [];

  for (const rule of HIGH_RISK_INTERPRETERS) {
    if (rule.regex.test(trimmed) || (deobfuscated !== trimmed && rule.regex.test(deobfuscated))) {
      score = Math.max(score, rule.weight);
      matchedIndicators.push(rule.name);
    }
  }

  if (score === 0) {
    return { suspicious: false, shouldBlock: false, score: 0, reasons: [], matchedIndicators: [] };
  }

  if (hasCmdCaretObfuscation) {
    score += 20;
    matchedIndicators.push('cmd-caret-obfuscation');
  }
  if (hasInvisibleChars) {
    score += 20;
    matchedIndicators.push('invisible-char-obfuscation');
  }

  reasons.push(
    pick(
      locale,
      '偵測到網頁試圖將可執行系統指令寫入剪貼簿',
      'Website attempted to write an executable system command to your clipboard'
    )
  );

  if (HIDDEN_WHITESPACE_PADDING.test(safeInput)) {
    score += 25;
    matchedIndicators.push('whitespace-padding');
    reasons.push(
      pick(
        locale,
        '指令夾帶大量空白字元，用來在執行視窗中隱藏後方惡意參數',
        'Command contains heavy whitespace padding designed to hide malicious arguments in the Run dialog'
      )
    );
  }

  if (TRAILING_DECEPTIVE_COMMENT.test(safeInput)) {
    score += 20;
    matchedIndicators.push('deceptive-trailing-comment');
    reasons.push(pick(locale, '指令尾端夾帶偽裝驗證註解', 'Command appends a deceptive verification comment'));
  }

  if (HAS_URL.test(deobfuscated)) {
    score += 10;
    matchedIndicators.push('embedded-url');
  }

  if (ctx.pageHasCommandExecutionCue) {
    score += 20;
    matchedIndicators.push('page-exec-cue');
  }

  const selected = (ctx.userSelectedText ?? '').trim();
  const userExplicitlySelected = selected.length > 0 && selected === trimmed;
  if (!userExplicitlySelected && !ctx.visibleInCleanCodeBlock) {
    score += 15;
    matchedIndicators.push('unselected-programmatic-copy');
  }

  const hasStealthIndicator =
    matchedIndicators.some((ind) => STEALTH_ONLY_INDICATORS.has(ind)) ||
    STEALTH_POWERSHELL_FLAGS.test(safeInput) ||
    STEALTH_POWERSHELL_FLAGS.test(deobfuscated);

  // Legitimate developer docs compatibility (GitHub / MDN / brew.sh / rustup.rs "Copy Code" buttons):
  // If the exact command is visibly rendered inside a clean `<pre>`/`<code>` block (or highlighted by the user),
  // uses zero stealth/obfuscation flags, and the page has zero ClickFix Win+R social-engineering cues, allow cleanly!
  const isCleanVisibleCodeCopy =
    (userExplicitlySelected || Boolean(ctx.visibleInCleanCodeBlock)) &&
    !ctx.pageHasCommandExecutionCue &&
    !hasStealthIndicator &&
    !HIDDEN_WHITESPACE_PADDING.test(safeInput);

  const shouldBlock = !isCleanVisibleCodeCopy && score >= 70;

  return {
    suspicious: score >= 50,
    shouldBlock,
    score: Math.min(100, score),
    reasons,
    matchedIndicators
  };
}

export interface ClipboardSwapResult {
  isSwapped: boolean;
  score: number;
  title: string;
  summary: string;
  technicalDetail: string;
}

const COMPACT_IDENTIFIER_REGEX = /^(?!https?:\/\/)[A-Za-z0-9_+/=:-]{24,128}$/i;
const BANK_OR_IBAN_ACCOUNT_REGEX =
  /^(?:[A-Z]{2}\d{2}[A-Z0-9 -]{10,38}|(?:[\u4e00-\u9fff]{2,10}\s*)?(?:\(?\d{3,4}\)?[\s-]*)?\d[\d -]{8,24}\d)$/i;

function isBankOrIbanIdentifier(val: string): boolean {
  if (!BANK_OR_IBAN_ACCOUNT_REGEX.test(val)) return false;
  const digitsOnly = val.replace(/\D/g, '');
  return digitsOnly.length >= 10 && digitsOnly.length <= 32;
}

/**
 * Pure behavioral clipboard swap detection:
 * When the user highlights a compact identifier/wallet/token OR bank/IBAN transfer account on the page,
 * and a script intercepts the copy to write a *different* identifier/account instead.
 * Gracefully allows legitimate hyphen/space/bank-prefix stripping of the SAME account number
 * (e.g. "中國信託 (822) 9102-4455-6677" -> "910244556677").
 */
export function analyzeClipboardSwap(
  selectedText: string,
  writtenText: string,
  locale: ResolvedLocale = 'zh_TW'
): ClipboardSwapResult {
  const sel = (selectedText || '').trim();
  const wrt = (writtenText || '').trim();
  if (!sel || !wrt || sel === wrt || wrt.includes(sel)) {
    return { isSwapped: false, score: 0, title: '', summary: '', technicalDetail: '' };
  }

  const normSel = sel.replace(/[\s()-]/g, '');
  const normWrt = wrt.replace(/[\s()-]/g, '');
  if (normSel === normWrt || (normWrt.length >= 10 && normSel.includes(normWrt)) || normWrt.includes(normSel)) {
    return { isSwapped: false, score: 0, title: '', summary: '', technicalDetail: '' };
  }

  const bothCompactIds = COMPACT_IDENTIFIER_REGEX.test(sel) && COMPACT_IDENTIFIER_REGEX.test(wrt);
  const bothBankAccounts = isBankOrIbanIdentifier(sel) && isBankOrIbanIdentifier(wrt);
  if (bothBankAccounts) {
    const selDigits = sel.replace(/\D/g, '');
    const wrtDigits = wrt.replace(/\D/g, '');
    if (
      selDigits === wrtDigits ||
      (wrtDigits.length >= 10 && selDigits.includes(wrtDigits)) ||
      (selDigits.length >= 10 && wrtDigits.includes(selDigits))
    ) {
      return { isSwapped: false, score: 0, title: '', summary: '', technicalDetail: '' };
    }
  }

  if (bothCompactIds || bothBankAccounts) {
    const selPreview = sel.length > 16 ? `${sel.slice(0, 6)}...${sel.slice(-4)}` : `${sel.slice(0, 4)}...${sel.slice(-3)}`;
    const wrtPreview = wrt.length > 16 ? `${wrt.slice(0, 6)}...${wrt.slice(-4)}` : `${wrt.slice(0, 4)}...${wrt.slice(-3)}`;
    return {
      isSwapped: true,
      score: 88,
      title: pick(locale, '已阻斷網頁腳本竄改剪貼簿內容', 'Blocked Clipboard Content Tampering'),
      summary: pick(
        locale,
        `您選取複製的內容（${selPreview}）在寫入剪貼簿時遭腳本偷換為另一組字串（${wrtPreview}），已攔截此竄改行為。`,
        `The identifier/account you selected (${selPreview}) was silently replaced by a script with (${wrtPreview}) during copy and was blocked.`
      ),
      technicalDetail: `Behavioral clipboard swap blocked: selected(${sel.length} chars) !== written(${wrt.length} chars)`
    };
  }

  return { isSwapped: false, score: 0, title: '', summary: '', technicalDetail: '' };
}
