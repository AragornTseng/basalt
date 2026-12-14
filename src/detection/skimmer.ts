import { isSameSite } from '../shared/domain';
import { pick } from '../shared/i18n';
import type { ResolvedLocale } from '../shared/types';

export interface FieldMetadata {
  type: string;
  autocomplete: string;
  name: string;
  id: string;
  placeholder: string;
  ariaLabel: string;
}

const SENSITIVE_AUTOCOMPLETE = new Set([
  'current-password',
  'new-password',
  'one-time-code',
  'cc-number',
  'cc-csc',
  'cc-exp',
  'cc-exp-month',
  'cc-exp-year'
]);

const SENSITIVE_FIELD_ATTR_REGEX =
  /(passw|passwd|(?:^|[^a-z0-9])(?:pwd|cvv|cvc|csc|otp|totp|2fa|mfa|ssn)(?:$|[^a-z0-9])|card\s*(?:number|num|no|#)|(?:inp|input|pay|credit|debit)[_-]?card|(?:card|cc)[_-]?(?:num|no|number|cvv|cvc|csc)|(?:otp|totp|2fa|mfa|verify|verification|auth|security|sms|pin)[_-]?code|mnemonic|seed[_-]?phrase|recovery[_-]?phrase|private[_-]?key|(?:api|secret|access)[_-]?(?:key|token)|passport(?:[_-]?(?:no|num|id|number))?|national[_-]?id|id[_-]?card|bank[_-]?account|卡號|信用卡|安全碼|末三碼|密碼|驗證碼|動態密碼|助記詞|私鑰|金鑰|身分證|身份證|健保卡號|居留證號|護照號碼|銀行帳號|金融卡號|匯款帳號|轉帳帳號)/i;

const CREDENTIAL_STORAGE_KEY_REGEX = /(token|auth|session|jwt|sid|bearer|refresh)/i;

const NON_TEXT_INPUT_TYPES = new Set([
  'hidden',
  'submit',
  'button',
  'checkbox',
  'radio',
  'range',
  'file',
  'color',
  'date',
  'datetime-local',
  'month',
  'week',
  'time',
  'image',
  'reset',
  'email',
  'tel',
  'url',
  'search'
]);

const NON_SECRET_IDENTITY_AUTOCOMPLETE = new Set([
  'username',
  'email',
  'tel',
  'tel-national',
  'name',
  'given-name',
  'family-name',
  'nickname',
  'organization',
  'street-address',
  'postal-code',
  'country'
]);

const ACCOUNT_RECOVERY_LOOKUP_HINT_REGEX =
  /(?:(?:reset|forgot|recover)[_-]?passw(?:ord)?[_-]?(?:email|user|username|login|account|phone|query)|電子郵件|電話|用戶名稱|使用者名稱|\b(?:email|phone|username)\b)/i;
const EXPLICIT_SECRET_PROMPT_REGEX = /(?:新密碼|輸入密碼|確認密碼|new\s*password|enter\s*password|confirm\s*password)/i;
const NON_CREDENTIAL_CAPTCHA_INPUT_REGEX = /(?:\b(?:captcha|recaptcha|hcaptcha|turnstile)\b|圖形驗證)/i;

const STATIC_MEDIA_OR_FONT_PATH_REGEX =
  /\.(?:jpe?g|webp|avif|heic|mp4|m4s|m4v|m4a|webm|ts|m3u8|mpd|aac|mp3|ogg|opus|woff2?|ttf|otf)$/i;

const STREAMING_MEDIA_SEGMENT_PATH_REGEX =
  /\.(?:mp4|m4s|m4v|m4a|webm|ts|m3u8|mpd|aac|mp3|ogg|opus)$/i;

const DIRECT_AV_OR_FONT_PATH_REGEX =
  /\.(?:mp4|m4s|m4v|m4a|webm|m3u8|mpd|aac|mp3|ogg|opus|woff2?|ttf|otf)$/i;

const SIGNED_CDN_PHOTO_PATH_REGEX = /\.(?:jpe?g|png|webp|avif|heic|svg|ico)$/i;

const IMAGE_FORMAT_VALUE_REGEX = /^(?:jpe?g|pjpg|png|webp|avif|gif|heic|heif|svg|ico|auto)$/i;
const IMAGE_SIZE_NAME_VALUE_REGEX =
  /^(?:orig|original|large|medium|small|thumb|thumbnail|tiny|normal|mini|bigger|xs|sm|md|lg|xl|2xl|\d{2,4}x\d{2,4})$/i;
const IMAGE_DIM_NUMERIC_REGEX = /^\d{1,5}(?:\.\d{1,2})?$/;
const IMAGE_FIT_ENUM_REGEX =
  /^(?:cover|contain|fill|inside|outside|crop|scale|pad|clip|max|min|format|compress|enhance|faces|entropy|edges|top|bottom|left|right|center|smart|auto|lossy|lossless)(?:,(?:format|compress|enhance|webp|avif))*$/i;
const IMAGE_SHORT_VERSION_REGEX = /^\d{1,10}(?:\.\d{1,4}){0,2}$/;

/**
 * Pure-behavioral validator for modern image CDN transform queries (e.g. `?format=jpg&name=large`,
 * `?format=webp&name=900x900`, `?auto=format&fit=crop&w=800&q=80`, `.jpg?name=small`).
 * Enforces a strict per-key enum/numeric grammar so arbitrary secret/credential exfiltration
 * (such as `?format=jpg&d=secret`, `?format=jpg&name=MyPassword123`, or 16-digit card numbers)
 * can NEVER pass through.
 */
function isPureImageTransformQuery(pathname: string, search: string): boolean {
  if (!search || search.length < 4 || search.length > 160 || search.charCodeAt(0) !== 63) {
    return false;
  }
  const hasPhotoExt = SIGNED_CDN_PHOTO_PATH_REGEX.test(pathname);
  const pairs = search.slice(1).split('&');
  if (pairs.length === 0 || pairs.length > 8) return false;

  let hasExplicitImageFormat = false;
  let hasDimensionOrSizeParam = false;

  for (let i = 0; i < pairs.length; i++) {
    const pair = pairs[i];
    if (!pair) continue;
    const eq = pair.indexOf('=');
    if (eq <= 0) return false;
    const key = pair.slice(0, eq).toLowerCase();
    let val: string;
    try {
      val = decodeURIComponent(pair.slice(eq + 1));
    } catch {
      return false;
    }
    if (!val || val.length > 32) return false;

    if (key === 'format' || key === 'fm' || key === 'f') {
      if (!IMAGE_FORMAT_VALUE_REGEX.test(val)) return false;
      hasExplicitImageFormat = true;
    } else if (key === 'name' || key === 'size' || key === 's') {
      if (!IMAGE_SIZE_NAME_VALUE_REGEX.test(val)) return false;
      hasDimensionOrSizeParam = true;
    } else if (key === 'w' || key === 'width' || key === 'h' || key === 'height' || key === 'q' || key === 'quality' || key === 'dpr') {
      if (!IMAGE_DIM_NUMERIC_REGEX.test(val)) return false;
      hasDimensionOrSizeParam = true;
    } else if (key === 'fit' || key === 'crop' || key === 'auto' || key === 'mode' || key === 'resize') {
      if (!IMAGE_FIT_ENUM_REGEX.test(val)) return false;
      if (key === 'auto' && val.toLowerCase().includes('format')) {
        hasExplicitImageFormat = true;
      }
    } else if (key === 'v' || key === 'ver' || key === 'version') {
      if (!IMAGE_SHORT_VERSION_REGEX.test(val)) return false;
    } else {
      // Any unrecognized query key fails closed so skimmers cannot smuggle secrets alongside `?format=jpg`.
      return false;
    }
  }

  return hasExplicitImageFormat || (hasPhotoExt && (hasDimensionOrSizeParam || pairs.length === 1));
}

function extractPathnameAndQueryFast(rawUrl: string): { pathname: string; search: string } {
  try {
    const u = new URL(rawUrl);
    return { pathname: u.pathname, search: u.search };
  } catch {
    const qIdx = rawUrl.indexOf('?');
    const hIdx = rawUrl.indexOf('#');
    const endPath = qIdx >= 0 ? qIdx : hIdx >= 0 ? hIdx : rawUrl.length;
    const search =
      qIdx >= 0 ? rawUrl.slice(qIdx, hIdx >= qIdx ? hIdx : rawUrl.length) : '';
    return { pathname: rawUrl.slice(0, endPath), search };
  }
}

export function isStaticMediaOrFontAssetUrl(targetUrl: string): boolean {
  return STATIC_MEDIA_OR_FONT_PATH_REGEX.test(extractPathnameAndQueryFast(targetUrl).pathname);
}

export function isStreamingMediaSegmentUrl(targetUrl: string): boolean {
  return STREAMING_MEDIA_SEGMENT_PATH_REGEX.test(extractPathnameAndQueryFast(targetUrl).pathname);
}

export function isBenignFirstPartyCdnMediaGet(targetUrl: string): boolean {
  const { pathname, search } = extractPathnameAndQueryFast(targetUrl);
  if (DIRECT_AV_OR_FONT_PATH_REGEX.test(pathname)) return true;
  if (SIGNED_CDN_PHOTO_PATH_REGEX.test(pathname) && /&[^=&#]+=/.test(search)) {
    return true;
  }
  if (isPureImageTransformQuery(pathname, search)) {
    return true;
  }
  return false;
}

/**
 * Zero-Plaintext Sensitive Field Identifier:
 * Inspects ONLY DOM attribute metadata (type, autocomplete, name, id, placeholder, aria-label).
 * NEVER reads or touches the user's typed input value.
 */
export function isSensitiveFieldMetadata(meta: FieldMetadata): boolean {
  const t = (meta.type || '').toLowerCase();
  if (t === 'password') return true;
  if (NON_TEXT_INPUT_TYPES.has(t)) {
    return false;
  }

  const ac = (meta.autocomplete || '').toLowerCase().trim();
  if (ac) {
    if (SENSITIVE_AUTOCOMPLETE.has(ac) || ac.startsWith('cc-')) {
      return true;
    }
    if (NON_SECRET_IDENTITY_AUTOCOMPLETE.has(ac)) {
      return false;
    }
  }

  const descriptor = `${meta.name} ${meta.id} ${meta.placeholder} ${meta.ariaLabel}`;
  if (NON_CREDENTIAL_CAPTCHA_INPUT_REGEX.test(descriptor)) {
    return false;
  }
  if (!SENSITIVE_FIELD_ATTR_REGEX.test(descriptor)) {
    return false;
  }

  // Do not misclassify "Forgot/Reset Password" email/phone/username lookup inputs (`name="reset_password_email"`
  // or `placeholder="電子郵件、電話或用戶名稱"`) as live password inputs when `type !== 'password'`!
  if (
    ACCOUNT_RECOVERY_LOOKUP_HINT_REGEX.test(descriptor) &&
    !EXPLICIT_SECRET_PROMPT_REGEX.test(`${meta.placeholder} ${meta.ariaLabel}`)
  ) {
    return false;
  }

  return true;
}

export function isCredentialStorageKey(key: string): boolean {
  if (!key) return false;
  return CREDENTIAL_STORAGE_KEY_REGEX.test(key);
}

const STACK_URL_REGEX = /https?:\/\/[^\s):]+/gi;

/**
 * Inspects a JS Error.stack string to check whether a cross-site third-party script
 * is currently on the call stack accessing a sensitive DOM getter.
 */
export function hasCrossSiteCallerInStack(stack: string, pageUrl: string): boolean {
  if (!stack || !pageUrl) return false;
  const matches = stack.match(STACK_URL_REGEX);
  if (!matches) return false;
  for (const rawUrl of matches) {
    if (!isSameSite(pageUrl, rawUrl)) {
      return true;
    }
  }
  return false;
}

export interface ZeroPlaintextExfilInput {
  pageUrl: string;
  targetUrl: string;
  payloadByteLength: number;
  urlQueryLength: number;
  msSinceSecretDomRead: number;        // Time since page JS invoked `.value` getter or `new FormData()` on a sensitive field
  msSinceCrossSiteSecretRead: number;  // Time since an external cross-site script directly read or keylogged a sensitive field
  msSinceSensitiveInputEvent: number;  // Time since user typed/blurred/autofilled a sensitive field
  msSinceHiddenAutofillTrap: number;   // Time since an invisible/off-screen password trap was autofilled
  msSinceCredentialStorageRead: number; // Time since JS accessed `document.cookie` or credential `localStorage` key
  isPageExitingWithPopulatedSecret?: boolean; // Smart delayed-exfil guard: page hiding/unloading after sensitive field was populated
  isRelayedOnlySecretRead?: boolean;   // True when secret-read window came solely from one-shot storage/tab relay rather than direct DOM read
  hasValidatedByteRangeHeader?: boolean; // True when GET request carries RFC-valid numeric `Range: bytes=...` header with 0 body/custom headers
  isPreEstablishedFirstPartyTarget?: boolean; // True when target domain was already contacted by first-party JS before any sensitive input was touched, with zero untrusted cross-site callers on stack
}

export interface ZeroPlaintextExfilResult {
  isSensitiveLeak: boolean;
  isTokenLeak: boolean;
  targetUrl: string;
  reason: string;
}

/**
 * 100% Zero-Plaintext Behavioral Skimmer & Credential Exfiltration Detector.
 * Evaluates structural origin boundaries, DOM getter access timing, and V8 call-stack taint
 * WITHOUT reading a single character of passwords, card numbers, cookies, storage values, or request bodies.
 */
export function evaluateZeroPlaintextExfiltration(
  input: ZeroPlaintextExfilInput,
  locale: ResolvedLocale = 'zh_TW'
): ZeroPlaintextExfilResult {
  if (!input.targetUrl) {
    return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: '', reason: '' };
  }

  if (isSameSite(input.pageUrl, input.targetUrl)) {
    return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
  }

  const carriesOutboundData = input.payloadByteLength >= 6 || input.urlQueryLength >= 6;
  if (!carriesOutboundData) {
    return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
  }

  // 1. Cross-site external script directly accessed sensitive input getter
  //    (Still exempts zero-body validated byte-range MSE media chunks and multi-param signed CDN media/font GETs
  //     so third-party SDK keyboard listeners can never break page photo/video rendering)
  if (input.msSinceCrossSiteSecretRead >= 0 && input.msSinceCrossSiteSecretRead <= 120_000) {
    if (
      input.payloadByteLength === 0 &&
      ((input.hasValidatedByteRangeHeader && isStreamingMediaSegmentUrl(input.targetUrl)) ||
        isBenignFirstPartyCdnMediaGet(input.targetUrl))
    ) {
      return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
    }
    return {
      isSensitiveLeak: true,
      isTokenLeak: false,
      targetUrl: input.targetUrl,
      reason: pick(
        locale,
        '偵測到外部跨站腳本讀取敏感表單欄位並試圖向第三方網域傳送資料（零明文行為攔截）',
        'A cross-site third-party script accessed sensitive form fields and attempted to transmit data externally (zero-plaintext block)'
      )
    };
  }

  // 2. Hidden off-screen autofill trap triggered and page reads/transmits cross-site within 30s
  if (
    input.msSinceHiddenAutofillTrap >= 0 &&
    input.msSinceHiddenAutofillTrap <= 30_000 &&
    input.msSinceSecretDomRead >= 0 &&
    input.msSinceSecretDomRead <= 5_000
  ) {
    return {
      isSensitiveLeak: true,
      isTokenLeak: false,
      targetUrl: input.targetUrl,
      reason: pick(
        locale,
        '偵測到隱藏密碼欄位遭讀取並立即向第三方網域傳送資料（零明文行為攔截）',
        'An off-screen hidden password field was read and immediately transmitted to a third-party domain (zero-plaintext block)'
      )
    };
  }

  // 3. Immediate read-and-exfiltrate behavior: JS actually read sensitive field (.value / FormData / KeyboardEvent.key / InputEvent.data)
  //    within 2.5s prior to cross-site data transmission.
  //    Note: mere typing (`msSinceSensitiveInputEvent`) WITHOUT any script reading `.value` or keystroke properties
  //    is intentionally NOT flagged so legitimate background analytics/chat heartbeats never false-positive!
  const justReadSecret = input.msSinceSecretDomRead >= 0 && input.msSinceSecretDomRead <= 2_500;

  if (justReadSecret) {
    if (input.isPreEstablishedFirstPartyTarget) {
      return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
    }
    if (input.payloadByteLength === 0) {
      if (input.hasValidatedByteRangeHeader && isStreamingMediaSegmentUrl(input.targetUrl)) {
        return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
      }
      if (input.isRelayedOnlySecretRead && isStaticMediaOrFontAssetUrl(input.targetUrl)) {
        return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
      }
      if (isBenignFirstPartyCdnMediaGet(input.targetUrl)) {
        return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
      }
    }
    return {
      isSensitiveLeak: true,
      isTokenLeak: false,
      targetUrl: input.targetUrl,
      reason: pick(
        locale,
        '偵測到讀取敏感欄位或按鍵瞬間立即對非本站第三方網域發送背景資料傳輸（零明文時序攔截）',
        'Sensitive form fields or keystrokes were accessed immediately prior to a background transmission to an external domain (zero-plaintext timing block)'
      )
    };
  }

  // 3b. Delayed keylogger / page-exit flush: script harvested secret (.value or keystrokes) on this page
  //     and flushes cross-site during pagehide/visibilitychange (spares benign Web Vitals sendBeacon when password was untouched by JS!)
  if (input.isPageExitingWithPopulatedSecret) {
    if (input.isPreEstablishedFirstPartyTarget) {
      return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
    }
    if (
      input.payloadByteLength === 0 &&
      ((input.hasValidatedByteRangeHeader && isStreamingMediaSegmentUrl(input.targetUrl)) ||
        isBenignFirstPartyCdnMediaGet(input.targetUrl))
    ) {
      return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
    }
    return {
      isSensitiveLeak: true,
      isTokenLeak: false,
      targetUrl: input.targetUrl,
      reason: pick(
        locale,
        '偵測到腳本讀取敏感欄位或側錄按鍵後，試圖於離開或隱藏分頁瞬間向第三方網域偷傳資料（延遲側錄攔截）',
        'Script harvested sensitive input/keystrokes and attempted to flush data externally while leaving/hiding the tab (delayed skimmer block)'
      )
    };
  }

  // 4. Credential storage / cookie access followed immediately (<= 2.5s) by cross-site data transmission
  if (input.msSinceCredentialStorageRead >= 0 && input.msSinceCredentialStorageRead <= 2_500) {
    if (
      input.payloadByteLength === 0 &&
      (isStaticMediaOrFontAssetUrl(input.targetUrl) || isBenignFirstPartyCdnMediaGet(input.targetUrl))
    ) {
      return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
    }
    return {
      isSensitiveLeak: false,
      isTokenLeak: true,
      targetUrl: input.targetUrl,
      reason: pick(
        locale,
        '偵測到存取憑證儲存區（Cookie / Token 鍵值）後立即向第三方網域發送背景連線',
        'Script accessed credential storage (Cookie / Token keys) immediately before sending a cross-site request'
      )
    };
  }

  return { isSensitiveLeak: false, isTokenLeak: false, targetUrl: input.targetUrl, reason: '' };
}

export interface WebRtcIceExfilInput {
  pageUrl: string;
  iceServers: unknown;
  hasPopulatedSensitiveField: boolean;
  msSinceSecretDomRead: number;
  msSinceCrossSiteSecretRead: number;
  msSinceSensitiveInputEvent: number;
}

export interface WebRtcIceExfilResult {
  shouldBlock: boolean;
  targetHost: string;
  reason: string;
}

const ICE_URI_HOST_REGEX = /^(?:turns?|stuns?):([^?:/\s]+)/i;

/**
 * Zero-Plaintext WebRTC TURN / STUN Credential Exfiltration Detector (2025-2026 Magecart technique):
 * Inspects ICE server origins and TURN username byte-length metadata WITHOUT reading or storing user strings.
 */
export function inspectWebRtcIceExfiltration(
  input: WebRtcIceExfilInput,
  locale: ResolvedLocale = 'zh_TW'
): WebRtcIceExfilResult {
  if (!Array.isArray(input.iceServers) || !input.pageUrl) {
    return { shouldBlock: false, targetHost: '', reason: '' };
  }

  const recentSecretActivity =
    (input.msSinceCrossSiteSecretRead >= 0 && input.msSinceCrossSiteSecretRead <= 120_000) ||
    (input.msSinceSecretDomRead >= 0 && input.msSinceSecretDomRead <= 3_500);

  for (const srv of input.iceServers) {
    if (!srv || typeof srv !== 'object') continue;
    const obj = srv as Record<string, unknown>;
    const rawUrls = Array.isArray(obj.urls) ? obj.urls : obj.urls ? [obj.urls] : [];
    const usernameLen = typeof obj.username === 'string' ? obj.username.length : 0;

    for (const u of rawUrls) {
      const str = String(u || '').trim();
      const m = str.match(ICE_URI_HOST_REGEX);
      if (!m) continue;
      const host = m[1].toLowerCase();
      const syntheticHttpUrl = `https://${host}`;
      if (isSameSite(input.pageUrl, syntheticHttpUrl)) continue;

      const isTurn = /^turns?:/i.test(str);
      const hasEncodedSubdomainPayload = host.split('.').some((lbl) => lbl.length >= 18);
      // Standard STUN servers (`stun:stun.l.google.com:19302`) with no username and short hostname labels
      // cannot carry user credential payloads; only flag STUN/TURN channels capable of carrying outbound data
      // during active secret-read windows!
      const canCarryExfilPayload = (isTurn && usernameLen >= 6) || usernameLen >= 6 || hasEncodedSubdomainPayload;

      if (recentSecretActivity && canCarryExfilPayload) {
        return {
          shouldBlock: true,
          targetHost: host,
          reason: pick(
            locale,
            `偵測到敏感表單操作後試圖透過跨站 WebRTC（${host}）建立隱蔽資料外傳通道`,
            `Attempted to open a covert cross-site WebRTC ICE/TURN channel (${host}) following sensitive form activity`
          )
        };
      }
    }
  }

  return { shouldBlock: false, targetHost: '', reason: '' };
}

const CSS_URL_FUNC_REGEX = /url\(\s*['"]?([^'")\s]+)['"]?\s*\)/gi;
const CSS_IMPORT_STR_REGEX = /@import\s+['"]([^'"]+)['"]/gi;
const CSS_IMAGESET_STR_REGEX = /image-set\(\s*['"]([^'"]+)['"]/gi;
const FAST_CSS_URL_CUE_REGEX = /url\(|@import|image-set\(/i;
const HTML_SUBRESOURCE_ATTR_REGEX =
  /<(?:img|image|feimage|use|input|script|link|audio|video|source|iframe|embed|object|track)\b[^>]{0,600}?\b(?:src|href|xlink:href|data|poster)\s*=\s*['"]?([^'">\s]+)['"]?/gi;
const HTML_PING_ATTR_REGEX =
  /<(?:a|area)\b[^>]{0,600}?\bping\s*=\s*(?:['"]([^'"]+)['"]|([^\s>]+))/gi;
const HTML_SRCSET_ATTR_REGEX =
  /<(?:img|source|link)\b[^>]{0,600}?\b(?:image)?srcset\s*=\s*(?:'([^']+)'|"([^"]+)"|([^\s>]+))/gi;
const HTML_BASE_HREF_REGEX =
  /<base\b[^>]{0,400}?\bhref\s*=\s*(?:'([^']+)'|"([^"]+)"|([^\s>]+))/i;
const META_REFRESH_URL_REGEX = /(?:^|;)\s*url\s*=\s*(?:'([^']+)'|"([^"]+)"|([^;\s]+))/i;
const HTML_META_TAG_REGEX = /<meta\b[^>]{0,600}>/gi;
const META_HTTP_EQUIV_REFRESH_REGEX = /\bhttp-equiv\s*=\s*['"]?refresh['"]?(?=[\s/>])/i;
const META_CONTENT_ATTR_REGEX = /\bcontent\s*=\s*(?:'([^']+)'|"([^"]+)"|([^\s>]+))/i;

export function extractMetaRefreshUrl(content: string): string | null {
  if (!content) return null;
  const m = String(content).slice(0, 2048).match(META_REFRESH_URL_REGEX);
  const url = (m?.[1] || m?.[2] || m?.[3] || '').trim();
  return url || null;
}

export function extractBaseHrefFromHtml(htmlText: string): string | null {
  if (!htmlText || !/<base\b/i.test(htmlText)) return null;
  const m = htmlText.slice(0, 16384).match(HTML_BASE_HREF_REGEX);
  const href = (m?.[1] || m?.[2] || m?.[3] || '').trim();
  return href || null;
}

/**
 * HTML5-compliant `srcset` / `imagesrcset` candidate URL extractor.
 * Preserves commas inside URL paths (e.g. Cloudinary / Imgix `/w_400,c_fill/pic.jpg 400w`)
 * while also handling descriptorless comma-separated URL lists (`url1, url2`).
 */
export function extractUrlsFromSrcset(srcsetText: string): string[] {
  if (!srcsetText) return [];
  const s = String(srcsetText).slice(0, 8192);
  const n = s.length;
  const out: string[] = [];
  let i = 0;

  while (i < n && out.length < 16) {
    // Skip leading whitespace and commas
    while (i < n && (s.charCodeAt(i) <= 32 || s.charCodeAt(i) === 44)) i++;
    if (i >= n) break;

    const urlStart = i;
    while (i < n && s.charCodeAt(i) > 32) i++;
    let url = s.slice(urlStart, i);

    if (url.endsWith(',')) {
      // Descriptorless candidate (comma attached directly to end of URL)
      while (url.endsWith(',')) url = url.slice(0, -1);
    } else {
      // Skip optional descriptor tokens (e.g. `1x`, `800w`) up to the next candidate-separating comma
      while (i < n && s.charCodeAt(i) !== 44) i++;
      if (i < n && s.charCodeAt(i) === 44) i++;
    }

    if (url && !url.startsWith('data:')) {
      out.push(url);
    }
  }
  return out;
}

export function extractUrlsFromCssValue(cssText: string): string[] {
  if (!cssText || !FAST_CSS_URL_CUE_REGEX.test(cssText)) return [];
  const out: string[] = [];
  const slice = cssText.slice(0, 8192);
  let m: RegExpExecArray | null;
  CSS_URL_FUNC_REGEX.lastIndex = 0;
  while ((m = CSS_URL_FUNC_REGEX.exec(slice)) !== null) {
    if (m[1] && !m[1].startsWith('data:')) out.push(m[1]);
    if (out.length >= 16) break;
  }
  if (/@import/i.test(slice)) {
    CSS_IMPORT_STR_REGEX.lastIndex = 0;
    while ((m = CSS_IMPORT_STR_REGEX.exec(slice)) !== null) {
      if (m[1] && !m[1].startsWith('data:')) out.push(m[1]);
      if (out.length >= 20) break;
    }
  }
  if (/image-set\(/i.test(slice)) {
    CSS_IMAGESET_STR_REGEX.lastIndex = 0;
    while ((m = CSS_IMAGESET_STR_REGEX.exec(slice)) !== null) {
      if (m[1] && !m[1].startsWith('data:')) out.push(m[1]);
      if (out.length >= 24) break;
    }
  }
  return out;
}

export function extractSubresourceUrlsFromHtml(htmlText: string): string[] {
  if (!htmlText || htmlText.indexOf('<') === -1) return [];
  const out: string[] = [];
  const slice = htmlText.slice(0, 16384);
  let m: RegExpExecArray | null;
  HTML_SUBRESOURCE_ATTR_REGEX.lastIndex = 0;
  while ((m = HTML_SUBRESOURCE_ATTR_REGEX.exec(slice)) !== null) {
    if (m[1] && !m[1].startsWith('data:')) out.push(m[1]);
    if (out.length >= 20) break;
  }
  if (/srcset/i.test(slice)) {
    HTML_SRCSET_ATTR_REGEX.lastIndex = 0;
    while ((m = HTML_SRCSET_ATTR_REGEX.exec(slice)) !== null) {
      const rawSrcset = (m[1] || m[2] || m[3] || '').trim();
      if (rawSrcset) {
        out.push(...extractUrlsFromSrcset(rawSrcset));
        if (out.length >= 24) break;
      }
    }
  }
  if (/\bping\s*=/i.test(slice)) {
    HTML_PING_ATTR_REGEX.lastIndex = 0;
    while ((m = HTML_PING_ATTR_REGEX.exec(slice)) !== null) {
      const rawPing = (m[1] || m[2] || '').trim();
      if (rawPing) {
        for (const token of rawPing.split(/\s+/)) {
          if (token && !token.startsWith('data:')) out.push(token);
          if (out.length >= 28) break;
        }
      }
      if (out.length >= 28) break;
    }
  }
  if (/refresh/i.test(slice)) {
    HTML_META_TAG_REGEX.lastIndex = 0;
    while ((m = HTML_META_TAG_REGEX.exec(slice)) !== null) {
      const tag = m[0];
      if (!META_HTTP_EQUIV_REFRESH_REGEX.test(tag)) continue;
      const cm = tag.match(META_CONTENT_ATTR_REGEX);
      const content = cm?.[1] || cm?.[2] || cm?.[3] || '';
      const refreshUrl = extractMetaRefreshUrl(content);
      if (refreshUrl && !refreshUrl.startsWith('data:')) {
        out.push(refreshUrl);
        if (out.length >= 32) break;
      }
    }
  }
  if (FAST_CSS_URL_CUE_REGEX.test(slice)) {
    out.push(...extractUrlsFromCssValue(slice));
  }
  return out;
}

const NativeJsonParse = JSON.parse;

export function extractUrlsFromSpeculationRules(jsonText: string): string[] {
  if (!jsonText) return [];
  const out: string[] = [];
  try {
    const parsed = NativeJsonParse(jsonText) as Record<string, unknown>;
    for (const actionKey of ['prefetch', 'prerender', 'prefetch_with_subresources']) {
      const rules = parsed[actionKey];
      if (!Array.isArray(rules)) continue;
      for (const rule of rules) {
        if (rule && typeof rule === 'object' && Array.isArray((rule as Record<string, unknown>).urls)) {
          for (const u of (rule as Record<string, unknown>).urls as unknown[]) {
            if (typeof u === 'string' && u.trim()) out.push(u.trim());
          }
        }
      }
    }
  } catch {
    // Fallback regex if malformed/partial JSON
    const matches = jsonText.slice(0, 8192).match(/https?:\/\/[^\s"'<>]+/gi);
    if (matches) out.push(...matches.slice(0, 16));
  }
  return out;
}
