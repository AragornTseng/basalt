import { analyzeOverlay } from '../detection/fake-overlay';
import {
  DEFAULT_SETTINGS,
  isProtectionActive,
  LEGACY_SETTINGS_STORAGE_KEY,
  SETTINGS_STORAGE_KEY
} from '../shared/constants';
import { getRegistrableDomain, isDomainInList, isSameSite } from '../shared/domain';
import { pick, resolveLocale } from '../shared/i18n';
import { validateAndSanitizeSignal } from '../shared/sanitize';
import type { BasaltSettings, MainToIsolatedPayload, ResolvedLocale, RiskSignal } from '../shared/types';
import { ShadowWarningBanner } from './shadow-banner';

(() => {
  const INIT_ATTR = 'data-bg-init';
  const isTopFrame = window === window.top;

  function randomToken(): string {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) {
      return crypto.randomUUID();
    }
    return `${Date.now()}-${Math.random().toString(36).slice(2)}-${Math.random().toString(36).slice(2)}`;
  }

  const signalEventName = `__bg_s_${randomToken()}`;
  const configEventName = `__bg_c_${randomToken()}`;
  const authNonce = randomToken();
  let currentLocale: ResolvedLocale = resolveLocale('auto');

  if (document.documentElement) {
    document.documentElement.setAttribute(
      INIT_ATTR,
      `${signalEventName}|${configEventName}|${authNonce}|${currentLocale}`
    );
    // Defense-in-depth: guarantee the one-time handshake nonce is wiped from DOM even if page-guard did not mount
    queueMicrotask(() => {
      try {
        if (document.documentElement?.hasAttribute(INIT_ATTR)) {
          document.documentElement.removeAttribute(INIT_ATTR);
        }
      } catch {
        // Ignore
      }
    });
  }

  let settings: BasaltSettings = DEFAULT_SETTINGS;
  let trustedSite = false;
  let allowOnceThisTab = false;
  let tabHasFingerprintSignal = false;
  let tabRiskScore = 0;
  let resumeTimer: number | null = null;
  const banner = isTopFrame ? new ShadowWarningBanner() : null;
  const neutralizedElements = new WeakSet<Element>();

  // Authoritative top-level origin via browser-enforced `location.ancestorOrigins`
  // Ensures trusted-site allowlist works seamlessly inside cross-origin players/SSO/checkout iframes!
  function getAuthoritativeTopOriginOrHref(): string {
    if (isTopFrame) return location.href;
    try {
      const ancestors = location.ancestorOrigins;
      if (ancestors && ancestors.length > 0) {
        return ancestors[ancestors.length - 1] || location.href;
      }
    } catch {
      // Fallback
    }
    return location.href;
  }

  const topOriginOrHref = getAuthoritativeTopOriginOrHref();
  const siteDomain = getRegistrableDomain(topOriginOrHref) || getRegistrableDomain(location.href);

  function isExtensionContextValid(): boolean {
    try {
      return Boolean(typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id);
    } catch {
      return false;
    }
  }

  let rateWindowStart = 0;
  let rateCount = 0;

  function withinRateLimit(): boolean {
    const now = Date.now();
    if (now - rateWindowStart > 5000) {
      rateWindowStart = now;
      rateCount = 1;
      return true;
    }
    if (rateCount >= 30) return false;
    rateCount++;
    return true;
  }

  function isEffectivelyEnabled(): boolean {
    return isProtectionActive(settings);
  }

  function syncConfigToMainWorld(): void {
    try {
      window.dispatchEvent(
        new CustomEvent(configEventName, {
          detail: {
            nonce: authNonce,
            tabRiskScore,
            config: {
              enabled: isEffectivelyEnabled(),
              trustedSite: trustedSite || allowOnceThisTab,
              locale: currentLocale,
              overlayHijack: settings.modules.overlayHijack,
              clipboardGuard: settings.modules.clipboardGuard,
              downloadGate: settings.modules.downloadGate,
              skimmerGuard: settings.modules.skimmerGuard,
              tokenExfilWarn: settings.modules.tokenExfilWarn,
              runtimeIsolation: settings.modules.runtimeIsolation
            }
          }
        })
      );
    } catch {
      // Ignore
    }
  }

  function armLocalAutoResume(): void {
    if (resumeTimer !== null) {
      window.clearTimeout(resumeTimer);
      resumeTimer = null;
    }
    const pausedUntil = settings.pausedUntil || 0;
    const rem = pausedUntil - Date.now();
    if (rem > 0 && rem <= 3_600_000) {
      resumeTimer = window.setTimeout(() => {
        resumeTimer = null;
        syncConfigToMainWorld();
        if (isTopFrame && isExtensionContextValid()) {
          try {
            chrome.runtime.sendMessage({ type: 'BG_AUTO_RESUME_CHECK' });
          } catch {
            // Ignore
          }
        }
      }, rem + 100);
    }
  }

  const TAB_ONCE_HINT_KEY = '__basalt_tab_once_hint__';

  function hasSessionTabOnceHint(): boolean {
    try {
      return window.sessionStorage.getItem(TAB_ONCE_HINT_KEY) === '1';
    } catch {
      return false;
    }
  }

  function setSessionTabOnceHint(active: boolean): void {
    try {
      if (active) window.sessionStorage.setItem(TAB_ONCE_HINT_KEY, '1');
      else window.sessionStorage.removeItem(TAB_ONCE_HINT_KEY);
    } catch {
      // Ignore sandboxed opaque-origin frames
    }
  }

  function loadSettings(): void {
    if (!isExtensionContextValid()) return;
    try {
      chrome.storage.local.get([SETTINGS_STORAGE_KEY, LEGACY_SETTINGS_STORAGE_KEY], (res) => {
        if (!isExtensionContextValid() || chrome.runtime.lastError) return;
        const stored = (res?.[SETTINGS_STORAGE_KEY] || res?.[LEGACY_SETTINGS_STORAGE_KEY]) as
          | Partial<BasaltSettings>
          | undefined;
        settings = {
          ...DEFAULT_SETTINGS,
          ...stored,
          modules: {
            ...DEFAULT_SETTINGS.modules,
            ...(stored?.modules || {})
          },
          allowlist: stored?.allowlist || []
        };
        currentLocale = resolveLocale(settings.language);
        trustedSite =
          isDomainInList(location.href, settings.allowlist) ||
          isDomainInList(topOriginOrHref, settings.allowlist);
        armLocalAutoResume();
        syncConfigToMainWorld();
      });

      // MV3 Service Worker Sleep Optimization:
      // Avoid waking the background Service Worker from 20+ ad/widget subframes on every page load
      // unless we are the top frame or this tab previously set a session-level allow-once hint!
      if (isTopFrame || hasSessionTabOnceHint()) {
        chrome.runtime.sendMessage({ type: 'BG_GET_TAB_EFFECTIVE_STATE' }, (res) => {
          if (!isExtensionContextValid() || chrome.runtime.lastError) return;
          if (res?.ok && typeof res.tabAllowedOnce === 'boolean') {
            allowOnceThisTab = res.tabAllowedOnce;
            setSessionTabOnceHint(allowOnceThisTab);
            syncConfigToMainWorld();
          }
        });
      }
    } catch {
      // Ignore
    }
  }

  loadSettings();

  if (isExtensionContextValid()) {
    try {
      chrome.storage.onChanged.addListener((changes, area) => {
        if (area === 'local' && (changes[SETTINGS_STORAGE_KEY] || changes[LEGACY_SETTINGS_STORAGE_KEY])) {
          loadSettings();
        }
      });

      chrome.runtime.onMessage.addListener((msg) => {
        if (msg?.type === 'BG_TAB_ALLOW_ONCE_CHANGED') {
          allowOnceThisTab = Boolean(msg.allowed);
          setSessionTabOnceHint(allowOnceThisTab);
          if (allowOnceThisTab) {
            banner?.dismiss();
          }
          syncConfigToMainWorld();
        }
      });
    } catch {
      // Ignore
    }
  }

  function reportSignalToBackground(rawSignal: RiskSignal): void {
    if (!isEffectivelyEnabled() || trustedSite || allowOnceThisTab || !withinRateLimit()) return;

    const signal = validateAndSanitizeSignal(rawSignal);
    if (!signal) return;

    if (signal.type === 'FINGERPRINT_BURST') {
      tabHasFingerprintSignal = true;
    }
    if (
      signal.type !== 'BLOB_OR_SCRIPT_DOWNLOAD' &&
      signal.type !== 'FINGERPRINT_BURST' &&
      signal.type !== 'TOKEN_EXFIL' &&
      signal.actionTaken !== 'warned'
    ) {
      tabRiskScore = Math.min(100, tabRiskScore + (signal.score || 20));
    }
    syncConfigToMainWorld();

    if (isExtensionContextValid()) {
      try {
        chrome.runtime.sendMessage({
          type: 'BG_REPORT_SIGNAL',
          domain: siteDomain,
          url: location.href,
          signal
        });
      } catch {
        // Ignore invalidated extension context after background update
      }
    }

    if (isTopFrame && banner && !signal.silentUi && (signal.actionTaken === 'blocked' || signal.actionTaken === 'warned')) {
      banner.show(
        signal,
        {
          onAllowOnce: () => {
            allowOnceThisTab = true;
            setSessionTabOnceHint(true);
            syncConfigToMainWorld();
            if (isExtensionContextValid()) {
              try {
                chrome.runtime.sendMessage({ type: 'BG_SET_TAB_ALLOW_ONCE', allowed: true });
              } catch {
                // Ignore
              }
            }
          },
          onTrustSite: () => {
            trustedSite = true;
            syncConfigToMainWorld();
            if (isExtensionContextValid()) {
              try {
                chrome.runtime.sendMessage({ type: 'BG_TRUST_DOMAIN', domain: siteDomain });
              } catch {
                // Ignore
              }
            }
          },
          onDismiss: () => {
            // User acknowledged
          }
        },
        currentLocale
      );
    }
  }

  window.addEventListener(
    signalEventName,
    (ev: Event) => {
      ev.stopImmediatePropagation();
      const detail = (ev as CustomEvent<MainToIsolatedPayload>).detail;
      if (!detail || detail.nonce !== authNonce || !detail.signal) return;
      reportSignalToBackground({
        ...detail.signal,
        timestamp: Date.now()
      });
    },
    true
  );

  // =========================================================================
  // Top-Frame Behavioral Overlay & Clickjacking Guard
  // =========================================================================
  if (isTopFrame) {
    let scanTimer: number | null = null;
    let lastInteractionScanAt = 0;

    function isBannerHostId(id: string): boolean {
      return id === 'basalt-shield-host' || id === 'bluegate-shield-host';
    }

    function getOpenOrClosedShadow(el: HTMLElement): ShadowRoot | null {
      try {
        const chromeDom = (chrome as unknown as {
          dom?: { openOrClosedShadowRoot?: (target: HTMLElement) => ShadowRoot | null };
        }).dom;
        if (chromeDom && typeof chromeDom.openOrClosedShadowRoot === 'function') {
          const sr = chromeDom.openOrClosedShadowRoot(el);
          if (sr) return sr;
        }
      } catch {
        // Fallback to public shadowRoot
      }
      return el.shadowRoot || null;
    }

    const DOWNLOAD_CTA_BUTTON_REGEX =
      /(\b(?:download|install|update\s*now|upgrade\s*now|get\s*update|run\s*installer)\b|立即下載|下載更新|立即更新|安裝更新|下載安裝|下載解碼|下載播放|下載修復)/i;

    function hasExplicitDownloadTriggerInRoot(root: ParentNode): boolean {
      const dlSelector =
        'a[download], a[href*=".exe"], a[href*=".zip"], a[href*=".msi"], a[href*=".apk"], a[href*=".dmg"], a[href*=".pkg"], a[href*=".hta"], a[href*=".scr"], a[href*=".iso"]';
      if (root.querySelector(dlSelector)) return true;
      const buttons = root.querySelectorAll('button, [role="button"], input[type="button"], a[href]');
      for (let i = 0; i < Math.min(buttons.length, 16); i++) {
        const b = buttons[i] as HTMLElement;
        const label = `${b.getAttribute('aria-label') || ''} ${(b.textContent || '').slice(0, 64)}`;
        if (DOWNLOAD_CTA_BUTTON_REGEX.test(label)) return true;
      }
      return false;
    }

    function extractElementAndShadowText(el: HTMLElement): { text: string; hasDownloadAction: boolean } {
      let text = (el.textContent || '').trim();
      let hasDownloadAction = hasExplicitDownloadTriggerInRoot(el);

      const sr = getOpenOrClosedShadow(el);
      if (sr) {
        text = `${text} ${(sr.textContent || '').trim()}`.trim();
        if (!hasDownloadAction) hasDownloadAction = hasExplicitDownloadTriggerInRoot(sr);
      }

      const children = el.children;
      const limit = Math.min(children.length, 8);
      for (let i = 0; i < limit; i++) {
        const child = children[i];
        if (child instanceof HTMLElement) {
          const csr = getOpenOrClosedShadow(child);
          if (csr) {
            text = `${text} ${(csr.textContent || '').trim()}`.trim();
            if (!hasDownloadAction) hasDownloadAction = hasExplicitDownloadTriggerInRoot(csr);
          }
        }
      }

      return { text, hasDownloadAction };
    }

    function isTopLayerModalOrPopover(el: HTMLElement): boolean {
      if (typeof HTMLDialogElement !== 'undefined' && el instanceof HTMLDialogElement && el.open) {
        return true;
      }
      if (el.hasAttribute('popover')) {
        try {
          if (el.matches(':popover-open')) return true;
        } catch {
          // Ignore older browsers without :popover-open
        }
      }
      return false;
    }

    function collectOverlayCandidates(vw: number, vh: number): Set<HTMLElement> {
      const set = new Set<HTMLElement>();
      const shallow = document.querySelectorAll<HTMLElement>(
        'body > div, body > section, body > aside, body > a, dialog[open], [popover], [role="dialog"], [aria-modal="true"]'
      );
      // Cap shallow body iteration to 28 nodes so huge 1000-node DOM portals never trigger O(N) style recalcs
      const maxShallow = Math.min(shallow.length, 28);
      for (let i = 0; i < maxShallow; i++) set.add(shallow[i]);

      if (typeof document.elementsFromPoint === 'function' && vw > 10 && vh > 10) {
        const hits = document.elementsFromPoint(Math.round(vw * 0.5), Math.round(vh * 0.5));
        const maxHits = Math.min(hits.length, 6);
        for (let i = 0; i < maxHits; i++) {
          let cur: Element | null = hits[i];
          let depth = 0;
          while (cur && cur !== document.body && cur !== document.documentElement && depth < 7) {
            if (cur instanceof HTMLElement && !isBannerHostId(cur.id)) {
              set.add(cur);
            }
            cur = cur.parentElement;
            depth++;
          }
        }
      }
      return set;
    }

    function isMidFadeTransitionOrAnimation(style: CSSStyleDeclaration): boolean {
      const anim = (style.animationName || '').trim();
      if (anim && anim !== 'none') return true;
      const dur = (style.transitionDuration || '').trim();
      if (dur && /[1-9]/.test(dur)) {
        const prop = (style.transitionProperty || 'all').toLowerCase();
        if (prop.includes('all') || prop.includes('opacity')) return true;
      }
      return false;
    }

    function hasCrossSiteClickjackTarget(el: HTMLElement, opacity: number): boolean {
      if (el.tagName === 'A') {
        const href = (el as HTMLAnchorElement).href || el.getAttribute('href') || '';
        return Boolean(href && !isSameSite(location.href, href));
      }
      if (el.tagName === 'IFRAME') {
        // Pre-mounted off-screen / opacity:0 widget iframes waiting to open are not active UI-redressing traps
        if (opacity < 0.002) return false;
        const src = (el as HTMLIFrameElement).src || el.getAttribute('src') || '';
        return Boolean(src && !isSameSite(location.href, src));
      }
      const isSemanticModal =
        isTopLayerModalOrPopover(el) ||
        el.getAttribute('role') === 'dialog' ||
        el.getAttribute('aria-modal') === 'true';
      if (isSemanticModal) return false;

      if (el.onclick) return true;
      const anchors = el.querySelectorAll('a[href]');
      const aLimit = Math.min(anchors.length, 12);
      for (let i = 0; i < aLimit; i++) {
        const url = (anchors[i] as HTMLAnchorElement).href;
        if (url && (url.startsWith('http://') || url.startsWith('https://')) && !isSameSite(location.href, url)) {
          return true;
        }
      }
      // Pre-mounted hidden widget wrappers (`opacity: 0`, e.g. Google reCAPTCHA bframe container or Turnstile/3DS modal
      // waiting for `iframe.onload` before transitioning to `opacity: 1`) must NOT be disabled while at `opacity === 0`!
      if (opacity >= 0.002) {
        const iframes = el.querySelectorAll('iframe[src]');
        const fLimit = Math.min(iframes.length, 8);
        for (let i = 0; i < fLimit; i++) {
          const f = iframes[i] as HTMLIFrameElement;
          const url = f.src;
          if (url && (url.startsWith('http://') || url.startsWith('https://')) && !isSameSite(location.href, url)) {
            const fr = f.getBoundingClientRect();
            if (fr.width >= 120 && fr.height >= 80 && fr.bottom > 0 && fr.right > 0) {
              return true;
            }
          }
        }
      }
      return false;
    }

    function computeVisibleViewportRatio(rect: DOMRect, vw: number, vh: number): number {
      const visLeft = Math.max(0, rect.left);
      const visTop = Math.max(0, rect.top);
      const visRight = Math.min(vw, rect.right);
      const visBottom = Math.min(vh, rect.bottom);
      const visWidth = Math.max(0, visRight - visLeft);
      const visHeight = Math.max(0, visBottom - visTop);
      return (visWidth * visHeight) / (vw * vh);
    }

    const clickjackDisabledElements = new WeakSet<HTMLElement>();

    function scanSuspiciousOverlays(): void {
      if (
        document.visibilityState === 'hidden' ||
        !isEffectivelyEnabled() ||
        trustedSite ||
        allowOnceThisTab ||
        !settings.modules.overlayHijack ||
        !document.body
      ) {
        return;
      }

      const vw = Math.max(window.innerWidth, 1);
      const vh = Math.max(window.innerHeight, 1);
      // Compact embedded widget subframes (e.g. 304x78 verification / payment / embed boxes) own their small
      // internal frame box and cannot overlay the user's top-level webpage viewport.
      if (window !== window.top && (vw < 420 || vh < 280)) {
        return;
      }

      const candidates = collectOverlayCandidates(vw, vh);

      for (const el of candidates) {
        if (isBannerHostId(el.id)) continue;
        if (clickjackDisabledElements.has(el)) {
          // If a previously transparent container has since transitioned to visible UI (`opacity >= 0.5`), restore interaction!
          const curOpacity = parseFloat(window.getComputedStyle(el).opacity || '1');
          if (curOpacity >= 0.5) {
            clickjackDisabledElements.delete(el);
            neutralizedElements.delete(el);
            el.style.removeProperty('pointer-events');
          }
          continue;
        }
        if (neutralizedElements.has(el)) continue;
        if (el.tagName === 'MAIN' || el.tagName === 'ARTICLE') continue;
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        const isTopLayer = isTopLayerModalOrPopover(el);
        if (!isTopLayer && style.position !== 'fixed' && style.position !== 'absolute') continue;

        // Native CSS `#top-layer` elements (`<dialog>.showModal()`, `:popover-open`) render above z-index 2147483647
        // even when `getComputedStyle(el).zIndex === "auto"` (0)!
        const zIndex = isTopLayer ? 2147483647 : parseInt(style.zIndex, 10) || 0;
        if (zIndex < 100) continue;

        const rect = el.getBoundingClientRect();
        // Clamp to actual on-screen viewport intersection so off-screen pre-mounted widgets (e.g. reCAPTCHA `top: -10000px`)
        // have `areaRatio === 0` and are never falsely disabled!
        const areaRatio = computeVisibleViewportRatio(rect, vw, vh);
        if (!isTopLayer && areaRatio < 0.2) continue;
        if (isTopLayer && areaRatio < 0.05) continue;

        const opacity = parseFloat(style.opacity);

        if (
          opacity <= 0.08 &&
          areaRatio >= 0.3 &&
          style.pointerEvents !== 'none' &&
          !isMidFadeTransitionOrAnimation(style) &&
          hasCrossSiteClickjackTarget(el, opacity)
        ) {
          neutralizedElements.add(el);
          clickjackDisabledElements.add(el);
          el.style.setProperty('pointer-events', 'none', 'important');
          reportSignalToBackground({
            type: 'CLICKJACKING_OVERLAY',
            score: 50,
            severity: 'medium',
            title: pick(
              currentLocale,
              '已靜默移除透明點擊劫持覆蓋層',
              'Silently neutralized invisible clickjacking overlay'
            ),
            summary: pick(
              currentLocale,
              '網頁上方鋪設了透明點擊攔截層，已於背景自動停用。',
              'An invisible click-intercepting overlay stretched across the page was disabled in the background.'
            ),
            technicalDetail: `Silently neutralized invisible overlay <${el.tagName.toLowerCase()}> z=${zIndex} opacity=${opacity}`,
            timestamp: Date.now(),
            actionTaken: 'blocked',
            silentUi: true
          });
          continue;
        }

        const { text, hasDownloadAction } = extractElementAndShadowText(el);
        if (text.length < 15) continue;
        // Exempt user-generated social post modals, forum discussions, code drawers, and long-form articles
        // (e.g. Threads / Reddit / Dcard / GitHub / cybersecurity blog modals discussing ClickFix or malware!)
        if (
          text.length > 2200 ||
          el.querySelector('article, blockquote') !== null ||
          el.querySelectorAll('time').length >= 2
        ) {
          continue;
        }

        const hasCopyAction = /copy|複製|win\s*\+\s*r|ctrl\s*\+\s*v/i.test(text);

        const res = analyzeOverlay(
          {
            text,
            coversViewportRatio: areaRatio,
            zIndex,
            hasDownloadAction,
            hasCopyAction,
            isFullscreen: Boolean(document.fullscreenElement),
            tabHasFingerprintSignal
          },
          currentLocale
        );

        if (res.shouldBlock) {
          neutralizedElements.add(el);
          // If the deceptive overlay used `<dialog>.showModal()` or `showPopover()`, close/hide it so its
          // `#top-layer` `::backdrop` pseudo-element stops trapping pointer/keyboard input on the underlying page!
          try {
            if (typeof HTMLDialogElement !== 'undefined' && el instanceof HTMLDialogElement && el.open) {
              el.close();
            }
            const popEl = el as HTMLElement & { hidePopover?: () => void };
            if (typeof popEl.hidePopover === 'function' && el.hasAttribute('popover') && el.matches?.(':popover-open')) {
              popEl.hidePopover();
            }
          } catch {
            // Ignore
          }
          el.style.setProperty('pointer-events', 'none', 'important');
          el.style.setProperty('opacity', '0.25', 'important');
          el.style.setProperty('filter', 'grayscale(100%)', 'important');

          const signalType =
            res.category === 'fake_media_codec' || res.category === 'system_scareware'
              ? 'FAKE_CODEC_OR_SCAREWARE'
              : 'SUSPICIOUS_OVERLAY';

          reportSignalToBackground({
            type: signalType,
            score: res.score,
            severity: 'high',
            title: res.title,
            summary: res.reasons.join(currentLocale === 'en' ? '; ' : '；'),
            technicalDetail: `Category: ${res.category} | Score: ${res.score} | Area: ${Math.round(areaRatio * 100)}%`,
            timestamp: Date.now(),
            actionTaken: 'blocked'
          });
        }
      }
    }

    let idleHandle: number | null = null;
    const winIdle = window as Window & {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
      cancelIdleCallback?: (id: number) => void;
    };

    function scheduleScan(): void {
      if (scanTimer !== null) window.clearTimeout(scanTimer);
      if (idleHandle !== null && typeof winIdle.cancelIdleCallback === 'function') {
        winIdle.cancelIdleCallback(idleHandle);
        idleHandle = null;
      }
      scanTimer = window.setTimeout(() => {
        scanTimer = null;
        if (typeof winIdle.requestIdleCallback === 'function') {
          idleHandle = winIdle.requestIdleCallback(
            () => {
              idleHandle = null;
              scanSuspiciousOverlays();
            },
            { timeout: 600 }
          );
        } else {
          scanSuspiciousOverlays();
        }
      }, 280);
    }

    const observedModalContainers = new WeakSet<HTMLElement>();
    const modalAttrObserver = new MutationObserver(scheduleScan);

    function observeShallowModalAttributes(): void {
      if (!document.body) return;
      const shallow = document.querySelectorAll<HTMLElement>(
        'body > div, body > section, body > aside, dialog, [popover], [role="dialog"], [aria-modal="true"]'
      );
      const limit = Math.min(shallow.length, 28);
      for (let i = 0; i < limit; i++) {
        const el = shallow[i];
        if (!observedModalContainers.has(el) && !isBannerHostId(el.id)) {
          observedModalContainers.add(el);
          modalAttrObserver.observe(el, {
            attributes: true,
            attributeFilter: ['style', 'class', 'hidden', 'open']
          });
        }
      }
    }

    const attachShallowObserver = (): void => {
      observeShallowModalAttributes();
      scheduleScan();
      window.setTimeout(scanSuspiciousOverlays, 1500);
      if (document.body) {
        const NON_OVERLAY_ADDED_TAGS = new Set(['SCRIPT', 'STYLE', 'LINK', 'META', 'NOSCRIPT', 'TEMPLATE']);
        const mo = new MutationObserver((records) => {
          let hasVisualElementAdded = false;
          for (let i = 0; i < records.length && !hasVisualElementAdded; i++) {
            const added = records[i].addedNodes;
            for (let j = 0; j < added.length; j++) {
              const n = added[j];
              if (
                n instanceof HTMLElement &&
                !NON_OVERLAY_ADDED_TAGS.has(n.tagName) &&
                !isBannerHostId(n.id)
              ) {
                hasVisualElementAdded = true;
                break;
              }
            }
          }
          if (hasVisualElementAdded) {
            observeShallowModalAttributes();
            scheduleScan();
          }
        });
        mo.observe(document.body, { childList: true });
      }
      document.addEventListener('toggle', () => scheduleScan(), { capture: true, passive: true });
      document.addEventListener(
        'pointerdown',
        () => {
          const now = Date.now();
          if (now - lastInteractionScanAt > 2500) {
            lastInteractionScanAt = now;
            // Defer via debounced idle scan so CSS fade-in transitions finish before inspection and INP stays ~0ms!
            scheduleScan();
          }
        },
        { capture: true, passive: true }
      );
    };

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', attachShallowObserver);
    } else {
      attachShallowObserver();
    }
  }
})();
