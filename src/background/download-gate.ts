import { evaluateDownloadRisk } from '../detection/download-risk';
import { isProtectionActive } from '../shared/constants';
import { getRegistrableDomain, isDomainInList, isSameSite } from '../shared/domain';
import { pick, resolveLocale } from '../shared/i18n';
import { redactSensitiveText } from '../shared/sanitize';
import type { BasaltSettings, PendingDownloadWarning, TabRiskState } from '../shared/types';
import { getTabRiskState, isTabAllowedOnce, recordTabSignal } from './tab-risk-store';

function computePriorBehavioralRiskScore(tabState: TabRiskState | null): number {
  if (!tabState || !Array.isArray(tabState.signals) || tabState.signals.length === 0) return 0;
  const maxByType = new Map<string, number>();
  for (const s of tabState.signals) {
    if (
      s.type === 'BLOB_OR_SCRIPT_DOWNLOAD' ||
      s.type === 'RISKY_DOWNLOAD' ||
      s.type === 'TOKEN_EXFIL' ||
      s.actionTaken === 'warned'
    ) {
      continue;
    }
    const prev = maxByType.get(s.type) ?? 0;
    if (s.score > prev) maxByType.set(s.type, s.score);
  }
  if (maxByType.size === 0) return 0;
  // Passive hardware fingerprinting alone (e.g. anti-bot SDKs or WebGL GPU detection on software download pages)
  // must not inflate download risk unless paired with at least one other behavioral risk signal!
  if (maxByType.size === 1 && maxByType.has('FINGERPRINT_BURST')) return 0;
  let total = 0;
  for (const val of maxByType.values()) total += val;
  if (maxByType.size >= 2) total += 10 * (maxByType.size - 1);
  return Math.min(100, total);
}

/**
 * Chrome Startup History Replay Filter:
 * On every browser startup / update restart, Chromium rehydrates its `chrome://downloads` SQLite history
 * and re-emits `chrome.downloads.onCreated` for past downloads.
 * Rejects completed, interrupted, already-paused, or historical (`startTime` > 60s old) items so restarting
 * Chrome NEVER pops up warning tabs for previously downloaded files.
 */
export function isFreshActiveDownloadItem(
  item: Pick<chrome.downloads.DownloadItem, 'state' | 'paused' | 'endTime' | 'startTime'>,
  nowMs = Date.now()
): boolean {
  if (item.state && item.state !== 'in_progress') return false;
  if (item.endTime || item.paused) return false;
  if (item.startTime) {
    const startedAt = Date.parse(item.startTime);
    if (Number.isFinite(startedAt) && nowMs - startedAt > 60_000) {
      return false;
    }
  }
  return true;
}

const PENDING_PREFIX = 'dl_warn_';
const MAX_PENDING_WARNINGS = 50;
const PENDING_WARNING_TTL_MS = 24 * 60 * 60 * 1000;

function pendingKey(downloadId: number): string {
  return `${PENDING_PREFIX}${downloadId}`;
}

export async function getPendingDownloadWarning(downloadId: number): Promise<PendingDownloadWarning | null> {
  const res = await chrome.storage.session.get([pendingKey(downloadId)]);
  return (res[pendingKey(downloadId)] as PendingDownloadWarning | undefined) ?? null;
}

async function pruneStalePendingWarnings(): Promise<void> {
  try {
    const all = await chrome.storage.session.get(null);
    const now = Date.now();
    const entries: Array<{ key: string; createdAt: number }> = [];
    for (const [key, val] of Object.entries(all)) {
      if (!key.startsWith(PENDING_PREFIX) || !val || typeof val !== 'object') continue;
      const createdAt = Number((val as PendingDownloadWarning).createdAt) || 0;
      entries.push({ key, createdAt });
    }
    const keysToRemove: string[] = [];
    const fresh: Array<{ key: string; createdAt: number }> = [];
    for (const e of entries) {
      if (now - e.createdAt > PENDING_WARNING_TTL_MS) {
        keysToRemove.push(e.key);
      } else {
        fresh.push(e);
      }
    }
    if (fresh.length > MAX_PENDING_WARNINGS) {
      fresh.sort((a, b) => b.createdAt - a.createdAt);
      for (let i = MAX_PENDING_WARNINGS; i < fresh.length; i++) {
        keysToRemove.push(fresh[i].key);
      }
    }
    if (keysToRemove.length > 0) {
      await chrome.storage.session.remove(keysToRemove);
    }
  } catch {
    // Ignore
  }
}

export async function savePendingDownloadWarning(warning: PendingDownloadWarning): Promise<void> {
  await chrome.storage.session.set({ [pendingKey(warning.downloadId)]: warning });
  void pruneStalePendingWarnings();
}

export interface DownloadGateHooks {
  getSettings: () => Promise<BasaltSettings>;
  appendLogAndStats: (entry: {
    domain: string;
    title: string;
    summary: string;
    technicalDetail: string;
  }) => Promise<void>;
}

/**
 * Hardened Origin-Tab Attribution:
 * Prioritizes `item.referrer` first to prevent delayed-download tab-switch spoofing
 * (where an attacker waits for the user to switch to a trusted tab before triggering a download).
 */
async function resolveOriginTab(referrer?: string): Promise<{
  tabId: number | null;
  pageUrl: string;
  authoritativeReferrer: boolean;
}> {
  if (referrer && (referrer.startsWith('http://') || referrer.startsWith('https://'))) {
    try {
      const allTabs = await chrome.tabs.query({});
      const exactMatch = allTabs.find((t) => t.url === referrer);
      if (exactMatch && exactMatch.id !== undefined) {
        return { tabId: exactMatch.id, pageUrl: referrer, authoritativeReferrer: true };
      }
      const sameSiteMatch = allTabs.find((t) => t.url && isSameSite(t.url, referrer));
      if (sameSiteMatch && sameSiteMatch.id !== undefined) {
        return { tabId: sameSiteMatch.id, pageUrl: referrer, authoritativeReferrer: true };
      }
    } catch {
      // Ignore
    }
    return { tabId: null, pageUrl: referrer, authoritativeReferrer: true };
  }

  try {
    const activeTabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    const active = activeTabs[0];
    if (active && active.id !== undefined && active.url && !active.url.startsWith('chrome-extension://')) {
      return { tabId: active.id, pageUrl: active.url, authoritativeReferrer: false };
    }
  } catch {
    // Ignore
  }
  return { tabId: null, pageUrl: '', authoritativeReferrer: false };
}

export function registerDownloadGate(hooks: DownloadGateHooks): void {
  const inspectedIds = new Set<number>();
  const inFlightIds = new Set<number>();

  async function inspectDownload(item: chrome.downloads.DownloadItem, resolvedFilename?: string): Promise<void> {
    if (inspectedIds.has(item.id) || inFlightIds.has(item.id)) return;
    if (!isFreshActiveDownloadItem(item)) return;

    inFlightIds.add(item.id);
    try {
      const existingWarning = await getPendingDownloadWarning(item.id);
      if (existingWarning) {
        inspectedIds.add(item.id);
        return;
      }

      const settings = await hooks.getSettings();
      if (!isProtectionActive(settings) || !settings.modules.downloadGate) return;

      const downloadUrl = item.finalUrl || item.url || '';
      const blobEmbeddedOrigin = /^blob:https?:\/\//i.test(downloadUrl) ? downloadUrl.slice(5) : '';
      const { tabId, pageUrl, authoritativeReferrer } = await resolveOriginTab(item.referrer || blobEmbeddedOrigin);
      if (tabId !== null && authoritativeReferrer && (await isTabAllowedOnce(tabId))) {
        return;
      }

      const effectivePageUrl = pageUrl || item.referrer || blobEmbeddedOrigin || '';
      const pageDomain = getRegistrableDomain(effectivePageUrl);
      const downloadDomain = getRegistrableDomain(downloadUrl);

      // Security hardening: only grant pageDomain allowlist bypass when referrer is authoritative
      const downloadDomainTrusted = Boolean(downloadDomain && isDomainInList(downloadDomain, settings.allowlist));
      const pageDomainTrusted = Boolean(
        authoritativeReferrer && pageDomain && isDomainInList(pageDomain, settings.allowlist)
      );
      if (downloadDomainTrusted || pageDomainTrusted) {
        return;
      }

      const tabState = tabId !== null ? await getTabRiskState(tabId, pageDomain) : null;
      const recentBlobTrigger = Boolean(
        tabState?.recentBlobDownloadAt && Date.now() - tabState.recentBlobDownloadAt < 15_000
      );

      const locale = resolveLocale(settings.language);
      const filename = resolvedFilename || item.filename || downloadUrl.split('/').pop()?.split('?')[0] || 'unknown';
      const evalRes = evaluateDownloadRisk(
        {
          filename,
          downloadUrl,
          pageUrl: effectivePageUrl,
          mime: item.mime,
          tabRiskScore: computePriorBehavioralRiskScore(tabState),
          isBlobOrData: downloadUrl.startsWith('blob:') || downloadUrl.startsWith('data:'),
          recentBlobTrigger
        },
        locale
      );

      if (!evalRes.shouldPause) return;

      inspectedIds.add(item.id);
      if (inspectedIds.size > 300) {
        inspectedIds.clear();
      }

      try {
        await chrome.downloads.pause(item.id);
      } catch {
        // Tiny local file may have already completed; cancelPausedDownload will removeFile() from disk if user cancels!
      }

      const redactedDownloadUrl = redactSensitiveText(downloadUrl, 240);
      const redactedPageUrl = redactSensitiveText(effectivePageUrl, 240);

      const warning: PendingDownloadWarning = {
        downloadId: item.id,
        filename: redactSensitiveText(filename, 140),
        downloadUrl: redactedDownloadUrl,
        pageUrl: redactedPageUrl,
        pageDomain: pageDomain || 'unknown',
        downloadDomain: downloadDomain || (downloadUrl.startsWith('blob:') ? 'blob-url' : 'unknown'),
        riskScore: evalRes.score,
        reasons: evalRes.reasons,
        technicalDetails: evalRes.technicalDetails,
        createdAt: Date.now(),
        status: 'paused'
      };

      await savePendingDownloadWarning(warning);

      const pauseTitle = pick(
        locale,
        `已暫停高風險檔案下載：${warning.filename}`,
        `Paused high-risk download: ${warning.filename}`
      );

      if (tabId !== null) {
        await recordTabSignal(tabId, pageDomain, {
          type: 'RISKY_DOWNLOAD',
          score: evalRes.score,
          severity: 'high',
          title: pauseTitle,
          summary:
            evalRes.reasons[0] ||
            pick(
              locale,
              '偵測到高風險檔案下載，請確認來源安全後再決定是否保留。',
              'High-risk file download detected. Verify the source before keeping it.'
            ),
          technicalDetail: evalRes.technicalDetails.join(' | '),
          timestamp: Date.now(),
          actionTaken: 'paused'
        });
      }

      // Privacy protection: NEVER persist download domain or filename logs to disk when browsing in Incognito mode!
      if (!item.incognito) {
        await hooks.appendLogAndStats({
          domain: pageDomain || downloadDomain || 'unknown',
          title: pauseTitle,
          summary: evalRes.reasons.join(locale === 'en' ? '; ' : '；'),
          technicalDetail: evalRes.technicalDetails.join(' | ')
        });
      }

      const warnUrl = chrome.runtime.getURL(`ui/warning/warning.html?downloadId=${item.id}`);
      try {
        await chrome.tabs.create({ url: warnUrl, active: true });
      } catch {
        // Ignore
      }
    } finally {
      inFlightIds.delete(item.id);
    }
  }

  // Compatibility fix: immediately invoke suggest() so Chrome's filename pipeline and other download extensions never stall!
  chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
    try {
      if (typeof suggest === 'function') suggest();
    } catch {
      // Ignore
    }
    void inspectDownload(item, item.filename);
  });

  chrome.downloads.onCreated.addListener((item) => {
    if (item.url?.startsWith('blob:') || item.url?.startsWith('data:') || item.filename) {
      void inspectDownload(item, item.filename);
    }
  });

  // Sync status if user cancels or removes the file directly from Chrome's native downloads bar
  if (chrome.downloads.onChanged) {
    chrome.downloads.onChanged.addListener((delta) => {
      if (delta.state?.current === 'interrupted') {
        void (async () => {
          const existing = await getPendingDownloadWarning(delta.id);
          if (existing && existing.status === 'paused') {
            await savePendingDownloadWarning({ ...existing, status: 'cancelled' });
          }
        })();
      }
    });
  }
}

export async function cancelPausedDownload(downloadId: number): Promise<void> {
  const existing = await getPendingDownloadWarning(downloadId);
  try {
    await chrome.downloads.cancel(downloadId);
  } catch {
    // Already completed or cancelled
  }
  try {
    await chrome.downloads.removeFile(downloadId);
  } catch {
    // File not yet on disk or already deleted
  }
  try {
    await chrome.downloads.erase({ id: downloadId });
  } catch {
    // Ignore
  }
  if (existing) {
    await savePendingDownloadWarning({ ...existing, status: 'cancelled' });
  }
}

export async function resumePausedDownload(downloadId: number): Promise<void> {
  const existing = await getPendingDownloadWarning(downloadId);
  try {
    await chrome.downloads.resume(downloadId);
  } catch {
    // Ignore
  }
  if (existing) {
    await savePendingDownloadWarning({ ...existing, status: 'resumed' });
  }
}
