import {
  DEFAULT_SETTINGS,
  isProtectionActive,
  LEGACY_SETTINGS_STORAGE_KEY,
  MAX_EVENT_LOG_ENTRIES,
  SETTINGS_STORAGE_KEY
} from '../shared/constants';
import { getRegistrableDomain, isDomainInList } from '../shared/domain';
import { redactSensitiveText, validateAndSanitizeSignal } from '../shared/sanitize';
import type {
  BasaltSettings,
  DailyStats,
  LanguagePreference,
  ProtectionModuleKey,
  RiskSignal,
  SecurityEventLogEntry
} from '../shared/types';
import {
  cancelPausedDownload,
  getPendingDownloadWarning,
  registerDownloadGate,
  resumePausedDownload
} from './download-gate';
import {
  getTabRiskState,
  isTabAllowedOnce,
  recordTabSignal,
  removeTabRiskState,
  resetTabRiskState,
  setTabAllowedOnce,
  updateTabBadge
} from './tab-risk-store';

// Stored strictly in volatile RAM (`chrome.storage.session`) — automatically wiped when Chrome closes!
const SESSION_LOGS_KEY = 'basalt_session_logs';
const SESSION_STATS_KEY = 'basalt_session_stats';

const VALID_MODULE_KEYS: readonly ProtectionModuleKey[] = [
  'overlayHijack',
  'clipboardGuard',
  'downloadGate',
  'skimmerGuard',
  'tokenExfilWarn',
  'runtimeIsolation'
];

const tabRateWindows = new Map<number, { start: number; count: number }>();
const MAX_SIGNALS_PER_5S = 30;

function checkTabRateLimit(tabId: number): boolean {
  const now = Date.now();
  const win = tabRateWindows.get(tabId);
  if (!win || now - win.start > 5000) {
    tabRateWindows.set(tabId, { start: now, count: 1 });
    return true;
  }
  if (win.count >= MAX_SIGNALS_PER_5S) return false;
  win.count++;
  return true;
}

function isPrivilegedUiSender(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id) return false;
  const uiPrefix = chrome.runtime.getURL('ui/');
  return Boolean(sender.url && sender.url.startsWith(uiPrefix));
}

function todayKey(): string {
  return new Date().toISOString().slice(0, 10);
}

const VALID_LANGUAGES: readonly LanguagePreference[] = ['auto', 'zh_TW', 'en'];

function normalizeLanguage(val: unknown): LanguagePreference {
  return typeof val === 'string' && (VALID_LANGUAGES as readonly string[]).includes(val)
    ? (val as LanguagePreference)
    : 'auto';
}

let autoResumeTimer: ReturnType<typeof setTimeout> | null = null;

async function getSettings(): Promise<BasaltSettings> {
  const res = await chrome.storage.local.get([SETTINGS_STORAGE_KEY, LEGACY_SETTINGS_STORAGE_KEY]);
  const stored = (res[SETTINGS_STORAGE_KEY] || res[LEGACY_SETTINGS_STORAGE_KEY]) as
    | Partial<BasaltSettings>
    | undefined;
  const migratedFromLegacy = !res[SETTINGS_STORAGE_KEY] && Boolean(res[LEGACY_SETTINGS_STORAGE_KEY]);

  const rawPausedUntil =
    typeof stored?.pausedUntil === 'number' && Number.isFinite(stored.pausedUntil) ? stored.pausedUntil : 0;
  const pausedUntil = rawPausedUntil > Date.now() ? rawPausedUntil : 0;

  const settings: BasaltSettings = {
    ...DEFAULT_SETTINGS,
    enabled: typeof stored?.enabled === 'boolean' ? stored.enabled : DEFAULT_SETTINGS.enabled,
    pausedUntil,
    onboardingDismissed:
      typeof stored?.onboardingDismissed === 'boolean'
        ? stored.onboardingDismissed
        : DEFAULT_SETTINGS.onboardingDismissed,
    language: normalizeLanguage(stored?.language),
    modules: {
      ...DEFAULT_SETTINGS.modules,
      ...(stored?.modules || {})
    },
    allowlist: Array.isArray(stored?.allowlist) ? stored.allowlist.slice(0, 500) : []
  };

  if (migratedFromLegacy || (rawPausedUntil > 0 && pausedUntil === 0)) {
    await chrome.storage.local.set({ [SETTINGS_STORAGE_KEY]: settings });
    if (migratedFromLegacy) {
      await chrome.storage.local.remove([LEGACY_SETTINGS_STORAGE_KEY]);
    }
  }
  return settings;
}

function sanitizeSettingsPatch(prev: BasaltSettings, patch: unknown): BasaltSettings {
  if (!patch || typeof patch !== 'object') return prev;
  const p = patch as Record<string, unknown>;
  const nextModules = { ...prev.modules };
  if (p.modules && typeof p.modules === 'object') {
    const pm = p.modules as Record<string, unknown>;
    for (const k of VALID_MODULE_KEYS) {
      if (typeof pm[k] === 'boolean') {
        nextModules[k] = pm[k] as boolean;
      }
    }
  }
  let nextPausedUntil = prev.pausedUntil || 0;
  if (typeof p.pausedUntil === 'number' && Number.isFinite(p.pausedUntil)) {
    nextPausedUntil = p.pausedUntil > Date.now() ? Math.round(p.pausedUntil) : 0;
  } else if (typeof p.enabled === 'boolean') {
    nextPausedUntil = 0;
  }

  return {
    enabled: typeof p.enabled === 'boolean' ? p.enabled : prev.enabled,
    pausedUntil: nextPausedUntil,
    onboardingDismissed:
      typeof p.onboardingDismissed === 'boolean' ? p.onboardingDismissed : Boolean(prev.onboardingDismissed),
    language: p.language !== undefined ? normalizeLanguage(p.language) : prev.language,
    modules: nextModules,
    allowlist: prev.allowlist
  };
}

function sanitizeImportedSettings(raw: unknown): BasaltSettings | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  if (!obj.modules && !Array.isArray(obj.allowlist) && typeof obj.enabled !== 'boolean') {
    return null;
  }
  const base = sanitizeSettingsPatch(DEFAULT_SETTINGS, obj);
  const cleanAllowlist: string[] = [];
  if (Array.isArray(obj.allowlist)) {
    for (const item of obj.allowlist) {
      const dom = getRegistrableDomain(String(item || ''));
      if (dom && dom.length <= 128 && !cleanAllowlist.includes(dom)) {
        cleanAllowlist.push(dom);
        if (cleanAllowlist.length >= 500) break;
      }
    }
  }
  return { ...base, pausedUntil: 0, onboardingDismissed: true, allowlist: cleanAllowlist };
}

async function refreshSingleTabBadge(tabId: number, url: string, settings: BasaltSettings): Promise<void> {
  const globallyPaused = !isProtectionActive(settings);
  const trusted = Boolean(url && isDomainInList(url, settings.allowlist));
  const allowedOnce = await isTabAllowedOnce(tabId);
  const state = await getTabRiskState(tabId, getRegistrableDomain(url));
  await updateTabBadge(tabId, state, trusted, globallyPaused, allowedOnce);
}

async function refreshAllOpenTabBadges(settings: BasaltSettings): Promise<void> {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (tab.id === undefined) continue;
      await refreshSingleTabBadge(tab.id, tab.url || '', settings);
    }
  } catch {
    // Ignore
  }
}

function scheduleAutoResumeTimer(pausedUntil = 0): void {
  if (autoResumeTimer !== null) {
    clearTimeout(autoResumeTimer);
    autoResumeTimer = null;
  }
  const remaining = pausedUntil - Date.now();
  if (remaining > 0 && remaining <= 3_600_000) {
    autoResumeTimer = setTimeout(() => {
      autoResumeTimer = null;
      void (async () => {
        const settings = await getSettings();
        await refreshAllOpenTabBadges(settings);
      })();
    }, remaining + 200);
  }
}

async function saveSettings(next: BasaltSettings): Promise<BasaltSettings> {
  await chrome.storage.local.set({ [SETTINGS_STORAGE_KEY]: next });
  scheduleAutoResumeTimer(next.pausedUntil || 0);
  await refreshAllOpenTabBadges(next);
  return next;
}

async function getDailyStats(): Promise<DailyStats> {
  const today = todayKey();
  const res = await chrome.storage.session.get([SESSION_STATS_KEY]);
  const stats = res[SESSION_STATS_KEY] as DailyStats | undefined;
  if (stats && stats.date === today) return stats;
  return { date: today, blockedThreats: 0, pausedDownloads: 0, warningsShown: 0 };
}

// Serialize read-modify-write updates to `chrome.storage.session` so concurrent burst interceptions never drop entries
let sessionWriteChain: Promise<void> = Promise.resolve();

function enqueueSessionWrite(task: () => Promise<void>): Promise<void> {
  const next = sessionWriteChain.then(task, task);
  sessionWriteChain = next.catch(() => {
    // Keep queue alive even if an individual storage call fails
  });
  return next;
}

async function incrementStats(action: RiskSignal['actionTaken']): Promise<void> {
  await enqueueSessionWrite(async () => {
    const stats = await getDailyStats();
    if (action === 'blocked') stats.blockedThreats++;
    else if (action === 'paused') stats.pausedDownloads++;
    else if (action === 'warned') stats.warningsShown++;
    await chrome.storage.session.set({ [SESSION_STATS_KEY]: stats });
  });
}

async function appendEventLog(entry: Omit<SecurityEventLogEntry, 'id'>): Promise<void> {
  await enqueueSessionWrite(async () => {
    const res = await chrome.storage.session.get([SESSION_LOGS_KEY]);
    const logs = (res[SESSION_LOGS_KEY] as SecurityEventLogEntry[] | undefined) || [];
    const full: SecurityEventLogEntry = {
      ...entry,
      domain: redactSensitiveText(entry.domain, 120),
      title: redactSensitiveText(entry.title, 120),
      summary: redactSensitiveText(entry.summary, 300),
      technicalDetail: entry.technicalDetail ? redactSensitiveText(entry.technicalDetail, 280) : undefined,
      id: `${entry.timestamp}-${Math.random().toString(36).slice(2, 8)}`
    };
    logs.unshift(full);
    if (logs.length > MAX_EVENT_LOG_ENTRIES) {
      logs.length = MAX_EVENT_LOG_ENTRIES;
    }
    await chrome.storage.session.set({ [SESSION_LOGS_KEY]: logs });
  });
}

// Purge any legacy disk keys from earlier versions so zero domain logs ever remain on disk
async function purgeLegacyDiskLogs(): Promise<void> {
  try {
    await chrome.storage.local.remove([
      'bluegate_event_logs',
      'bluegate_daily_stats',
      'bluegate_rules_meta',
      'basalt_event_logs',
      'basalt_daily_stats'
    ]);
  } catch {
    // Ignore
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  await purgeLegacyDiskLogs();
  const settings = await getSettings();
  await saveSettings(settings);
});

chrome.runtime.onStartup.addListener(async () => {
  await purgeLegacyDiskLogs();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabRateWindows.delete(tabId);
  void removeTabRiskState(tabId);
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  void (async () => {
    try {
      const tab = await chrome.tabs.get(tabId);
      const settings = await getSettings();
      await refreshSingleTabBadge(tabId, tab.url || '', settings);
    } catch {
      // Ignore
    }
  })();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'loading' && changeInfo.url) {
    const nextUrl = changeInfo.url;
    void (async () => {
      await resetTabRiskState(tabId, nextUrl);
      const settings = await getSettings();
      await refreshSingleTabBadge(tabId, nextUrl, settings);
    })();
  } else if (changeInfo.status === 'complete' && tab.url) {
    void (async () => {
      const settings = await getSettings();
      await refreshSingleTabBadge(tabId, tab.url || '', settings);
    })();
  }
});

registerDownloadGate({
  getSettings,
  appendLogAndStats: async ({ domain, title, summary, technicalDetail }) => {
    await incrementStats('paused');
    await appendEventLog({
      timestamp: Date.now(),
      domain,
      type: 'RISKY_DOWNLOAD',
      severity: 'high',
      actionTaken: 'paused',
      title,
      summary,
      technicalDetail
    });
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  void (async () => {
    try {
      if (sender.id !== chrome.runtime.id) {
        sendResponse({ ok: false, error: 'Unauthorized sender' });
        return;
      }

      const fromPrivilegedUi = isPrivilegedUiSender(sender);

      switch (msg?.type) {
        case 'BG_GET_TAB_EFFECTIVE_STATE': {
          const tabId = sender.tab?.id;
          const tabAllowedOnce = tabId !== undefined ? await isTabAllowedOnce(tabId) : false;
          sendResponse({ ok: true, tabAllowedOnce });
          return;
        }

        case 'BG_AUTO_RESUME_CHECK': {
          // MV3 Service Worker survival sync: clear expired temporary pause & refresh toolbar badges without extra permissions
          const settings = await getSettings();
          if (isProtectionActive(settings)) {
            await refreshAllOpenTabBadges(settings);
          }
          sendResponse({ ok: true, active: isProtectionActive(settings) });
          return;
        }

        case 'BG_SET_TAB_ALLOW_ONCE': {
          let targetTabId: number | undefined;
          let targetUrl = '';
          const allowed = Boolean(msg.allowed);

          if (fromPrivilegedUi) {
            if (typeof msg.tabId === 'number') {
              const reqTabId: number = msg.tabId;
              targetTabId = reqTabId;
              try {
                const t = await chrome.tabs.get(reqTabId);
                targetUrl = t?.url || '';
              } catch {
                // Ignore
              }
            } else {
              const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
              targetTabId = activeTab?.id;
              targetUrl = activeTab?.url || '';
            }
          } else if (sender.frameId === 0 && sender.tab?.id !== undefined) {
            targetTabId = sender.tab.id;
            targetUrl = sender.tab.url || '';
          } else {
            sendResponse({ ok: false, error: 'Forbidden' });
            return;
          }

          if (targetTabId === undefined) {
            sendResponse({ ok: false });
            return;
          }

          await setTabAllowedOnce(targetTabId, allowed);
          const settings = await getSettings();
          await refreshSingleTabBadge(targetTabId, targetUrl, settings);
          try {
            await chrome.tabs.sendMessage(targetTabId, {
              type: 'BG_TAB_ALLOW_ONCE_CHANGED',
              allowed
            });
          } catch {
            // Content script may not be attached on non-web tabs
          }
          sendResponse({ ok: true, tabAllowedOnce: allowed });
          return;
        }

        case 'BG_REPORT_SIGNAL': {
          const tabId = sender.tab?.id;
          if (tabId !== undefined && (await isTabAllowedOnce(tabId))) {
            sendResponse({ ok: true });
            return;
          }
          if (tabId !== undefined && !checkTabRateLimit(tabId)) {
            sendResponse({ ok: false, error: 'Rate limit exceeded' });
            return;
          }
          const validated = validateAndSanitizeSignal(msg.signal);
          if (!validated) {
            sendResponse({ ok: false, error: 'Invalid signal payload' });
            return;
          }
          const authoritativeUrl = sender.tab?.url || sender.url || '';
          const domain = getRegistrableDomain(authoritativeUrl) || 'unknown';
          const isIncognito = Boolean(sender.tab?.incognito);

          if (tabId !== undefined) {
            await recordTabSignal(tabId, domain, validated);
          }
          if (!isIncognito && validated.actionTaken !== 'recorded') {
            await incrementStats(validated.actionTaken);
            await appendEventLog({
              timestamp: validated.timestamp,
              domain,
              type: validated.type,
              severity: validated.severity,
              actionTaken: validated.actionTaken,
              title: validated.title,
              summary: validated.summary,
              technicalDetail: validated.technicalDetail
            });
          }
          sendResponse({ ok: true });
          return;
        }

        case 'BG_TRUST_DOMAIN': {
          let rawTarget = '';
          if (fromPrivilegedUi) {
            rawTarget = String(msg.domain || '');
          } else if (sender.frameId === 0 && sender.tab?.url && !sender.tab.incognito) {
            rawTarget = sender.tab.url;
          } else {
            sendResponse({ ok: false, error: 'Forbidden' });
            return;
          }

          const domain = getRegistrableDomain(rawTarget);
          if (!domain || domain.length > 128) {
            sendResponse({ ok: false });
            return;
          }
          const settings = await getSettings();
          if (!settings.allowlist.includes(domain) && settings.allowlist.length < 500) {
            settings.allowlist = [...settings.allowlist, domain];
            await saveSettings(settings);
          }
          if (sender.tab?.id !== undefined) {
            await refreshSingleTabBadge(sender.tab.id, sender.tab.url || '', settings);
          }
          sendResponse({ ok: true, allowlist: settings.allowlist });
          return;
        }

        case 'BG_GET_POPUP_STATE':
        case 'BG_UNTRUST_DOMAIN':
        case 'BG_GET_SETTINGS':
        case 'BG_UPDATE_SETTINGS':
        case 'BG_IMPORT_SETTINGS':
        case 'BG_RESET_SETTINGS':
        case 'BG_STORAGE_AUDIT':
        case 'BG_GET_LOGS':
        case 'BG_CLEAR_LOGS':
        case 'BG_GET_DOWNLOAD_WARNING':
        case 'BG_DOWNLOAD_CANCEL':
        case 'BG_DOWNLOAD_RESUME': {
          if (!fromPrivilegedUi) {
            sendResponse({ ok: false, error: 'Forbidden: privileged UI required' });
            return;
          }
          break;
        }

        default:
          sendResponse({ ok: false, error: 'Unknown message type' });
          return;
      }

      switch (msg.type) {
        case 'BG_GET_POPUP_STATE': {
          const settings = await getSettings();
          const stats = await getDailyStats();
          const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
          const tabId = activeTab?.id;
          const url = activeTab?.url || '';
          const domain = getRegistrableDomain(url);
          const trusted = Boolean(domain && isDomainInList(domain, settings.allowlist));
          const tabAllowedOnce = tabId !== undefined ? await isTabAllowedOnce(tabId) : false;
          const tabState = tabId !== undefined ? await getTabRiskState(tabId, domain) : null;
          sendResponse({ ok: true, settings, stats, tabId, domain, trusted, tabAllowedOnce, tabState });
          return;
        }

        case 'BG_UNTRUST_DOMAIN': {
          const domain = getRegistrableDomain(String(msg.domain || ''));
          const settings = await getSettings();
          settings.allowlist = settings.allowlist.filter((d) => d !== domain);
          await saveSettings(settings);
          sendResponse({ ok: true, allowlist: settings.allowlist });
          return;
        }

        case 'BG_GET_SETTINGS': {
          const settings = await getSettings();
          sendResponse({ ok: true, settings });
          return;
        }

        case 'BG_UPDATE_SETTINGS': {
          const prev = await getSettings();
          const merged = sanitizeSettingsPatch(prev, msg.settings);
          const saved = await saveSettings(merged);
          sendResponse({ ok: true, settings: saved });
          return;
        }

        case 'BG_IMPORT_SETTINGS': {
          const clean = sanitizeImportedSettings(msg.settings);
          if (!clean) {
            sendResponse({ ok: false, error: 'Invalid settings format' });
            return;
          }
          const saved = await saveSettings(clean);
          sendResponse({ ok: true, settings: saved });
          return;
        }

        case 'BG_RESET_SETTINGS': {
          const saved = await saveSettings({
            ...DEFAULT_SETTINGS,
            modules: { ...DEFAULT_SETTINGS.modules },
            allowlist: []
          });
          sendResponse({ ok: true, settings: saved });
          return;
        }

        case 'BG_STORAGE_AUDIT': {
          let sessionStorageOk = false;
          let zeroDiskHistoryOk = false;
          try {
            const probeKey = '__basalt_selfcheck_probe__';
            await chrome.storage.session.set({ [probeKey]: 1 });
            const check = await chrome.storage.session.get([probeKey]);
            sessionStorageOk = check[probeKey] === 1;
            await chrome.storage.session.remove([probeKey]);

            const localAll = await chrome.storage.local.get(null);
            const localKeys = Object.keys(localAll);
            // Only settings keys are permitted on disk — zero browsing log/history keys!
            zeroDiskHistoryOk = localKeys.every(
              (k) => k === SETTINGS_STORAGE_KEY || k === LEGACY_SETTINGS_STORAGE_KEY
            );
          } catch {
            sessionStorageOk = false;
            zeroDiskHistoryOk = false;
          }
          sendResponse({ ok: true, sessionStorageOk, zeroDiskHistoryOk });
          return;
        }

        case 'BG_GET_LOGS': {
          const res = await chrome.storage.session.get([SESSION_LOGS_KEY]);
          sendResponse({ ok: true, logs: (res[SESSION_LOGS_KEY] as SecurityEventLogEntry[]) || [] });
          return;
        }

        case 'BG_CLEAR_LOGS': {
          await enqueueSessionWrite(async () => {
            await chrome.storage.session.set({ [SESSION_LOGS_KEY]: [] });
          });
          sendResponse({ ok: true });
          return;
        }

        case 'BG_GET_DOWNLOAD_WARNING': {
          const id = Number(msg.downloadId);
          const warning = Number.isFinite(id) ? await getPendingDownloadWarning(id) : null;
          sendResponse({ ok: true, warning });
          return;
        }

        case 'BG_DOWNLOAD_CANCEL': {
          const id = Number(msg.downloadId);
          if (Number.isFinite(id)) {
            await cancelPausedDownload(id);
          }
          sendResponse({ ok: true });
          return;
        }

        case 'BG_DOWNLOAD_RESUME': {
          const id = Number(msg.downloadId);
          if (Number.isFinite(id)) {
            await resumePausedDownload(id);
          }
          sendResponse({ ok: true });
          return;
        }
      }
    } catch (err) {
      sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  })();

  return true;
});
