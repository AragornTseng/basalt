import { runOfflineEngineDiagnostics } from '../../detection/self-check';
import { LEGACY_SETTINGS_STORAGE_KEY, SETTINGS_STORAGE_KEY } from '../../shared/constants';
import { getRegistrableDomain } from '../../shared/domain';
import { getModuleDescriptions, getOptionsCopy, resolveLocale } from '../../shared/i18n';
import type {
  BasaltSettings,
  LanguagePreference,
  ResolvedLocale,
  SecurityEventLogEntry
} from '../../shared/types';

type LogFilterMode = 'all' | 'high' | 'silent';

const pageHeading = document.getElementById('page-heading') as HTMLHeadingElement;
const privacyTag = document.getElementById('privacy-tag') as HTMLSpanElement;
const langButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('#lang-segmented .lang-seg-btn'));
const filterButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('#filter-segmented .filter-seg-btn'));
const secModules = document.getElementById('sec-modules') as HTMLHeadingElement;
const secAllowlist = document.getElementById('sec-allowlist') as HTMLHeadingElement;
const secLogs = document.getElementById('sec-logs') as HTMLHeadingElement;
const secSelfCheck = document.getElementById('sec-selfcheck') as HTMLHeadingElement;
const selfCheckDesc = document.getElementById('selfcheck-desc') as HTMLParagraphElement;
const btnRunSelfCheck = document.getElementById('btn-run-selfcheck') as HTMLButtonElement;
const selfCheckSummary = document.getElementById('selfcheck-summary') as HTMLDivElement;
const selfCheckGrid = document.getElementById('selfcheck-grid') as HTMLDivElement;
const secBackup = document.getElementById('sec-backup') as HTMLHeadingElement;
const backupDesc = document.getElementById('backup-desc') as HTMLParagraphElement;
const modulesList = document.getElementById('modules-list') as HTMLDivElement;
const inputAllowDomain = document.getElementById('input-allow-domain') as HTMLInputElement;
const btnAddAllow = document.getElementById('btn-add-allow') as HTMLButtonElement;
const allowFeedback = document.getElementById('allow-feedback') as HTMLDivElement;
const allowlistChips = document.getElementById('allowlist-chips') as HTMLDivElement;
const inputLogSearch = document.getElementById('input-log-search') as HTMLInputElement;
const logsList = document.getElementById('logs-list') as HTMLDivElement;
const btnClearLogs = document.getElementById('btn-clear-logs') as HTMLButtonElement;
const btnExportJson = document.getElementById('btn-export-json') as HTMLButtonElement;
const btnImportJson = document.getElementById('btn-import-json') as HTMLButtonElement;
const btnResetDefaults = document.getElementById('btn-reset-defaults') as HTMLButtonElement;
const fileImportJson = document.getElementById('file-import-json') as HTMLInputElement;
const backupFeedback = document.getElementById('backup-feedback') as HTMLDivElement;
const footerVersion = document.getElementById('footer-version') as HTMLSpanElement;
const footerArch = document.getElementById('footer-arch') as HTMLSpanElement;

let settings: BasaltSettings;
let activeLocale: ResolvedLocale = resolveLocale('auto');
let cachedLogs: SecurityEventLogEntry[] = [];
let currentFilter: LogFilterMode = 'all';

function showFeedback(el: HTMLDivElement, msg: string, isError = false): void {
  el.textContent = msg;
  el.classList.toggle('error', isError);
  window.setTimeout(() => {
    if (el.textContent === msg) el.textContent = '';
  }, 4500);
}

function createSwitch(checked: boolean, ariaLabel: string, onChange: (val: boolean) => void): HTMLLabelElement {
  const label = document.createElement('label');
  label.className = 'switch';
  const chk = document.createElement('input');
  chk.type = 'checkbox';
  chk.checked = checked;
  chk.setAttribute('role', 'switch');
  chk.setAttribute('aria-label', ariaLabel);
  const slider = document.createElement('span');
  slider.className = 'slider';
  chk.addEventListener('change', () => onChange(chk.checked));
  label.append(chk, slider);
  return label;
}

function renderStaticChrome(): void {
  const copy = getOptionsCopy(activeLocale);
  document.documentElement.lang = copy.htmlLang;
  document.title = copy.docTitle;
  pageHeading.textContent = copy.heading;
  privacyTag.textContent = copy.privacyTag;
  secModules.textContent = copy.sectionModules;
  secAllowlist.textContent = copy.sectionAllowlist;
  inputAllowDomain.placeholder = copy.allowPlaceholder;
  btnAddAllow.textContent = copy.btnAdd;
  secLogs.textContent = copy.sectionLogs;
  btnClearLogs.textContent = copy.btnClearLogs;
  inputLogSearch.placeholder = copy.searchLogsPlaceholder;

  secSelfCheck.textContent = copy.sectionSelfCheck;
  selfCheckDesc.textContent = copy.selfCheckDesc;
  btnRunSelfCheck.textContent = copy.btnRunSelfCheck;

  secBackup.textContent = copy.sectionBackup;
  backupDesc.textContent = copy.backupDesc;
  btnExportJson.textContent = copy.btnExport;
  btnImportJson.textContent = copy.btnImport;
  btnResetDefaults.textContent = copy.btnReset;

  const ver = chrome.runtime.getManifest?.()?.version || '1.9.6';
  footerVersion.textContent = `Basalt v${ver} · ${copy.shortcutHint}`;
  footerArch.textContent = copy.footerArch;

  const pref = settings?.language || 'auto';
  for (const btn of langButtons) {
    const val = btn.dataset.lang as LanguagePreference;
    if (val === 'auto') btn.textContent = copy.langAuto;
    else if (val === 'zh_TW') btn.textContent = copy.langZh;
    else if (val === 'en') btn.textContent = copy.langEn;
    btn.classList.toggle('active', val === pref);
  }

  for (const btn of filterButtons) {
    const f = btn.dataset.filter as LogFilterMode;
    if (f === 'all') btn.textContent = copy.filterAll;
    else if (f === 'high') btn.textContent = copy.filterHigh;
    else if (f === 'silent') btn.textContent = copy.filterSilent;
    btn.classList.toggle('active', f === currentFilter);
  }
}

function renderModules(): void {
  modulesList.replaceChildren();
  const descriptions = getModuleDescriptions(activeLocale);
  for (const mod of descriptions) {
    const row = document.createElement('div');
    row.className = 'row';

    const info = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'row-title';
    title.textContent = mod.title;
    const desc = document.createElement('div');
    desc.className = 'row-desc';
    desc.textContent = mod.desc;
    info.append(title, desc);

    const toggle = createSwitch(settings.modules[mod.key], mod.title, async (checked) => {
      settings.modules[mod.key] = checked;
      await chrome.runtime.sendMessage({
        type: 'BG_UPDATE_SETTINGS',
        settings: { modules: { [mod.key]: checked } }
      });
    });

    row.append(info, toggle);
    modulesList.appendChild(row);
  }
}

function renderAllowlist(): void {
  const copy = getOptionsCopy(activeLocale);
  allowlistChips.replaceChildren();
  if (settings.allowlist.length === 0) {
    const empty = document.createElement('span');
    empty.className = 'meta-note';
    empty.textContent = copy.emptyAllowlist;
    allowlistChips.appendChild(empty);
    return;
  }
  for (const dom of settings.allowlist) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = dom;
    const del = document.createElement('button');
    del.type = 'button';
    del.textContent = '×';
    del.title = copy.removeChipTitle;
    del.setAttribute('aria-label', `${copy.removeChipTitle} ${dom}`);
    del.addEventListener('click', async () => {
      const res = (await chrome.runtime.sendMessage({ type: 'BG_UNTRUST_DOMAIN', domain: dom })) as {
        allowlist: string[];
      };
      settings.allowlist = res.allowlist || [];
      renderAllowlist();
    });
    chip.appendChild(del);
    allowlistChips.appendChild(chip);
  }
}

function actionLabel(action: SecurityEventLogEntry['actionTaken']): string {
  const copy = getOptionsCopy(activeLocale);
  if (action === 'paused') return copy.actionPaused;
  if (action === 'blocked') return copy.actionBlocked;
  return copy.actionLogged;
}

function renderFilteredLogs(): void {
  const copy = getOptionsCopy(activeLocale);
  const query = inputLogSearch.value.trim().toLowerCase();

  const filtered = cachedLogs.filter((item) => {
    if (currentFilter === 'high' && item.severity !== 'high') return false;
    if (currentFilter === 'silent' && item.severity === 'high') return false;
    if (query) {
      const hay = `${item.domain} ${item.title} ${item.summary} ${item.type} ${item.technicalDetail || ''}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  logsList.replaceChildren();
  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = copy.emptyLogs;
    logsList.appendChild(empty);
    return;
  }

  for (const item of filtered) {
    const row = document.createElement('div');
    row.className = 'log-item';

    const top = document.createElement('div');
    top.className = 'log-top';

    const left = document.createElement('div');
    left.className = 'log-meta-left';

    const pill = document.createElement('span');
    pill.className = `status-pill ${item.severity === 'high' ? 'high' : ''}`;
    pill.textContent = actionLabel(item.actionTaken);

    const domainSpan = document.createElement('span');
    domainSpan.textContent = item.domain;
    left.append(pill, domainSpan);

    const right = document.createElement('span');
    right.textContent = new Date(item.timestamp).toLocaleString(activeLocale === 'en' ? 'en-US' : 'zh-TW');
    top.append(left, right);

    const title = document.createElement('div');
    title.className = 'log-title';
    title.textContent = item.title.replace(/！+$/g, '');

    const summary = document.createElement('div');
    summary.className = 'log-summary';
    summary.textContent = item.summary.replace(/！+$/g, '');

    row.append(top, title, summary);
    if (item.technicalDetail) {
      const tech = document.createElement('div');
      tech.className = 'log-tech';
      tech.textContent = item.technicalDetail;
      row.appendChild(tech);
    }
    logsList.appendChild(row);
  }
}

async function loadLogs(): Promise<void> {
  const res = (await chrome.runtime.sendMessage({ type: 'BG_GET_LOGS' })) as {
    ok: boolean;
    logs: SecurityEventLogEntry[];
  };
  cachedLogs = res?.logs || [];
  renderFilteredLogs();
}

async function renderAll(): Promise<void> {
  activeLocale = resolveLocale(settings.language);
  renderStaticChrome();
  renderModules();
  renderAllowlist();
  await loadLogs();
}

async function handleAddAllowDomain(): Promise<void> {
  const copy = getOptionsCopy(activeLocale);
  const raw = inputAllowDomain.value.trim();
  if (!raw) return;
  const parsed = getRegistrableDomain(raw);
  const isValidDomain =
    Boolean(parsed) &&
    parsed.length <= 128 &&
    (parsed === 'localhost' || /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(parsed) || /^\d+\.\d+\.\d+\.\d+$/.test(parsed));

  if (!isValidDomain) {
    showFeedback(allowFeedback, copy.invalidDomainMsg, true);
    return;
  }

  const res = (await chrome.runtime.sendMessage({ type: 'BG_TRUST_DOMAIN', domain: parsed })) as {
    ok?: boolean;
    allowlist?: string[];
  };
  if (!res?.ok) {
    showFeedback(allowFeedback, copy.invalidDomainMsg, true);
    return;
  }
  settings.allowlist = res.allowlist || [];
  inputAllowDomain.value = '';
  renderAllowlist();
  showFeedback(allowFeedback, copy.addedDomainMsg(parsed), false);
}

async function handleRunSelfCheck(): Promise<void> {
  const copy = getOptionsCopy(activeLocale);
  const auditRes = (await chrome.runtime.sendMessage({ type: 'BG_STORAGE_AUDIT' })) as {
    ok: boolean;
    sessionStorageOk?: boolean;
    zeroDiskHistoryOk?: boolean;
  };
  const report = runOfflineEngineDiagnostics(activeLocale, {
    sessionStorageOk: Boolean(auditRes?.sessionStorageOk),
    zeroDiskHistoryOk: Boolean(auditRes?.zeroDiskHistoryOk)
  });

  selfCheckSummary.textContent = report.allPassed
    ? copy.selfCheckSummaryPass(report.items.length, report.durationMs)
    : copy.selfCheckSummaryFail;
  selfCheckSummary.classList.toggle('error', !report.allPassed);

  selfCheckGrid.replaceChildren();
  for (const item of report.items) {
    const cell = document.createElement('div');
    cell.className = 'selfcheck-item';
    const dot = document.createElement('span');
    dot.className = `selfcheck-dot ${item.passed ? '' : 'fail'}`;
    const lbl = document.createElement('span');
    lbl.textContent = item.label;
    cell.append(dot, lbl);
    selfCheckGrid.appendChild(cell);
  }
  selfCheckGrid.classList.add('show');
}

async function init(): Promise<void> {
  const res = (await chrome.runtime.sendMessage({ type: 'BG_GET_SETTINGS' })) as {
    ok: boolean;
    settings: BasaltSettings;
  };
  if (!res?.ok) return;
  settings = res.settings;
  await renderAll();
}

for (const btn of langButtons) {
  btn.addEventListener('click', async () => {
    const nextLang = (btn.dataset.lang || 'auto') as LanguagePreference;
    settings.language = nextLang;
    await chrome.runtime.sendMessage({
      type: 'BG_UPDATE_SETTINGS',
      settings: { language: nextLang }
    });
    await renderAll();
  });
}

for (const btn of filterButtons) {
  btn.addEventListener('click', () => {
    currentFilter = (btn.dataset.filter || 'all') as LogFilterMode;
    renderStaticChrome();
    renderFilteredLogs();
  });
}

inputLogSearch.addEventListener('input', () => {
  renderFilteredLogs();
});

btnAddAllow.addEventListener('click', () => {
  void handleAddAllowDomain();
});

inputAllowDomain.addEventListener('keydown', (ev) => {
  if (ev.key === 'Enter') {
    ev.preventDefault();
    void handleAddAllowDomain();
  }
});

btnClearLogs.addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'BG_CLEAR_LOGS' });
  await loadLogs();
});

btnRunSelfCheck.addEventListener('click', () => {
  void handleRunSelfCheck();
});

btnExportJson.addEventListener('click', () => {
  const payload = {
    product: 'Basalt',
    version: chrome.runtime.getManifest?.()?.version || '1.8.1',
    exportedAt: new Date().toISOString(),
    settings: {
      enabled: settings.enabled,
      language: settings.language,
      modules: settings.modules,
      allowlist: settings.allowlist
    }
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `basalt-settings-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
});

btnImportJson.addEventListener('click', () => {
  fileImportJson.value = '';
  fileImportJson.click();
});

fileImportJson.addEventListener('change', async () => {
  const copy = getOptionsCopy(activeLocale);
  const file = fileImportJson.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    const parsed = JSON.parse(text) as Record<string, unknown>;
    const candidate = parsed.settings && typeof parsed.settings === 'object' ? parsed.settings : parsed;
    const res = (await chrome.runtime.sendMessage({
      type: 'BG_IMPORT_SETTINGS',
      settings: candidate
    })) as { ok: boolean; settings?: BasaltSettings };
    if (!res?.ok || !res.settings) {
      showFeedback(backupFeedback, copy.statusImportErr, true);
      return;
    }
    settings = res.settings;
    await renderAll();
    showFeedback(backupFeedback, copy.statusImported, false);
  } catch {
    showFeedback(backupFeedback, copy.statusImportErr, true);
  }
});

btnResetDefaults.addEventListener('click', async () => {
  const copy = getOptionsCopy(activeLocale);
  const res = (await chrome.runtime.sendMessage({ type: 'BG_RESET_SETTINGS' })) as {
    ok: boolean;
    settings?: BasaltSettings;
  };
  if (res?.ok && res.settings) {
    settings = res.settings;
    await renderAll();
    showFeedback(backupFeedback, copy.statusResetDone, false);
  }
});

try {
  chrome.storage.onChanged.addListener((changes, area) => {
    const nextVal = changes[SETTINGS_STORAGE_KEY]?.newValue || changes[LEGACY_SETTINGS_STORAGE_KEY]?.newValue;
    if (area === 'local' && nextVal) {
      settings = nextVal as BasaltSettings;
      void renderAll();
    }
  });
} catch {
  // Ignore
}

void init();
