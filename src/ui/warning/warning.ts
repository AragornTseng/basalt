import { getWarningCopy, resolveLocale } from '../../shared/i18n';
import { escapeBidiControlsForDisplay } from '../../shared/sanitize';
import type { BasaltSettings, PendingDownloadWarning, ResolvedLocale } from '../../shared/types';

const params = new URLSearchParams(location.search);
const downloadId = Number(params.get('downloadId'));

const headerBadge = document.getElementById('header-badge') as HTMLSpanElement;
const btnLangToggle = document.getElementById('btn-lang-toggle') as HTMLButtonElement;
const warnHeading = document.getElementById('warn-heading') as HTMLHeadingElement;
const warnSubtitle = document.getElementById('warn-subtitle') as HTMLParagraphElement;
const fileNameEl = document.getElementById('file-name') as HTMLDivElement;
const fileExtPill = document.getElementById('file-ext-pill') as HTMLSpanElement;
const fileMetaEl = document.getElementById('file-meta') as HTMLDivElement;
const riskMeter = document.getElementById('risk-meter') as HTMLDivElement;
const riskMeterFill = document.getElementById('risk-meter-fill') as HTMLDivElement;
const reasonsList = document.getElementById('reasons-list') as HTMLUListElement;
const detailsSummary = document.getElementById('details-summary') as HTMLElement;
const techDetails = document.getElementById('tech-details') as HTMLDivElement;
const btnCancel = document.getElementById('btn-cancel') as HTMLButtonElement;
const btnResumeStep1 = document.getElementById('btn-resume-step1') as HTMLButtonElement;
const confirmBox = document.getElementById('confirm-box') as HTMLDivElement;
const confirmWarning = document.getElementById('confirm-warning') as HTMLParagraphElement;
const btnResumeFinal = document.getElementById('btn-resume-final') as HTMLButtonElement;
const statusBanner = document.getElementById('status-banner') as HTMLDivElement;
const closeTabRow = document.getElementById('close-tab-row') as HTMLDivElement;
const btnCloseTab = document.getElementById('btn-close-tab') as HTMLButtonElement;

let activeLocale: ResolvedLocale = resolveLocale('auto');
let loadedWarning: PendingDownloadWarning | null = null;
let warningState: 'loading' | 'not_found' | 'already_handled' | 'ready' | 'cancelled' | 'resumed' = 'loading';

function extractExtBadge(filename: string): string {
  const clean = filename.replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g, '').trim();
  const idx = clean.lastIndexOf('.');
  if (idx <= 0 || idx === clean.length - 1) return '';
  return clean.slice(idx).toUpperCase();
}

function render(): void {
  const copy = getWarningCopy(activeLocale);
  document.documentElement.lang = copy.htmlLang;
  document.title = copy.docTitle;
  headerBadge.textContent = copy.headerBadge;
  btnLangToggle.textContent = copy.langSwitchLabel;
  warnHeading.textContent = copy.heading;
  warnSubtitle.textContent = copy.subtitle;
  detailsSummary.textContent = copy.detailsSummary;
  btnCancel.textContent = copy.btnCancel;
  btnResumeStep1.textContent = copy.btnResumeStep1;
  confirmWarning.textContent = copy.confirmWarning;
  btnResumeFinal.textContent = copy.btnResumeFinal;
  btnCloseTab.textContent = copy.btnCloseTab;

  if (warningState === 'loading') {
    fileNameEl.textContent = copy.loadingFile;
    return;
  }
  if (warningState === 'not_found') {
    fileNameEl.textContent = copy.notFound;
    return;
  }
  if (warningState === 'already_handled') {
    fileNameEl.textContent = copy.alreadyHandled;
    return;
  }

  if (loadedWarning) {
    fileNameEl.textContent = escapeBidiControlsForDisplay(loadedWarning.filename);
    const ext = extractExtBadge(loadedWarning.filename);
    if (ext) {
      fileExtPill.textContent = ext;
      fileExtPill.classList.add('show');
    } else {
      fileExtPill.classList.remove('show');
    }

    fileMetaEl.textContent = copy.fileMeta(
      loadedWarning.pageDomain,
      loadedWarning.downloadDomain,
      loadedWarning.riskScore
    );

    const clampedScore = Math.max(0, Math.min(100, loadedWarning.riskScore));
    riskMeter.classList.add('show');
    riskMeterFill.style.width = `${clampedScore}%`;

    reasonsList.replaceChildren();
    for (const r of loadedWarning.reasons) {
      const li = document.createElement('li');
      li.textContent = r.replace(/！+$/g, '');
      reasonsList.appendChild(li);
    }

    techDetails.textContent = [
      `Download URL: ${loadedWarning.downloadUrl}`,
      `Page URL: ${loadedWarning.pageUrl || '(unknown)'}`,
      ...loadedWarning.technicalDetails
    ].join('\n');
  }

  if (warningState === 'cancelled') {
    btnCancel.disabled = true;
    btnResumeStep1.disabled = true;
    btnResumeFinal.disabled = true;
    confirmBox.classList.remove('show');
    statusBanner.className = 'status-banner done';
    statusBanner.textContent = copy.bannerCancelled;
    closeTabRow.classList.add('show');
  } else if (warningState === 'resumed') {
    btnCancel.disabled = true;
    btnResumeStep1.disabled = true;
    btnResumeFinal.disabled = true;
    confirmBox.classList.remove('show');
    statusBanner.className = 'status-banner resumed';
    statusBanner.textContent = copy.bannerResumed;
    closeTabRow.classList.add('show');
  }
}

async function init(): Promise<void> {
  const settingsRes = (await chrome.runtime.sendMessage({ type: 'BG_GET_SETTINGS' })) as {
    ok: boolean;
    settings?: BasaltSettings;
  };
  if (settingsRes?.ok && settingsRes.settings) {
    activeLocale = resolveLocale(settingsRes.settings.language);
  }
  render();

  if (!Number.isFinite(downloadId)) {
    warningState = 'not_found';
    render();
    return;
  }

  const res = (await chrome.runtime.sendMessage({
    type: 'BG_GET_DOWNLOAD_WARNING',
    downloadId
  })) as { ok: boolean; warning: PendingDownloadWarning | null };

  loadedWarning = res?.warning || null;
  if (!loadedWarning) {
    warningState = 'already_handled';
  } else if (loadedWarning.status === 'cancelled') {
    warningState = 'cancelled';
  } else if (loadedWarning.status === 'resumed') {
    warningState = 'resumed';
  } else {
    warningState = 'ready';
  }
  render();
}

btnLangToggle.addEventListener('click', async () => {
  const nextLang = activeLocale === 'en' ? 'zh_TW' : 'en';
  activeLocale = nextLang;
  await chrome.runtime.sendMessage({
    type: 'BG_UPDATE_SETTINGS',
    settings: { language: nextLang }
  });
  render();
});

btnCancel.addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'BG_DOWNLOAD_CANCEL', downloadId });
  warningState = 'cancelled';
  btnCancel.disabled = true;
  btnResumeStep1.disabled = true;
  confirmBox.classList.remove('show');
  render();
});

btnResumeStep1.addEventListener('click', () => {
  confirmBox.classList.add('show');
});

btnResumeFinal.addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'BG_DOWNLOAD_RESUME', downloadId });
  warningState = 'resumed';
  btnCancel.disabled = true;
  btnResumeStep1.disabled = true;
  btnResumeFinal.disabled = true;
  render();
});

btnCloseTab.addEventListener('click', () => {
  if (typeof chrome !== 'undefined' && chrome.tabs?.getCurrent) {
    chrome.tabs.getCurrent((tab) => {
      if (tab?.id !== undefined) {
        void chrome.tabs.remove(tab.id);
      } else {
        window.close();
      }
    });
    return;
  }
  window.close();
  if (history.length > 1) {
    history.back();
  }
});

void init();
