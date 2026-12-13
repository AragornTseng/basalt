import { isProtectionActive } from '../../shared/constants';
import { getPopupCopy, resolveLocale } from '../../shared/i18n';
import type { BasaltSettings, DailyStats, ResolvedLocale, RiskSignal, TabRiskState } from '../../shared/types';

interface PopupStateResponse {
  ok: boolean;
  settings: BasaltSettings;
  stats: DailyStats;
  tabId?: number;
  domain: string;
  trusted: boolean;
  tabAllowedOnce: boolean;
  tabState: TabRiskState | null;
}

const brandNameEl = document.getElementById('brand-name') as HTMLSpanElement;
const onboardingCard = document.getElementById('onboarding-card') as HTMLDivElement;
const onboardingTitle = document.getElementById('onboarding-title') as HTMLSpanElement;
const onboardingDesc = document.getElementById('onboarding-desc') as HTMLParagraphElement;
const btnOnboardingDismiss = document.getElementById('btn-onboarding-dismiss') as HTMLButtonElement;
const statusDot = document.getElementById('status-dot') as HTMLSpanElement;
const statusTitle = document.getElementById('status-title') as HTMLDivElement;
const siteDomainEl = document.getElementById('site-domain') as HTMLDivElement;
const riskLineEl = document.getElementById('risk-line') as HTMLDivElement;
const siteControls = document.getElementById('site-controls') as HTMLDivElement;
const tabOnceRow = document.getElementById('tab-once-row') as HTMLDivElement;
const labelTabOnce = document.getElementById('label-tab-once') as HTMLSpanElement;
const btnTabOnce = document.getElementById('btn-tab-once') as HTMLButtonElement;
const labelTrust = document.getElementById('label-trust') as HTMLSpanElement;
const chkTrust = document.getElementById('chk-trust') as HTMLInputElement;
const btnLangToggle = document.getElementById('btn-lang-toggle') as HTMLButtonElement;
const btnGlobalToggle = document.getElementById('btn-global-toggle') as HTMLButtonElement;
const btnSnooze15m = document.getElementById('btn-snooze-15m') as HTMLButtonElement;
const statBlocked = document.getElementById('stat-blocked') as HTMLDivElement;
const statPaused = document.getElementById('stat-paused') as HTMLDivElement;
const statWarned = document.getElementById('stat-warned') as HTMLDivElement;
const lblStatBlocked = document.getElementById('lbl-stat-blocked') as HTMLDivElement;
const lblStatPaused = document.getElementById('lbl-stat-paused') as HTMLDivElement;
const lblStatWarned = document.getElementById('lbl-stat-warned') as HTMLDivElement;
const signalsList = document.getElementById('signals-list') as HTMLDivElement;
const labelPrivacy = document.getElementById('label-privacy') as HTMLSpanElement;
const btnOptions = document.getElementById('btn-options') as HTMLButtonElement;

let currentDomain = '';
let currentTabId: number | undefined;
let currentTabAllowedOnce = false;
let currentSettings: BasaltSettings | null = null;
let activeLocale: ResolvedLocale = resolveLocale('auto');

function signalActionLabel(sig: RiskSignal, copy: ReturnType<typeof getPopupCopy>): string {
  if (sig.actionTaken === 'paused') return copy.sigTagPaused;
  if (sig.actionTaken === 'blocked') return copy.sigTagBlocked;
  return copy.sigTagWarned;
}

async function refresh(): Promise<void> {
  const res = (await chrome.runtime.sendMessage({ type: 'BG_GET_POPUP_STATE' })) as PopupStateResponse;
  if (!res?.ok) return;

  currentDomain = res.domain;
  currentTabId = res.tabId;
  currentTabAllowedOnce = Boolean(res.tabAllowedOnce);
  currentSettings = res.settings;
  activeLocale = resolveLocale(res.settings.language);
  const copy = getPopupCopy(activeLocale);

  const now = Date.now();
  const isTempPaused = Boolean(res.settings.enabled && res.settings.pausedUntil && res.settings.pausedUntil > now);
  const active = isProtectionActive(res.settings, now);

  document.documentElement.lang = copy.htmlLang;
  document.title = copy.brandName;
  brandNameEl.textContent = copy.brandName;
  btnLangToggle.textContent = copy.langSwitchLabel;
  btnLangToggle.title = copy.langSwitchTitle;

  onboardingTitle.textContent = copy.onboardingTitle;
  onboardingDesc.textContent = copy.onboardingDesc;
  btnOnboardingDismiss.textContent = copy.onboardingGotIt;
  onboardingCard.classList.toggle('show', !res.settings.onboardingDismissed);

  btnGlobalToggle.textContent = active ? copy.active : copy.resumeNow;
  btnGlobalToggle.classList.toggle('off', !active);

  btnSnooze15m.textContent = copy.pause15m;
  btnSnooze15m.style.display = active ? 'inline-block' : 'none';

  labelTabOnce.textContent = copy.allowTabOnce;
  btnTabOnce.textContent = currentTabAllowedOnce ? copy.revokeTabOnce : copy.allowTabOnce;
  btnTabOnce.classList.toggle('active', currentTabAllowedOnce);

  labelTrust.textContent = copy.trustThisSite;
  lblStatBlocked.textContent = copy.statBlocked;
  lblStatPaused.textContent = copy.statPaused;
  lblStatWarned.textContent = copy.statWarned;
  labelPrivacy.textContent = copy.privacyFooter;
  btnOptions.textContent = copy.openOptions;

  siteDomainEl.textContent = res.domain || copy.systemPage;
  siteControls.style.display = res.domain ? 'block' : 'none';
  tabOnceRow.style.display = res.trusted ? 'none' : 'flex';
  chkTrust.checked = res.trusted;

  const handledCount = (res.tabState?.signals || []).filter(
    (s) => s.actionTaken === 'blocked' || s.actionTaken === 'paused'
  ).length;

  statusDot.className = 'dot';
  if (!res.settings.enabled) {
    statusDot.classList.add('warn');
    statusTitle.textContent = copy.statusPausedTitle;
    riskLineEl.textContent = copy.statusPausedDesc;
  } else if (isTempPaused) {
    const minsLeft = Math.max(1, Math.ceil(((res.settings.pausedUntil || 0) - now) / 60_000));
    statusDot.classList.add('warn');
    statusTitle.textContent = copy.statusTempPausedTitle(minsLeft);
    riskLineEl.textContent = copy.statusTempPausedDesc;
  } else if (!res.domain) {
    statusDot.classList.add('internal');
    statusTitle.textContent = copy.statusInternalTitle;
    riskLineEl.textContent = copy.statusInternalDesc;
  } else if (res.trusted) {
    statusDot.classList.add('trusted');
    statusTitle.textContent = copy.statusTrustedTitle;
    riskLineEl.textContent = copy.statusTrustedDesc;
  } else if (currentTabAllowedOnce) {
    statusDot.classList.add('trusted');
    statusTitle.textContent = copy.statusTabOnceTitle;
    riskLineEl.textContent = copy.statusTabOnceDesc;
  } else if (res.tabState?.level === 'danger') {
    statusDot.classList.add('danger');
    statusTitle.textContent = copy.statusDangerTitle;
    riskLineEl.textContent = copy.riskScoreLine(handledCount, res.tabState.score);
  } else if (res.tabState?.level === 'warn') {
    statusDot.classList.add('warn');
    statusTitle.textContent = copy.statusWarnTitle;
    riskLineEl.textContent = copy.riskScoreLine(handledCount, res.tabState.score);
  } else {
    statusTitle.textContent = copy.statusSafeTitle;
    riskLineEl.textContent = copy.statusSafeDesc;
  }

  statBlocked.textContent = String(res.stats.blockedThreats);
  statPaused.textContent = String(res.stats.pausedDownloads);
  statWarned.textContent = String(res.stats.warningsShown);

  signalsList.replaceChildren();
  const recentSignals = (res.tabState?.signals || []).slice(-3).reverse();
  for (const sig of recentSignals) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sig';

    const titleSpan = document.createElement('span');
    titleSpan.className = 'sig-title';
    titleSpan.textContent = sig.title.replace(/！+$/g, '');

    const tagSpan = document.createElement('span');
    tagSpan.className = `sig-tag ${sig.severity === 'high' ? 'high' : ''}`;
    tagSpan.textContent = signalActionLabel(sig, copy);

    btn.append(titleSpan, tagSpan);
    btn.addEventListener('click', () => {
      chrome.runtime.openOptionsPage();
    });
    signalsList.appendChild(btn);
  }
}

btnOnboardingDismiss.addEventListener('click', async () => {
  await chrome.runtime.sendMessage({
    type: 'BG_UPDATE_SETTINGS',
    settings: { onboardingDismissed: true }
  });
  await refresh();
});

btnLangToggle.addEventListener('click', async () => {
  const nextLang = activeLocale === 'en' ? 'zh_TW' : 'en';
  await chrome.runtime.sendMessage({
    type: 'BG_UPDATE_SETTINGS',
    settings: { language: nextLang }
  });
  await refresh();
});

btnGlobalToggle.addEventListener('click', async () => {
  if (!currentSettings) return;
  const currentlyActive = isProtectionActive(currentSettings);
  await chrome.runtime.sendMessage({
    type: 'BG_UPDATE_SETTINGS',
    settings: currentlyActive ? { enabled: false, pausedUntil: 0 } : { enabled: true, pausedUntil: 0 }
  });
  await refresh();
});

btnSnooze15m.addEventListener('click', async () => {
  await chrome.runtime.sendMessage({
    type: 'BG_UPDATE_SETTINGS',
    settings: { enabled: true, pausedUntil: Date.now() + 15 * 60_000 }
  });
  await refresh();
});

btnTabOnce.addEventListener('click', async () => {
  if (!currentDomain) return;
  await chrome.runtime.sendMessage({
    type: 'BG_SET_TAB_ALLOW_ONCE',
    tabId: currentTabId,
    allowed: !currentTabAllowedOnce
  });
  await refresh();
});

chkTrust.addEventListener('change', async () => {
  if (!currentDomain) return;
  await chrome.runtime.sendMessage({
    type: chkTrust.checked ? 'BG_TRUST_DOMAIN' : 'BG_UNTRUST_DOMAIN',
    domain: currentDomain
  });
  await refresh();
});

btnOptions.addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

void refresh();
