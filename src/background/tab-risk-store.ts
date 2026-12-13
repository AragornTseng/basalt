import { applyRiskSignal, createEmptyTabRiskState } from '../detection/correlation';
import { getRegistrableDomain } from '../shared/domain';
import type { RiskSignal, TabRiskState } from '../shared/types';

const KEY_PREFIX = 'tab_risk_';
const ALLOW_ONCE_PREFIX = 'tab_allow_once_';

function tabKey(tabId: number): string {
  return `${KEY_PREFIX}${tabId}`;
}

function allowOnceKey(tabId: number): string {
  return `${ALLOW_ONCE_PREFIX}${tabId}`;
}

export async function isTabAllowedOnce(tabId: number): Promise<boolean> {
  const key = allowOnceKey(tabId);
  const res = await chrome.storage.session.get([key]);
  return Boolean(res[key]);
}

export async function setTabAllowedOnce(tabId: number, allowed: boolean): Promise<void> {
  const key = allowOnceKey(tabId);
  if (allowed) {
    await chrome.storage.session.set({ [key]: true });
  } else {
    await chrome.storage.session.remove([key]);
  }
}

export async function getTabRiskState(tabId: number, fallbackDomain = ''): Promise<TabRiskState> {
  const key = tabKey(tabId);
  const res = await chrome.storage.session.get([key]);
  const existing = res[key] as TabRiskState | undefined;
  if (existing) return existing;
  return createEmptyTabRiskState(tabId, fallbackDomain);
}

export async function updateTabBadge(
  tabId: number,
  state: TabRiskState,
  trusted = false,
  globallyPaused = false,
  allowedOnce = false
): Promise<void> {
  try {
    if (globallyPaused) {
      await chrome.action.setBadgeText({ tabId, text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#5E6470' });
      return;
    }
    if (trusted) {
      await chrome.action.setBadgeText({ tabId, text: '✓' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#5D7E96' });
      return;
    }
    if (allowedOnce) {
      await chrome.action.setBadgeText({ tabId, text: '1x' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#688296' });
      return;
    }

    const handledCount = state.signals.filter(
      (s) => s.actionTaken === 'blocked' || s.actionTaken === 'paused'
    ).length;

    if (state.level === 'danger') {
      await chrome.action.setBadgeText({ tabId, text: handledCount > 0 ? String(handledCount) : '1' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#B56B6B' });
    } else if (handledCount > 0) {
      // Calm slate count for silent background cleanups (avoids alarming '!' exclamation marks)
      await chrome.action.setBadgeText({ tabId, text: String(handledCount) });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#5B7388' });
    } else if (state.level === 'warn') {
      await chrome.action.setBadgeText({ tabId, text: '·' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#9C8253' });
    } else {
      await chrome.action.setBadgeText({ tabId, text: '' });
    }
  } catch {
    // Tab might already be closed
  }
}

export async function recordTabSignal(
  tabId: number,
  domain: string,
  signal: RiskSignal
): Promise<TabRiskState> {
  const prev = await getTabRiskState(tabId, domain);
  const base = prev.domain && prev.domain !== domain
    ? createEmptyTabRiskState(tabId, domain)
    : { ...prev, domain: domain || prev.domain };

  const next = applyRiskSignal(base, signal);
  await chrome.storage.session.set({ [tabKey(tabId)]: next });
  const allowedOnce = await isTabAllowedOnce(tabId);
  await updateTabBadge(tabId, next, false, false, allowedOnce);
  return next;
}

export async function resetTabRiskState(tabId: number, newUrl?: string): Promise<void> {
  const domain = newUrl ? getRegistrableDomain(newUrl) : '';
  const fresh = createEmptyTabRiskState(tabId, domain);
  await chrome.storage.session.set({ [tabKey(tabId)]: fresh });
  const allowedOnce = await isTabAllowedOnce(tabId);
  await updateTabBadge(tabId, fresh, false, false, allowedOnce);
}

export async function removeTabRiskState(tabId: number): Promise<void> {
  await chrome.storage.session.remove([tabKey(tabId), allowOnceKey(tabId)]);
}
