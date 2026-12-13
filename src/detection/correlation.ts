import { RISK_THRESHOLDS, SIGNAL_WEIGHTS } from '../shared/constants';
import type { RiskSignal, TabRiskState } from '../shared/types';

const SIGNAL_TTL_MS = 10 * 60 * 1000; // 10-minute sliding correlation window
const MAX_SIGNALS_PER_TAB = 25;

export function createEmptyTabRiskState(tabId: number, domain: string): TabRiskState {
  return {
    tabId,
    domain,
    score: 0,
    level: 'safe',
    signals: [],
    lastUpdated: Date.now()
  };
}

export function computeLevel(score: number): 'safe' | 'warn' | 'danger' {
  if (score >= RISK_THRESHOLDS.DANGER) return 'danger';
  if (score >= RISK_THRESHOLDS.WARN) return 'warn';
  return 'safe';
}

export function applyRiskSignal(
  state: TabRiskState,
  signal: Omit<RiskSignal, 'timestamp'> & { timestamp?: number },
  now: number = Date.now()
): TabRiskState {
  const ts = signal.timestamp ?? now;
  const freshSignals = state.signals.filter((s) => now - s.timestamp <= SIGNAL_TTL_MS);

  const normalizedSignal: RiskSignal = {
    ...signal,
    score: signal.score > 0 ? signal.score : SIGNAL_WEIGHTS[signal.type] ?? 20,
    timestamp: ts
  };

  // Deduplicate identical signal type within 3 seconds to prevent score inflation
  const duplicateRecent = freshSignals.some(
    (s) => s.type === normalizedSignal.type && Math.abs(ts - s.timestamp) < 3000
  );
  if (!duplicateRecent) {
    freshSignals.push(normalizedSignal);
  }

  const trimmed = freshSignals.slice(-MAX_SIGNALS_PER_TAB);

  // Sum unique signal types' max score + small bonus for multi-stage kill-chain correlation
  const maxByType = new Map<string, number>();
  for (const s of trimmed) {
    const prev = maxByType.get(s.type) ?? 0;
    if (s.score > prev) maxByType.set(s.type, s.score);
  }

  let totalScore = 0;
  for (const val of maxByType.values()) {
    totalScore += val;
  }
  if (maxByType.size >= 2) {
    totalScore += 10 * (maxByType.size - 1);
  }
  totalScore = Math.min(100, totalScore);

  return {
    ...state,
    score: totalScore,
    level: computeLevel(totalScore),
    signals: trimmed,
    lastUpdated: now,
    recentBlobDownloadAt:
      normalizedSignal.type === 'BLOB_OR_SCRIPT_DOWNLOAD' ? now : state.recentBlobDownloadAt
  };
}
