import { SIGNAL_WEIGHTS } from './constants';
import type { RiskSignal, Severity, SignalType } from './types';

const VALID_SIGNAL_TYPES = new Set<string>(Object.keys(SIGNAL_WEIGHTS));
const VALID_SEVERITIES = new Set<Severity>(['low', 'medium', 'high']);
const VALID_ACTIONS = new Set<RiskSignal['actionTaken']>(['recorded', 'warned', 'blocked', 'paused']);

// Redact sensitive tokens, query parameters, bearer keys, or credentials before saving to local storage logs
const QUERY_SECRET_REGEX = /([?&](?:code|token|access_token|id_token|refresh_token|key|api_key|secret|password|pass|pwd|auth|session|sig)=)[^&\s#]+/gi;
const BEARER_OR_KEY_REGEX = /\b(Bearer\s+[A-Za-z0-9._~+/-]+|sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})\b/gi;

export function redactSensitiveText(input: string, maxLen = 280): string {
  if (!input) return '';
  const sliced = String(input).slice(0, maxLen * 2);
  const redacted = sliced
    .replace(QUERY_SECRET_REGEX, '$1[REDACTED]')
    .replace(BEARER_OR_KEY_REGEX, '[REDACTED_TOKEN]');
  return redacted.slice(0, maxLen);
}

/**
 * Validates and clamps an incoming RiskSignal across privilege boundaries
 * (`MAIN -> ISOLATED` and `ISOLATED -> Service Worker`) to prevent schema injection or storage DoS.
 */
export function validateAndSanitizeSignal(raw: unknown): RiskSignal | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;

  const type = String(obj.type || '');
  if (!VALID_SIGNAL_TYPES.has(type)) return null;

  const severity = VALID_SEVERITIES.has(obj.severity as Severity)
    ? (obj.severity as Severity)
    : 'medium';

  const actionTaken = VALID_ACTIONS.has(obj.actionTaken as RiskSignal['actionTaken'])
    ? (obj.actionTaken as RiskSignal['actionTaken'])
    : 'recorded';

  const rawScore = typeof obj.score === 'number' && Number.isFinite(obj.score) ? obj.score : SIGNAL_WEIGHTS[type as SignalType];
  const score = Math.max(0, Math.min(100, Math.round(rawScore)));

  const title = redactSensitiveText(String(obj.title || ''), 120);
  const summary = redactSensitiveText(String(obj.summary || ''), 300);
  if (!title || !summary) return null;

  const technicalDetail = obj.technicalDetail
    ? redactSensitiveText(String(obj.technicalDetail), 280)
    : undefined;

  return {
    type: type as SignalType,
    score,
    severity,
    title,
    summary,
    technicalDetail,
    timestamp: Date.now(),
    actionTaken,
    silentUi: Boolean(obj.silentUi)
  };
}
