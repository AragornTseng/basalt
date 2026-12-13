import { describe, expect, it } from 'vitest';
import { analyzeClipboardPayload } from '../src/detection/clickfix';
import { redactSensitiveText, validateAndSanitizeSignal } from '../src/shared/sanitize';

describe('Security Self-Protection & Anti-Abuse Hardening', () => {
  it('redacts sensitive URL query tokens, API keys, Bearer headers, and JWTs before log persistence', () => {
    const dirtyUrl =
      'https://portal.example.com/callback?code=0.AXEA_secret_12345&access_token=ya29.supersecret&safe=1';
    const redactedUrl = redactSensitiveText(dirtyUrl);
    expect(redactedUrl).not.toContain('0.AXEA_secret_12345');
    expect(redactedUrl).not.toContain('ya29.supersecret');
    expect(redactedUrl).toContain('code=[REDACTED]');
    expect(redactedUrl).toContain('access_token=[REDACTED]');
    expect(redactedUrl).toContain('safe=1');

    const dirtyHeader =
      'Snippet: curl -H "Authorization: Bearer sk-live-999999999999999999" https://evil.xyz';
    const redactedHeader = redactSensitiveText(dirtyHeader);
    expect(redactedHeader).not.toContain('sk-live-999999999999999999');
    expect(redactedHeader).toContain('[REDACTED_TOKEN]');
  });

  it('rejects forged/unknown signal types and clamps oversized payload fields against storage DoS', () => {
    expect(validateAndSanitizeSignal(null)).toBeNull();
    expect(validateAndSanitizeSignal({ type: 'FORGED_ADMIN_COMMAND', title: 'hi', summary: 'hi' })).toBeNull();
    expect(validateAndSanitizeSignal({ type: 'CLICKFIX_CLIPBOARD', title: '', summary: '' })).toBeNull();

    const valid = validateAndSanitizeSignal({
      type: 'CLICKFIX_CLIPBOARD',
      score: 999999,
      severity: 'INVALID_SEV',
      actionTaken: 'INVALID_ACTION',
      title: 'A'.repeat(1000),
      summary: 'B'.repeat(2000),
      technicalDetail: 'https://a.com/?token=my_secret_token_123'
    });
    expect(valid).not.toBeNull();
    expect(valid!.score).toBe(100);
    expect(valid!.severity).toBe('medium');
    expect(valid!.actionTaken).toBe('recorded');
    expect(valid!.title.length).toBeLessThanOrEqual(120);
    expect(valid!.summary.length).toBeLessThanOrEqual(300);
    expect(valid!.technicalDetail).not.toContain('my_secret_token_123');
  });

  it('resists CPU-freeze / ReDoS when attacker passes a massive 2 MB string to clipboard writeText', () => {
    const huge = 'powershell -w hidden ' + 'A'.repeat(2_000_000);
    const t0 = performance.now();
    const res = analyzeClipboardPayload(huge);
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(25);
    expect(res).toBeDefined();
  });
});
