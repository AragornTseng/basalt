import { describe, expect, it } from 'vitest';
import { applyRiskSignal, createEmptyTabRiskState } from '../src/detection/correlation';

describe('Kill-Chain Cross-Signal Correlation Engine', () => {
  it('keeps single passive fingerprint signal in safe tier, then escalates when overlay follows', () => {
    let state = createEmptyTabRiskState(1, 'victim.com.tw');
    state = applyRiskSignal(state, {
      type: 'FINGERPRINT_BURST',
      score: 20,
      severity: 'low',
      title: 'FP',
      summary: 'FP',
      actionTaken: 'recorded'
    });
    expect(state.level).toBe('safe');
    expect(state.score).toBe(20);

    state = applyRiskSignal(state, {
      type: 'SUSPICIOUS_OVERLAY',
      score: 50,
      severity: 'high',
      title: 'Fake Chrome Update',
      summary: 'Fake update',
      actionTaken: 'blocked'
    });
    expect(state.level).toBe('danger');
    expect(state.score).toBe(80); // 20 + 50 + 10 multi-stage correlation bonus
  });
});
