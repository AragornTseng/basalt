import { describe, expect, it } from 'vitest';
import { analyzeOverlay } from '../src/detection/fake-overlay';
import { evaluateZeroPlaintextExfiltration } from '../src/detection/skimmer';

describe('Multi-Site Real-World Ecosystem Precision Matrix (v1.8.1)', () => {
  it('spares unrelated cross-site analytics heartbeats while user is typing into a password/card input if no script read .value or keystrokes', () => {
    const unrelatedHeartbeat = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://checkout.shopee-like.example/pay',
      targetUrl: 'https://analytics-telemetry.example.net/ping',
      payloadByteLength: 48,
      urlQueryLength: 0,
      msSinceSecretDomRead: -1, // No script touched .value, FormData, KeyboardEvent.key, or InputEvent.data!
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 250, // User is actively typing right now
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPageExitingWithPopulatedSecret: false
    });
    expect(unrelatedHeartbeat.isSensitiveLeak).toBe(false);

    // As soon as a script actually reads .value or KeyboardEvent.key (`msSinceSecretDomRead >= 0`), exfiltration is blocked!
    const actualSkimmer = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://checkout.shopee-like.example/pay',
      targetUrl: 'https://analytics-telemetry.example.net/ping',
      payloadByteLength: 48,
      urlQueryLength: 0,
      msSinceSecretDomRead: 80,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 250,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1
    });
    expect(actualSkimmer.isSensitiveLeak).toBe(true);
  });

  it('never disables GDPR Cookie / Privacy consent modals that say "Click Allow to continue watching", while blocking real notification overlays', () => {
    const cookieModal = analyzeOverlay({
      text: '本網站使用 Cookie 以提供最佳串流體驗（Cookie Policy & 隱私權政策）。點擊「允許」以繼續觀看。',
      coversViewportRatio: 0.4,
      zIndex: 9999,
      hasDownloadAction: true, // has <button>
      hasCopyAction: false
    });
    expect(cookieModal.shouldBlock).toBe(false);

    const enCookieModal = analyzeOverlay({
      text: 'We use cookies to personalize content. Click "Allow" to continue watching. See our Privacy Policy.',
      coversViewportRatio: 0.45,
      zIndex: 9999,
      hasDownloadAction: true,
      hasCopyAction: false
    });
    expect(enCookieModal.shouldBlock).toBe(false);

    // Real coerced browser notification trap overlay (no cookie/privacy consent context, explicitly lures browser notification prompt)
    const notifTrapOverlay = analyzeOverlay({
      text: '請點擊左上角瀏覽器「允許」推播通知，以驗證您不是機器人並繼續觀看高清影片',
      coversViewportRatio: 0.8,
      zIndex: 99999,
      hasDownloadAction: true,
      hasCopyAction: false
    });
    expect(notifTrapOverlay.shouldBlock).toBe(true);
    expect(notifTrapOverlay.category).toBe('coerced_notification');
  });
});
