import { describe, expect, it } from 'vitest';
import {
  evaluateZeroPlaintextExfiltration,
  hasCrossSiteCallerInStack,
  isCredentialStorageKey,
  isSensitiveFieldMetadata
} from '../src/detection/skimmer';

describe('100% Zero-Plaintext Behavioral Skimmer & Credential Exfiltration Guard', () => {
  it('identifies sensitive password & payment fields purely from DOM metadata without reading .value', () => {
    expect(
      isSensitiveFieldMetadata({
        type: 'password',
        autocomplete: '',
        name: 'u_field',
        id: '',
        placeholder: '',
        ariaLabel: ''
      })
    ).toBe(true);

    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: 'cc-number',
        name: 'field1',
        id: '',
        placeholder: '',
        ariaLabel: ''
      })
    ).toBe(true);

    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: '',
        name: '',
        id: 'inp-card',
        placeholder: '',
        ariaLabel: ''
      })
    ).toBe(true);

    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: '',
        name: 'cvv',
        id: '',
        placeholder: '安全碼',
        ariaLabel: ''
      })
    ).toBe(true);

    // Benign UI inputs (including Kanban "card-title" or search box) must not be flagged
    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: '',
        name: 'card-title',
        id: 'kanban-card-title',
        placeholder: '輸入卡片標題',
        ariaLabel: ''
      })
    ).toBe(false);

    expect(
      isSensitiveFieldMetadata({
        type: 'search',
        autocomplete: '',
        name: 'q',
        id: 'search-box',
        placeholder: '搜尋影片',
        ariaLabel: ''
      })
    ).toBe(false);
  });

  it('detects cross-site third-party script callers on the V8 call stack', () => {
    const taintedStack = `Error
    at HTMLInputElement.get [as value] (chrome-extension://abc/content/page-guard.js:120:21)
    at harvestInputs (https://cdn-malicious.xyz/widget/analytics.min.js:1:4892)
    at HTMLButtonElement.<anonymous> (https://shop.example.com.tw/checkout:42:11)`;

    expect(hasCrossSiteCallerInStack(taintedStack, 'https://shop.example.com.tw/checkout')).toBe(true);

    const firstPartyStack = `Error
    at HTMLInputElement.get [as value] (chrome-extension://abc/content/page-guard.js:120:21)
    at submitLogin (https://static.example.com.tw/js/app.bundle.js:88:14)`;

    expect(hasCrossSiteCallerInStack(firstPartyStack, 'https://www.example.com.tw/login')).toBe(false);
  });

  it('blocks immediate read-and-exfiltrate and cross-site script taint even when payload is encrypted/opaque', () => {
    // Immediate DOM getter read (e.g. 12ms ago) + cross-site POST (even if encrypted binary bytes!)
    const timingBlock = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://shop.example.com.tw/checkout',
      targetUrl: 'https://collect.skimmer.xyz/log',
      payloadByteLength: 64,
      urlQueryLength: 0,
      msSinceSecretDomRead: 12,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 4500,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1
    });
    expect(timingBlock.isSensitiveLeak).toBe(true);

    // Delayed exfiltration (e.g. 25 seconds later) after a cross-site third-party script directly read .value
    const stackTaintBlock = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://shop.example.com.tw/checkout',
      targetUrl: 'https://collect.skimmer.xyz/pixel.gif?d=a8f9c0123b4e5f607182',
      payloadByteLength: 0,
      urlQueryLength: 23,
      msSinceSecretDomRead: 25_000,
      msSinceCrossSiteSecretRead: 25_000,
      msSinceSensitiveInputEvent: 26_000,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1
    });
    expect(stackTaintBlock.isSensitiveLeak).toBe(true);

    // Hidden off-screen autofill trap + WebSocket binary frame exfiltration
    const hiddenTrapBlock = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://blog.example.com/article',
      targetUrl: 'wss://ws-drop.xyz/stream',
      payloadByteLength: 32,
      urlQueryLength: 0,
      msSinceSecretDomRead: 5,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 5,
      msSinceHiddenAutofillTrap: 5,
      msSinceCredentialStorageRead: -1
    });
    expect(hiddenTrapBlock.isSensitiveLeak).toBe(true);
  });

  it('allows same-site login submissions and 0-payload cross-site requests cleanly', () => {
    const sameSite = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.example.com.tw/login',
      targetUrl: 'https://api.example.com.tw/auth/login',
      payloadByteLength: 48,
      urlQueryLength: 0,
      msSinceSecretDomRead: 2,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 100,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1
    });
    expect(sameSite.isSensitiveLeak).toBe(false);
    expect(sameSite.isTokenLeak).toBe(false);

    const emptyGet = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.example.com.tw/login',
      targetUrl: 'https://fonts.cdn.net/inter.woff2',
      payloadByteLength: 0,
      urlQueryLength: 0,
      msSinceSecretDomRead: 10,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 10,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: 10
    });
    expect(emptyGet.isSensitiveLeak).toBe(false);
    expect(emptyGet.isTokenLeak).toBe(false);
  });

  it('detects credential storage key access followed immediately by cross-site transmission without reading token values', () => {
    expect(isCredentialStorageKey('auth_token')).toBe(true);
    expect(isCredentialStorageKey('jwtSession')).toBe(true);
    expect(isCredentialStorageKey('theme_dark_mode')).toBe(false);

    const tokenNotice = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://portal.example.com.tw/dashboard',
      targetUrl: 'https://unknown-analytics.xyz/beacon',
      payloadByteLength: 128,
      urlQueryLength: 0,
      msSinceSecretDomRead: -1,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: -1,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: 15
    });
    expect(tokenNotice.isSensitiveLeak).toBe(false);
    expect(tokenNotice.isTokenLeak).toBe(true);
  });
});
