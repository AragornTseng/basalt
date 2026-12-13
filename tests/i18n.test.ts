import { describe, expect, it } from 'vitest';
import { analyzeClipboardPayload, analyzeClipboardSwap } from '../src/detection/clickfix';
import { evaluateDownloadRisk } from '../src/detection/download-risk';
import { analyzeOverlay } from '../src/detection/fake-overlay';
import { evaluateZeroPlaintextExfiltration } from '../src/detection/skimmer';
import {
  getBannerCopy,
  getModuleDescriptions,
  getOptionsCopy,
  getPopupCopy,
  getWarningCopy,
  resolveLocale
} from '../src/shared/i18n';

describe('Bilingual (zh_TW & en) Localization Engine', () => {
  it('resolves explicit language preferences and auto browser locales accurately', () => {
    expect(resolveLocale('en', 'zh-TW')).toBe('en');
    expect(resolveLocale('zh_TW', 'en-US')).toBe('zh_TW');
    expect(resolveLocale('auto', 'zh-TW')).toBe('zh_TW');
    expect(resolveLocale('auto', 'zh-HK')).toBe('zh_TW');
    expect(resolveLocale('auto', 'en-US')).toBe('en');
    expect(resolveLocale('auto', 'en-GB')).toBe('en');
    expect(resolveLocale('auto', 'ja-JP')).toBe('en');
  });

  it('provides complete UI dictionaries for both Traditional Chinese and English', () => {
    const zhOpts = getOptionsCopy('zh_TW');
    const enOpts = getOptionsCopy('en');
    expect(zhOpts.heading).toContain('偏好設定');
    expect(enOpts.heading).toBe('Basalt Preferences');
    expect(getModuleDescriptions('zh_TW')).toHaveLength(6);
    expect(getModuleDescriptions('en')).toHaveLength(6);
    expect(getModuleDescriptions('en')[3].title).toContain('Zero-Plaintext');

    expect(getPopupCopy('en').active).toBe('Active');
    expect(getPopupCopy('zh_TW').active).toBe('運作中');
    expect(getWarningCopy('en').heading).toBe('Suspicious Download Paused');
    expect(getBannerCopy('en').badgeHigh).toBe('Threat Blocked');
  });

  it('emits localized English and Traditional Chinese threat reasons across all behavioral detectors', () => {
    const overlayEn = analyzeOverlay(
      {
        text: 'Your Chrome browser is out of date! Please download the critical security update now.',
        coversViewportRatio: 0.9,
        zIndex: 9999,
        hasDownloadAction: true,
        hasCopyAction: false
      },
      'en'
    );
    expect(overlayEn.shouldBlock).toBe(true);
    expect(overlayEn.title).toContain('Blocked Fake Browser');

    const clickfixEn = analyzeClipboardPayload('powershell -w hidden -enc SQBFAFgA', {}, 'en');
    expect(clickfixEn.shouldBlock).toBe(true);
    expect(clickfixEn.reasons[0]).toContain('executable system command');

    const swapEn = analyzeClipboardSwap(
      'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
      'TJRyWwFs9wTFGZg3JbrVriFbNfCug5tDeC',
      'en'
    );
    expect(swapEn.isSwapped).toBe(true);
    expect(swapEn.title).toBe('Blocked Clipboard Content Tampering');

    const dlEn = evaluateDownloadRisk(
      {
        filename: 'Invoice.pdf.exe',
        downloadUrl: 'https://cdn.other.xyz/Invoice.pdf.exe',
        pageUrl: 'https://site.example.com/',
        tabRiskScore: 0
      },
      'en'
    );
    expect(dlEn.shouldPause).toBe(true);
    expect(dlEn.reasons[0]).toContain('double extension');

    const skimEn = evaluateZeroPlaintextExfiltration(
      {
        pageUrl: 'https://shop.example.com/checkout',
        targetUrl: 'https://skimmer.xyz/collect',
        payloadByteLength: 48,
        urlQueryLength: 0,
        msSinceSecretDomRead: 10,
        msSinceCrossSiteSecretRead: -1,
        msSinceSensitiveInputEvent: -1,
        msSinceHiddenAutofillTrap: -1,
        msSinceCredentialStorageRead: -1
      },
      'en'
    );
    expect(skimEn.isSensitiveLeak).toBe(true);
    expect(skimEn.reason).toContain('zero-plaintext');
  });
});
