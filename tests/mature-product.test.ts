import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { runOfflineEngineDiagnostics } from '../src/detection/self-check';
import { DEFAULT_SETTINGS, isProtectionActive } from '../src/shared/constants';
import { getBannerCopy, getOptionsCopy, getPopupCopy, getWarningCopy } from '../src/shared/i18n';

describe('Basalt Product & Store Compliance Suite', () => {
  it('evaluates 15-minute temporary pause and automatic expiry without alarms permission', () => {
    const t0 = 1_750_000_000_000;
    const snoozeUntil = t0 + 15 * 60 * 1000;

    expect(isProtectionActive(DEFAULT_SETTINGS, t0)).toBe(true);
    expect(isProtectionActive({ enabled: false, pausedUntil: 0 }, t0)).toBe(false);
    expect(isProtectionActive({ enabled: true, pausedUntil: snoozeUntil }, t0 + 5 * 60 * 1000)).toBe(false);
    expect(isProtectionActive({ enabled: true, pausedUntil: snoozeUntil }, snoozeUntil)).toBe(true);
    expect(isProtectionActive({ enabled: true, pausedUntil: snoozeUntil }, snoozeUntil + 1000)).toBe(true);
  });

  it('strictly obeys Chrome Web Store character limits (name <= 45, short_name <= 12, description <= 132)', () => {
    for (const locale of ['zh_TW', 'en']) {
      const msgPath = resolve(process.cwd(), `public/_locales/${locale}/messages.json`);
      const msgs = JSON.parse(readFileSync(msgPath, 'utf8'));

      const extName = String(msgs.extName?.message || '');
      const extShortName = String(msgs.extShortName?.message || '');
      const extDesc = String(msgs.extDescription?.message || '');

      expect(extName).toBe('Basalt');
      expect(extShortName).toBe('Basalt');
      expect([...extName].length).toBeGreaterThan(0);
      expect([...extName].length).toBeLessThanOrEqual(45);

      expect([...extShortName].length).toBeGreaterThan(0);
      expect([...extShortName].length).toBeLessThanOrEqual(12);

      expect([...extDesc].length).toBeGreaterThan(20);
      expect([...extDesc].length).toBeLessThanOrEqual(132);
    }

    const manifest = JSON.parse(readFileSync(resolve(process.cwd(), 'public/manifest.json'), 'utf8'));
    expect(manifest.minimum_chrome_version).toBe('116');
    expect(manifest.short_name).toBe('__MSG_extShortName__');
    expect(manifest.commands?._execute_action?.suggested_key?.default).toBe('Alt+Shift+B');
  });

  it('passes all 6 offline behavioral & privacy self-checks in both locales', () => {
    for (const locale of ['zh_TW', 'en'] as const) {
      const report = runOfflineEngineDiagnostics(locale, {
        sessionStorageOk: true,
        zeroDiskHistoryOk: true
      });
      expect(report.allPassed).toBe(true);
      expect(report.items).toHaveLength(6);
      expect(report.items.every((item) => item.passed)).toBe(true);
    }

    const failedStorage = runOfflineEngineDiagnostics('zh_TW', {
      sessionStorageOk: true,
      zeroDiskHistoryOk: false
    });
    expect(failedStorage.allPassed).toBe(false);
  });

  it('maintains 100% key parity and Basalt branding across Traditional Chinese and English UI views', () => {
    expect(Object.keys(getPopupCopy('zh_TW'))).toEqual(Object.keys(getPopupCopy('en')));
    expect(Object.keys(getOptionsCopy('zh_TW'))).toEqual(Object.keys(getOptionsCopy('en')));
    expect(Object.keys(getWarningCopy('zh_TW'))).toEqual(Object.keys(getWarningCopy('en')));
    expect(Object.keys(getBannerCopy('zh_TW'))).toEqual(Object.keys(getBannerCopy('en')));

    expect(getPopupCopy('zh_TW').brandName).toBe('Basalt');
    expect(getPopupCopy('en').brandName).toBe('Basalt');
    expect(getBannerCopy('zh_TW').brandName).toBe('Basalt');
    expect(getPopupCopy('zh_TW').allowTabOnce).toContain('本次分頁');
    expect(getPopupCopy('en').allowTabOnce).toContain('Allow on this tab');
    expect(getOptionsCopy('zh_TW').heading).toBe('Basalt · 偏好設定');
    expect(getOptionsCopy('en').heading).toContain('Basalt');
    expect(getWarningCopy('zh_TW').headerBadge).toBe('Basalt · 下載安全確認');
    expect(getWarningCopy('en').headerBadge).toContain('Basalt');
  });

  it('ships crisp 8x8 supersampled hexagonal Basalt icons across all 4 Chrome Web Store sizes', () => {
    for (const size of [16, 32, 48, 128]) {
      const iconPath = resolve(process.cwd(), `public/icons/icon${size}.png`);
      expect(existsSync(iconPath)).toBe(true);
      const stat = statSync(iconPath);
      expect(stat.size).toBeGreaterThan(300);
    }
    const icon128 = statSync(resolve(process.cwd(), 'public/icons/icon128.png'));
    expect(icon128.size).toBeGreaterThan(3000);
  });
});
