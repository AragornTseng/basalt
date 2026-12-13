import { describe, expect, it } from 'vitest';
import { analyzeClipboardSwap } from '../src/detection/clickfix';
import { analyzeOverlay, hasDeceptiveNotificationText } from '../src/detection/fake-overlay';
import { isSensitiveFieldMetadata, type FieldMetadata } from '../src/detection/skimmer';

function meta(partial: Partial<FieldMetadata>): FieldMetadata {
  return {
    type: partial.type ?? 'text',
    autocomplete: partial.autocomplete ?? '',
    name: partial.name ?? '',
    id: partial.id ?? '',
    placeholder: partial.placeholder ?? '',
    ariaLabel: partial.ariaLabel ?? ''
  };
}

describe('v1.8.8 Wave-8 Taiwan Top Websites Localization & Compatibility (IG/Threads/Dcard/Bahamut/Shopee/Momo/PTT)', () => {
  it('recognizes Taiwan checkout & e-gov sensitive labels while sparing taxId, mobile barcode, voucher & pickup codes', () => {
    const twSensitive = [
      { placeholder: '請輸入卡片背面末三碼' },
      { ariaLabel: '健保卡號' },
      { placeholder: '請輸入居留證號' },
      { placeholder: '金融卡號' },
      { placeholder: '退款匯款帳號' },
      { ariaLabel: 'ATM轉帳帳號' }
    ];
    for (const m of twSensitive) {
      expect(isSensitiveFieldMetadata(meta(m)), `expected TW sensitive: ${JSON.stringify(m)}`).toBe(true);
    }

    const twBenign = [
      { name: 'taxId', placeholder: '請輸入統一編號（選填）' },
      { name: 'mobileBarcode', placeholder: '手機條碼載具 /AB12345' },
      { name: 'voucherCode', placeholder: '請輸入優惠碼或折扣碼' },
      { name: 'pickupCode', placeholder: '超商取貨編號' },
      { name: 'bookingRef', placeholder: '高鐵訂位代號' }
    ];
    for (const m of twBenign) {
      expect(isSensitiveFieldMetadata(meta(m)), `expected TW benign: ${JSON.stringify(m)}`).toBe(false);
    }
  });

  it('protects parenthesized Taiwan bank-code ATM accounts like (822) 9102-4455-6677 while allowing normalization', () => {
    expect(analyzeClipboardSwap('(822) 9102-4455-6677', '822910244556677').isSwapped).toBe(false);
    expect(analyzeClipboardSwap('(822) 9102-4455-6677', '910244556677').isSwapped).toBe(false);
    expect(analyzeClipboardSwap('(822) 9102-4455-6677', '(013) 8888-7777-6666').isSwapped).toBe(true);
    expect(analyzeClipboardSwap('(004) 98765432101234', '812-1111-2222-3333').isSwapped).toBe(true);
  });

  it('never false-positives Dcard / PTT legal Taiwan 18+ age-gate modals', () => {
    const dcardAgeGate =
      '本網站已依台灣網站內容分級規定處理。此區域為限制級，未滿十八歲者不得瀏覽。請問您是否已年滿 18 歲？ 我已年滿 18 歲 / 未滿 18 歲';
    const overlayRes = analyzeOverlay({
      text: dcardAgeGate,
      coversViewportRatio: 0.85,
      zIndex: 9999,
      hasDownloadAction: false,
      hasCopyAction: false
    });
    expect(overlayRes.shouldBlock).toBe(false);
    expect(hasDeceptiveNotificationText(dcardAgeGate)).toBe(false);
  });
});
