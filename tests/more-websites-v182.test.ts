import { describe, expect, it } from 'vitest';
import { analyzeClipboardSwap } from '../src/detection/clickfix';
import { evaluateDownloadRisk } from '../src/detection/download-risk';
import {
  hasDeceptiveHardwareText,
  hasDeceptiveMediaCaptureText
} from '../src/detection/fake-overlay';
import { isSensitiveFieldMetadata } from '../src/detection/skimmer';

describe('v1.8.2 Extended 20-Website Ecosystem Precision & Protection Matrix', () => {
  it('protects OTP, Passport/National ID, API Keys, and Web3 Seed Phrases without flagging postal/promo codes', () => {
    const empty = { type: 'text', autocomplete: '', name: '', id: '', placeholder: '', ariaLabel: '' };

    // Must protect high-value everyday fields across banking, travel, e-gov, AI BYOK, and Web3
    expect(isSensitiveFieldMetadata({ ...empty, name: 'sms_otp' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...empty, placeholder: '請輸入簡訊驗證碼' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...empty, name: 'passport_no' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...empty, id: 'national_id', placeholder: '身分證字號' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...empty, name: 'openai_api_key' })).toBe(true);
    expect(isSensitiveFieldMetadata({ ...empty, name: 'seed_phrase', placeholder: '12-word mnemonic' })).toBe(true);

    // Must NEVER false-positive on benign checkout/address/coupon codes
    expect(isSensitiveFieldMetadata({ ...empty, name: 'postal_code' })).toBe(false);
    expect(isSensitiveFieldMetadata({ ...empty, name: 'zip_code' })).toBe(false);
    expect(isSensitiveFieldMetadata({ ...empty, name: 'promo_code' })).toBe(false);
    expect(isSensitiveFieldMetadata({ ...empty, name: 'coupon_code' })).toBe(false);
    expect(isSensitiveFieldMetadata({ ...empty, name: 'country_code' })).toBe(false);
  });

  it('blocks domestic ATM bank account & IBAN clipboard swaps while allowing hyphen/space formatting', () => {
    // Legitimate bank/checkout copy button stripping hyphens ("822-1045-8899-1234" -> "822104588991234" or "104588991234")
    expect(analyzeClipboardSwap('822-1045-8899-1234', '822104588991234').isSwapped).toBe(false);
    expect(analyzeClipboardSwap('822-1045-8899-1234', '104588991234').isSwapped).toBe(false);
    expect(
      analyzeClipboardSwap('DE89 3704 0044 0532 0130 00', 'DE89370400440532013000').isSwapped
    ).toBe(false);

    // Malicious bank account / IBAN replacement attack
    expect(analyzeClipboardSwap('822-1045-8899-1234', '013-9999-7777-6666').isSwapped).toBe(true);
    expect(analyzeClipboardSwap('00412345678901', '81298765432109').isSwapped).toBe(true);
    expect(
      analyzeClipboardSwap('DE89 3704 0044 0532 0130 00', 'GB29 NWBK 6016 1331 9268 19').isSwapped
    ).toBe(true);
  });

  it('allows Google Meet / Zoom / Telehealth camera & screen-share prompts while blocking 18+ / unlock webcam coercion', () => {
    expect(
      hasDeceptiveMediaCaptureText('線上看診會議室已準備就緒：點擊「允許」開啟視訊鏡頭與麥克風，或點擊分享螢幕畫面')
    ).toBe(false);
    expect(
      hasDeceptiveMediaCaptureText('Click Allow to use your camera and microphone, or Share Screen to present slides')
    ).toBe(false);

    expect(
      hasDeceptiveMediaCaptureText('請點擊「允許」開啟視訊鏡頭以進行滿 18 歲年齡驗證並解鎖觀看影片')
    ).toBe(true);
    expect(
      hasDeceptiveMediaCaptureText('Click Allow to share screen to verify you are not a robot and continue')
    ).toBe(true);
  });

  it('allows VIA / Keychron / Arduino WebUSB & WebHID configurators while blocking fake driver-error BadUSB lures', () => {
    expect(
      hasDeceptiveHardwareText('VIA Keyboard Configurator — Connect USB Device to customize QMK keymaps')
    ).toBe(false);
    expect(
      hasDeceptiveHardwareText('連線 USB 鍵盤裝置以設定按鍵映射與巨集')
    ).toBe(false);

    expect(
      hasDeceptiveHardwareText('系統警告：偵測到 USB 音效驅動程式異常損毀，請連線裝置以修復')
    ).toBe(true);
    expect(
      hasDeceptiveHardwareText('Please connect your USB keyboard device to verify you are human and unlock')
    ).toBe(true);
  });

  it('allows clean zero-prior-risk Web App .svg and .zip Blob exports while pausing double-extension & risky-tab smuggling', () => {
    const cleanZip = evaluateDownloadRisk({
      filename: 'Notion_Workspace_Backup.zip',
      downloadUrl: 'blob:https://notion.example/1111-2222',
      pageUrl: 'https://notion.example/page',
      tabRiskScore: 0,
      isBlobOrData: true,
      recentBlobTrigger: true
    });
    expect(cleanZip.shouldPause).toBe(false);

    const cleanSvg = evaluateDownloadRisk({
      filename: 'flowchart.svg',
      downloadUrl: 'blob:https://excalidraw.example/3333-4444',
      pageUrl: 'https://excalidraw.example/',
      tabRiskScore: 0,
      isBlobOrData: true,
      recentBlobTrigger: true
    });
    expect(cleanSvg.shouldPause).toBe(false);

    const smuggledHtml = evaluateDownloadRisk({
      filename: 'Tax_Refund_2026.pdf.html',
      downloadUrl: 'blob:https://egov-portal.example/5555',
      pageUrl: 'https://egov-portal.example/',
      tabRiskScore: 0,
      isBlobOrData: true
    });
    expect(smuggledHtml.shouldPause).toBe(true);
  });
});
