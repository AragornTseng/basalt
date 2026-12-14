import { describe, expect, it } from 'vitest';
import { analyzeClipboardPayload } from '../src/detection/clickfix';
import { analyzeOverlay, hasDeceptiveHardwareText, hasHostageLockerPageCues } from '../src/detection/fake-overlay';
import { analyzeLocalNetworkProbe } from '../src/detection/runtime-2026';
import {
  evaluateZeroPlaintextExfiltration,
  isBenignFirstPartyCdnMediaGet,
  isSensitiveFieldMetadata,
  isStaticMediaOrFontAssetUrl,
  isStreamingMediaSegmentUrl
} from '../src/detection/skimmer';

describe('SPA media CDN streaming and everyday browsing UX compatibility', () => {
  it('excludes non-text slider/file/date controls from matching sensitive field metadata', () => {
    const nonTextTypes = ['range', 'file', 'color', 'date', 'datetime-local', 'month', 'week', 'time', 'image', 'reset'];
    for (const type of nonTextTypes) {
      expect(
        isSensitiveFieldMetadata({
          type,
          autocomplete: '',
          name: 'video_scrubber',
          id: 'jsc_c_1a_cvc',
          placeholder: '',
          ariaLabel: 'Seek slider'
        })
      ).toBe(false);
    }
  });

  it('identifies static media/font assets and multi-parameter signed CDN photos without matching tracking pixels', () => {
    const igPhoto =
      'https://instagram.ftpe8-4.fna.fbcdn.net/v/t51.2885-15/469123_n.jpg?stp=dst-jpg_e35&_nc_ht=instagram.ftpe8-4.fna.fbcdn.net&oh=00_AYB&oe=676A1234';
    const igVideo =
      'https://instagram.ftpe8-4.fna.fbcdn.net/o1/v/t2/f2/m86/AQN12345.mp4?efg=eyJ2ZW5jb2RlX3RhZyI6InZ0cyJ9&bytestart=0&byteend=524287';

    expect(isStaticMediaOrFontAssetUrl(igPhoto)).toBe(true);
    expect(isBenignFirstPartyCdnMediaGet(igPhoto)).toBe(true);
    expect(isStreamingMediaSegmentUrl(igVideo)).toBe(true);
    expect(isBenignFirstPartyCdnMediaGet('https://fonts.gstatic.com/s/inter/v18/font.woff2?v=2026')).toBe(true);

    // Single-parameter image beacons and GIF/PNG/VTT/CSS beacons must never be exempted
    expect(isBenignFirstPartyCdnMediaGet('https://collect.skimmer.xyz/img.jpg?cc=4532111122228899')).toBe(false);
    expect(isStaticMediaOrFontAssetUrl('https://collect.skimmer.xyz/pixel.gif?d=a8f9c0123b4e5f607182')).toBe(false);
    expect(isStaticMediaOrFontAssetUrl('https://collect.skimmer.xyz/beacon.png?d=a8f9c0123b4e5f607182')).toBe(false);
    expect(isStaticMediaOrFontAssetUrl('https://evil.example/sub.vtt?otp=884920')).toBe(false);
    expect(isStaticMediaOrFontAssetUrl('https://evil.example/leak.css?nhi=000098765432')).toBe(false);
  });

  it('allows MSE video segments, signed multi-param CDN photos during direct read, and background-tab media streaming', () => {
    const mseChunk = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.instagram.com/reels/C9xyz/',
      targetUrl:
        'https://instagram.ftpe8-4.fna.fbcdn.net/o1/v/t2/f2/m86/AQN987654.mp4?efg=eyJ2ZW5jb2RlIjoiMSJ9&_nc_ht=instagram.ftpe8-4.fna.fbcdn.net&oh=00_AYC&oe=6768ABCD',
      payloadByteLength: 0,
      urlQueryLength: 112,
      msSinceSecretDomRead: 120,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 800,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      hasValidatedByteRangeHeader: true
    });
    expect(mseChunk.isSensitiveLeak).toBe(false);

    // Direct read window (e.g. autofill hydration) loading signed multi-param CDN photo
    const directSignedPhoto = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.instagram.com/',
      targetUrl:
        'https://instagram.ftpe8-1.fna.fbcdn.net/v/t51.2885-15/469999_n.jpg?stp=dst-jpg_e35&_nc_ht=instagram.ftpe8-1.fna.fbcdn.net&oh=00_AYB&oe=676A1234',
      payloadByteLength: 0,
      urlQueryLength: 108,
      msSinceSecretDomRead: 40,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 50,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: 10,
      isRelayedOnlySecretRead: false
    });
    expect(directSignedPhoto.isSensitiveLeak).toBe(false);
    expect(directSignedPhoto.isTokenLeak).toBe(false);

    // Tab switch / pagehide transition while audio/video stream fetches next MP4/M3U8 chunk
    const exitStreamChunk = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.youtube.com/watch?v=abc',
      targetUrl: 'https://rr2---sn-un57sn7e.googlevideo.com/videoplayback.m4s?expire=1799999999&ei=abc&itag=137',
      payloadByteLength: 0,
      urlQueryLength: 52,
      msSinceSecretDomRead: -1,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: -1,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPageExitingWithPopulatedSecret: true
    });
    expect(exitStreamChunk.isSensitiveLeak).toBe(false);
  });

  it('still blocks dead-drop POST exfiltration, single-param JPG query beacons, and third-party tainted reads', () => {
    const deadDropPost = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://shop.example.com/thank-you',
      targetUrl: 'https://collect.skimmer.xyz/drop',
      payloadByteLength: 32,
      urlQueryLength: 0,
      msSinceSecretDomRead: 40,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: -1,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isRelayedOnlySecretRead: true
    });
    expect(deadDropPost.isSensitiveLeak).toBe(true);

    const directImgBeacon = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://shop.example.com/checkout',
      targetUrl: 'https://collect.skimmer.xyz/img.jpg?cc=4532111122228899',
      payloadByteLength: 0,
      urlQueryLength: 20,
      msSinceSecretDomRead: 35,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 200,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1
    });
    expect(directImgBeacon.isSensitiveLeak).toBe(true);
  });

  it('allows single local smart-card / font helper connection (e.g. Taiwan citizen card :61161) while blocking multi-port scans & AI daemons', () => {
    const smartCardHelper = analyzeLocalNetworkProbe({
      pageHostname: 'efile.tax.nat.gov.tw',
      pagePort: 443,
      targetUrl: 'http://127.0.0.1:61161/pkcs11/slot',
      distinctLocalTargetsCount: 1
    });
    expect(smartCardHelper.shouldBlock).toBe(false);

    const ollamaProbe = analyzeLocalNetworkProbe({
      pageHostname: 'blog.example.com',
      pagePort: 443,
      targetUrl: 'http://127.0.0.1:11434/api/tags',
      distinctLocalTargetsCount: 1
    });
    expect(ollamaProbe.shouldBlock).toBe(true);

    const multiPortScan = analyzeLocalNetworkProbe({
      pageHostname: 'blog.example.com',
      pagePort: 443,
      targetUrl: 'http://127.0.0.1:8003/status',
      distinctLocalTargetsCount: 3
    });
    expect(multiPortScan.shouldBlock).toBe(true);
  });

  it('allows modern developer CLI commands without warnings', () => {
    for (const cmd of [
      'bun install --frozen-lockfile',
      'gh release view v1.9.8',
      'wrangler deploy --env production',
      'winget install Microsoft.VisualStudioCode'
    ]) {
      const res = analyzeClipboardPayload(cmd);
      expect(res.suspicious).toBe(false);
      expect(res.shouldBlock).toBe(false);
    }
  });

  it('distinguishes account-recovery email/username lookup inputs on /reset_password from actual password inputs', () => {
    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: 'username',
        name: 'reset_password_lookup',
        id: 'reset_password_account',
        placeholder: '電子郵件、電話或用戶名稱',
        ariaLabel: '電子郵件、電話或用戶名稱'
      })
    ).toBe(false);

    expect(
      isSensitiveFieldMetadata({
        type: 'email',
        autocomplete: 'email',
        name: 'reset_password_email',
        id: 'forgot_password_email',
        placeholder: 'Email, phone, or username',
        ariaLabel: 'Email'
      })
    ).toBe(false);

    // Actual new-password entry fields must still be treated as sensitive secrets
    expect(
      isSensitiveFieldMetadata({
        type: 'password',
        autocomplete: 'new-password',
        name: 'reset_password_new',
        id: 'new_password_input',
        placeholder: '輸入新密碼',
        ariaLabel: '輸入新密碼'
      })
    ).toBe(true);

    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: '',
        name: 'reset_password_field',
        id: 'new_pwd',
        placeholder: '請輸入新密碼',
        ariaLabel: 'New password'
      })
    ).toBe(true);
  });

  it('prevents false positives on Kanban UI card inputs, CAPTCHA boxes, signed PNG/SVG assets, and Windows/System Update articles', () => {
    // Kanban / Trello / Jira card title input must never be misclassified as a credit-card input
    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: '',
        name: 'card',
        id: 'kanban-card',
        placeholder: 'Add a card title',
        ariaLabel: 'Add card'
      })
    ).toBe(false);

    // Real credit card input without autocomplete still matches
    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: '',
        name: 'billing',
        id: 'payment-field',
        placeholder: 'Card number',
        ariaLabel: 'Card number'
      })
    ).toBe(true);

    // Image/text CAPTCHA verification input must not lock cross-site verification endpoints
    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: '',
        name: 'captcha_verify_code',
        id: 'captcha_input',
        placeholder: '請輸入圖形驗證碼',
        ariaLabel: '圖形驗證碼'
      })
    ).toBe(false);

    // Multi-param signed CDN PNG/SVG icons allowed during login hydration while single-param PNG beacons stay blocked
    expect(
      isBenignFirstPartyCdnMediaGet(
        'https://static.cdn.example.com/ui/avatar.png?stp=dst-png&_nc_ht=cdn&oh=00_AYB&oe=676A1234'
      )
    ).toBe(true);
    expect(isBenignFirstPartyCdnMediaGet('https://collect.skimmer.xyz/beacon.png?d=a8f9c0123b4e5f607182')).toBe(
      false
    );

    // Changelogs or IT articles mentioning "Windows update" / "System update" must not break print/beforeunload/modals
    expect(hasHostageLockerPageCues('Release Notes: System Update v2.4 — fixed dark mode after Windows update.')).toBe(
      false
    );
    expect(hasDeceptiveHardwareText('After the latest Windows update, connect your controller via Bluetooth.')).toBe(
      false
    );
    const changelogModal = analyzeOverlay({
      text: 'System Update v2.4 Changelog: Improved performance on Windows Update 26H1 and Chrome 134.',
      coversViewportRatio: 0.45,
      zIndex: 1200,
      hasDownloadAction: false,
      hasCopyAction: false
    });
    expect(changelogModal.suspicious).toBe(false);
    expect(changelogModal.shouldBlock).toBe(false);
  });
});
