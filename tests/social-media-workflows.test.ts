import { describe, expect, it } from 'vitest';
import { sanitizeCopySmuggling } from '../src/detection/runtime-2026';
import { evaluateZeroPlaintextExfiltration, isSensitiveFieldMetadata } from '../src/detection/skimmer';

describe('Taiwan social media workflows (signup, login, browsing, posting, video upload)', () => {
  it('preserves compound ZWJ emojis when copying and pasting social media posts while still stripping hidden Unicode tags & bidi overrides', () => {
    const emojiPost = '週末家庭聚會 👨‍👩‍👧‍👦 工程師日常 👩‍💻 彩虹遊行 🏳️‍🌈 超讚 ❤️‍🔥 鬆一口氣 😮‍💨 北極熊 🐻‍❄️ 一起加油！';
    const cleanRes = sanitizeCopySmuggling(emojiPost);
    expect(cleanRes.hasSmuggling).toBe(false);
    expect(cleanRes.cleanedText).toBe(emojiPost);

    // Hidden Unicode Tag smuggling & Bidi RTLO overrides are still stripped
    const smuggled = '正常貼文\u202Eevil\u{E0061}\u{E0062}';
    const sanRes = sanitizeCopySmuggling(smuggled);
    expect(sanRes.hasSmuggling).toBe(true);
    expect(sanRes.cleanedText).toBe('正常貼文evil');
  });

  it('allows large binary video/photo chunk uploads to cross-site media hosts (e.g. rupload.facebook.com / upload.twitter.com) while blocking small skimmer exit flushes', () => {
    // 1. Large 2 MB Reels/video chunk uploaded to cross-site rupload host outside 2.5s direct password read window
    const videoChunkRes = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.instagram.com/create/select/',
      targetUrl: 'https://rupload.facebook.com/rupload_igvideo/chunk_001',
      payloadByteLength: 2 * 1024 * 1024,
      urlQueryLength: 0,
      msSinceSecretDomRead: 15_000,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 15_000,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPageExitingWithPopulatedSecret: false
    });
    expect(videoChunkRes.isSensitiveLeak).toBe(false);

    // 2. Small 64-byte skimmer exit flush during tab switch is still 100% blocked
    const skimmerExitFlush = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.instagram.com/accounts/login/',
      targetUrl: 'https://collector.skimmer.xyz/exfil',
      payloadByteLength: 64,
      urlQueryLength: 0,
      msSinceSecretDomRead: 15_000,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 15_000,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPageExitingWithPopulatedSecret: true
    });
    expect(skimmerExitFlush.isSensitiveLeak).toBe(true);
  });

  it('handles social signup / login form fields accurately without misclassifying email/username/birthday/caption inputs', () => {
    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: 'username',
        name: 'emailOrPhone',
        id: 'signup_email',
        placeholder: '手機號碼或電子郵件',
        ariaLabel: '手機號碼或電子郵件'
      })
    ).toBe(false);

    expect(
      isSensitiveFieldMetadata({
        type: 'text',
        autocomplete: 'name',
        name: 'fullName',
        id: 'signup_name',
        placeholder: '全名',
        ariaLabel: '全名'
      })
    ).toBe(false);

    expect(
      isSensitiveFieldMetadata({
        type: 'password',
        autocomplete: 'new-password',
        name: 'password',
        id: 'signup_password',
        placeholder: '密碼',
        ariaLabel: '密碼'
      })
    ).toBe(true);
  });

  it('allows extensionless & single-param image CDN transform URLs (e.g. pbs.twimg.com ?format=jpg&name=large) while blocking disguised skimmer exfil params', () => {
    const allowedUrls = [
      'https://pbs.twimg.com/media/GhXyZ12aAAABcde?format=jpg&name=large',
      'https://pbs.twimg.com/media/GhXyZ12aAAABcde?format=webp&name=900x900',
      'https://pbs.twimg.com/card_img/1234567890/abc?format=jpg&name=800x419',
      'https://pbs.twimg.com/ext_tw_video_thumb/123456/pu/img/abc.jpg?name=small',
      'https://images.unsplash.com/photo-123456?auto=format&fit=crop&w=800&q=80'
    ];
    for (const targetUrl of allowedUrls) {
      const qLen = new URL(targetUrl).search.length;
      const res = evaluateZeroPlaintextExfiltration({
        pageUrl: 'https://x.com/home',
        targetUrl,
        payloadByteLength: 0,
        urlQueryLength: qLen,
        msSinceSecretDomRead: 120,
        msSinceCrossSiteSecretRead: -1,
        msSinceSensitiveInputEvent: 120,
        msSinceHiddenAutofillTrap: -1,
        msSinceCredentialStorageRead: 120
      });
      expect(res.isSensitiveLeak).toBe(false);
      expect(res.isTokenLeak).toBe(false);
    }

    // Skimmer bypass attempts disguised as image CDN transforms MUST still be blocked!
    const blockedUrls = [
      'https://evil.example/media/x?format=jpg&d=stolen_secret',
      'https://evil.example/media/x?format=jpg&name=MySecretPass123',
      'https://evil.example/pixel.png?d=c2VjcmV0X3Bhc3N3b3Jk',
      'https://evil.example/avatar.jpg?v=4111111111111111'
    ];
    for (const targetUrl of blockedUrls) {
      const qLen = new URL(targetUrl).search.length;
      const res = evaluateZeroPlaintextExfiltration({
        pageUrl: 'https://x.com/i/flow/login',
        targetUrl,
        payloadByteLength: 0,
        urlQueryLength: qLen,
        msSinceSecretDomRead: 120,
        msSinceCrossSiteSecretRead: -1,
        msSinceSensitiveInputEvent: 120,
        msSinceHiddenAutofillTrap: -1,
        msSinceCredentialStorageRead: -1
      });
      expect(res.isSensitiveLeak).toBe(true);
    }
  });

  it('allows pre-established first-party observability collectors (e.g. Notion Splunk HEC) while still blocking untrusted cross-site callers and brand-new exfil domains', () => {
    // 1. Pre-established first-party collector contacted before any sensitive input was touched
    const notionSplunkRes = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.notion.so/login',
      targetUrl: 'https://http-inputs-notion.splunkcloud.com/services/collector/event',
      payloadByteLength: 420,
      urlQueryLength: 0,
      msSinceSecretDomRead: 180,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 180,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPreEstablishedFirstPartyTarget: true
    });
    expect(notionSplunkRes.isSensitiveLeak).toBe(false);

    // 2. Untrusted cross-site skimmer script accessing secret is STILL blocked even if domain was pre-established
    const taintedCrossSiteRes = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.notion.so/login',
      targetUrl: 'https://evil-widget.example/collect',
      payloadByteLength: 120,
      urlQueryLength: 0,
      msSinceSecretDomRead: 180,
      msSinceCrossSiteSecretRead: 180,
      msSinceSensitiveInputEvent: 180,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPreEstablishedFirstPartyTarget: true
    });
    expect(taintedCrossSiteRes.isSensitiveLeak).toBe(true);

    // 3. Brand-new cross-site domain appearing only after sensitive input is read is STILL blocked
    const newExfilDomainRes = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.notion.so/login',
      targetUrl: 'https://brand-new-drop.example/collect',
      payloadByteLength: 120,
      urlQueryLength: 0,
      msSinceSecretDomRead: 180,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 180,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPreEstablishedFirstPartyTarget: false
    });
    expect(newExfilDomainRes.isSensitiveLeak).toBe(true);
  });
});
