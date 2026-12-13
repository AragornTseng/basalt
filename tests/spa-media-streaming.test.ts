import { describe, expect, it } from 'vitest';
import {
  evaluateZeroPlaintextExfiltration,
  isSensitiveFieldMetadata,
  isStaticMediaOrFontAssetUrl,
  isStreamingMediaSegmentUrl
} from '../src/detection/skimmer';

describe('SPA media CDN streaming compatibility and dead-drop taint hygiene', () => {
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

  it('identifies static media/font assets and streaming video segments without matching tracking pixels', () => {
    expect(
      isStaticMediaOrFontAssetUrl(
        'https://instagram.ftpe8-4.fna.fbcdn.net/v/t51.2885-15/469123_n.jpg?stp=dst-jpg_e35&_nc_ht=instagram.ftpe8-4.fna.fbcdn.net&oh=00_AYB&oe=676A1234'
      )
    ).toBe(true);
    expect(
      isStreamingMediaSegmentUrl(
        'https://instagram.ftpe8-4.fna.fbcdn.net/o1/v/t2/f2/m86/AQN12345.mp4?efg=eyJ2ZW5jb2RlX3RhZyI6InZ0cyJ9&bytestart=0&byteend=524287'
      )
    ).toBe(true);

    // Tracking pixels and subtitle/stylesheet beacons must never be treated as exempt media segments
    expect(isStaticMediaOrFontAssetUrl('https://collect.skimmer.xyz/pixel.gif?d=a8f9c0123b4e5f607182')).toBe(false);
    expect(isStaticMediaOrFontAssetUrl('https://collect.skimmer.xyz/beacon.png?d=a8f9c0123b4e5f607182')).toBe(false);
    expect(isStaticMediaOrFontAssetUrl('https://evil.example/sub.vtt?otp=884920')).toBe(false);
    expect(isStaticMediaOrFontAssetUrl('https://evil.example/leak.css?nhi=000098765432')).toBe(false);
  });

  it('allows MSE byte-range video segment GETs and post-navigation relayed CDN photo/video GETs', () => {
    // 1. MSE byte-range video GET (`Range: bytes=0-524287`, 0 body/custom headers, no third-party stack taint)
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

    // 2. Relayed storage read on post-login feed loading cross-domain CDN photos (.jpg / .webp)
    const relayedPhoto = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://www.instagram.com/',
      targetUrl:
        'https://instagram.ftpe8-1.fna.fbcdn.net/v/t51.2885-15/469999_n.jpg?stp=dst-jpg_e35&_nc_ht=instagram.ftpe8-1.fna.fbcdn.net&oh=00_AYB&oe=676A1234',
      payloadByteLength: 0,
      urlQueryLength: 108,
      msSinceSecretDomRead: 80,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: -1,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: 10,
      isRelayedOnlySecretRead: true
    });
    expect(relayedPhoto.isSensitiveLeak).toBe(false);
    expect(relayedPhoto.isTokenLeak).toBe(false);
  });

  it('still blocks dead-drop POST exfiltration, custom-header GET smuggling, and direct pixel beacons', () => {
    // Relayed storage dead-drop POST (`payloadByteLength > 0` to collector endpoint) must remain blocked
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

    // Direct secret read + GIF/JPG query exfiltration without byte-range header must remain blocked
    const directImgBeacon = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://shop.example.com/checkout',
      targetUrl: 'https://collect.skimmer.xyz/img.jpg?cc=4532111122228899',
      payloadByteLength: 0,
      urlQueryLength: 20,
      msSinceSecretDomRead: 35,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 200,
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isRelayedOnlySecretRead: false,
      hasValidatedByteRangeHeader: false
    });
    expect(directImgBeacon.isSensitiveLeak).toBe(true);
  });
});
