import { describe, expect, it } from 'vitest';
import { hasDeceptiveMediaCaptureText } from '../src/detection/fake-overlay';
import {
  analyzeLocalNetworkProbe,
  analyzeSaveFilePickerRequest,
  shouldBlockComputeHijacking
} from '../src/detection/runtime-2026';
import {
  evaluateZeroPlaintextExfiltration,
  inspectWebRtcIceExfiltration
} from '../src/detection/skimmer';

describe('Runtime Bypass & Extended Behavioral Attack Surface Defenses', () => {
  it('blocks WebRTC TURN/STUN covert exfiltration channels after sensitive form activity while allowing normal video calls', () => {
    // 1. Magecart WebRTC TURN username payload exfiltration
    const turnExfil = inspectWebRtcIceExfiltration({
      pageUrl: 'https://shop.example.com.tw/checkout',
      iceServers: [
        {
          urls: 'turn:relay.skimmer-c2.xyz:443?transport=tcp',
          username: 'enc_4111_1111_1111_1111_1228_999',
          credential: 'x'
        }
      ],
      hasPopulatedSensitiveField: true,
      msSinceSecretDomRead: 35,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 500
    });
    expect(turnExfil.shouldBlock).toBe(true);
    expect(turnExfil.targetHost).toBe('relay.skimmer-c2.xyz');

    // 2. Benign WebRTC video call (no sensitive fields touched)
    const benignCall = inspectWebRtcIceExfiltration({
      pageUrl: 'https://meet.example.com/room-123',
      iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
      hasPopulatedSensitiveField: false,
      msSinceSecretDomRead: -1,
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: -1
    });
    expect(benignCall.shouldBlock).toBe(false);
  });

  it('blocks delayed page-exit / unload skimmer flushes while allowing normal foreground browsing', () => {
    const exitFlush = evaluateZeroPlaintextExfiltration({
      pageUrl: 'https://shop.example.com/login',
      targetUrl: 'https://evil-beacon.xyz/collect',
      payloadByteLength: 42,
      urlQueryLength: 0,
      msSinceSecretDomRead: -1, // Keylogger never read .value!
      msSinceCrossSiteSecretRead: -1,
      msSinceSensitiveInputEvent: 18_000, // User finished typing 18s ago (> 2s window)
      msSinceHiddenAutofillTrap: -1,
      msSinceCredentialStorageRead: -1,
      isPageExitingWithPopulatedSecret: true
    });
    expect(exitFlush.isSensitiveLeak).toBe(true);
  });

  it('blocks DNS-rebinding probes targeting local daemon ports even when hostname appears same-site', () => {
    const rebindProbe = analyzeLocalNetworkProbe({
      pageHostname: 'rebind.attacker.xyz',
      pagePort: 443,
      targetUrl: 'http://rebind.attacker.xyz:11434/api/tags',
      distinctLocalTargetsCount: 1
    });
    expect(rebindProbe.shouldBlock).toBe(true);
    expect(rebindProbe.targetHostPort).toBe('rebind.attacker.xyz:11434');

    // Normal same-port HTTPS API call must never be flagged
    const normalApi = analyzeLocalNetworkProbe({
      pageHostname: 'app.example.com',
      pagePort: 443,
      targetUrl: 'https://app.example.com/api/v1/items',
      distinctLocalTargetsCount: 0
    });
    expect(normalApi.shouldBlock).toBe(false);
  });

  it('blocks showSaveFilePicker direct-to-disk executable droppers while allowing benign document saves', () => {
    expect(
      analyzeSaveFilePickerRequest({ suggestedName: 'Subtitle_Fix.bat' }, 0, 'en').shouldBlock
    ).toBe(true);

    expect(
      analyzeSaveFilePickerRequest(
        {
          suggestedName: 'certificate',
          types: [{ description: 'Updater', accept: { 'application/octet-stream': ['.hta', '.lnk'] } }]
        },
        0
      ).shouldBlock
    ).toBe(true);

    expect(
      analyzeSaveFilePickerRequest({ suggestedName: 'notes.md' }, 45).shouldBlock
    ).toBe(true);

    expect(
      analyzeSaveFilePickerRequest(
        {
          suggestedName: 'diagram.png',
          types: [{ description: 'PNG Image', accept: { 'image/png': ['.png'] } }]
        },
        0
      ).shouldBlock
    ).toBe(false);
  });

  it('detects coerced screen-recording and camera verification lures without flagging normal pages', () => {
    expect(
      hasDeceptiveMediaCaptureText('請點擊「允許」開啟視訊鏡頭以進行年齡驗證並繼續觀看高清影片')
    ).toBe(true);
    expect(
      hasDeceptiveMediaCaptureText('Click Allow to share screen and verify age 18+ to unlock HD playback')
    ).toBe(true);
    expect(hasDeceptiveMediaCaptureText('線上會議室已準備就緒，點擊下方圖示加入通話')).toBe(false);
  });

  it('blocks background hidden-tab or high-risk-tab WASM/WebGPU multi-worker cryptojacking without hurting foreground apps', () => {
    // Hidden pop-under tab running 4 workers + WASM -> BLOCK
    expect(
      shouldBlockComputeHijacking({
        workerCount: 4,
        wasmOrWebGpuUsed: true,
        isHiddenTab: true,
        tabRiskScore: 0
      })
    ).toBe(true);

    // High-risk malvertising tab running 3 workers + WebGPU -> BLOCK
    expect(
      shouldBlockComputeHijacking({
        workerCount: 3,
        wasmOrWebGpuUsed: true,
        isHiddenTab: false,
        tabRiskScore: 50
      })
    ).toBe(true);

    // Clean foreground web app (e.g. Figma / photo editor) running 6 workers + WASM -> ALLOW
    expect(
      shouldBlockComputeHijacking({
        workerCount: 6,
        wasmOrWebGpuUsed: true,
        isHiddenTab: false,
        tabRiskScore: 0
      })
    ).toBe(false);
  });
});
