import { describe, expect, it } from 'vitest';
import { evaluateDownloadRisk } from '../src/detection/download-risk';

describe('Pure Behavioral & Structural Download Gate', () => {
  it('pauses cross-origin archive download when originating tab exhibited watering-hole behavior', () => {
    const res = evaluateDownloadRisk({
      filename: 'BrowserPatch_2026.zip',
      downloadUrl: 'https://cdn-stage.other-host.xyz/BrowserPatch_2026.zip',
      pageUrl: 'https://victim-site.com.tw/news',
      tabRiskScore: 50
    });
    expect(res.shouldPause).toBe(true);
    expect(res.score).toBeGreaterThanOrEqual(80);
  });

  it('pauses media double-extension masquerading (.mp4.exe)', () => {
    const res = evaluateDownloadRisk({
      filename: 'HD_Video_1080p.mp4.exe',
      downloadUrl: 'https://files.host.xyz/HD_Video_1080p.mp4.exe',
      pageUrl: 'https://files.host.xyz/watch/123',
      tabRiskScore: 0
    });
    expect(res.shouldPause).toBe(true);
    expect(res.score).toBeGreaterThanOrEqual(85);
  });

  it('pauses executable/APK synthesized in memory via Blob URL', () => {
    const res = evaluateDownloadRisk({
      filename: 'PlayerSetup.apk',
      downloadUrl: 'blob:https://stream-site.xyz/abcd-1234',
      pageUrl: 'https://stream-site.xyz/v/1',
      tabRiskScore: 0,
      isBlobOrData: true
    });
    expect(res.shouldPause).toBe(true);
  });

  it('pauses RTLO Unicode filename reversal spoofing immediately', () => {
    const res = evaluateDownloadRisk({
      filename: 'report_\u202Efdp.exe',
      downloadUrl: 'https://example.com/report.exe',
      pageUrl: 'https://example.com/',
      tabRiskScore: 0
    });
    expect(res.shouldPause).toBe(true);
  });

  it('allows normal PDF and clean same-site archive downloads with zero friction', () => {
    const pdf = evaluateDownloadRisk({
      filename: 'Q4_Financial_Report.pdf',
      downloadUrl: 'https://company.com.tw/docs/Q4_Financial_Report.pdf',
      pageUrl: 'https://company.com.tw/portal',
      tabRiskScore: 0
    });
    expect(pdf.shouldPause).toBe(false);
    expect(pdf.score).toBe(0);

    const benignZip = evaluateDownloadRisk({
      filename: 'design-assets-2026.zip',
      downloadUrl: 'https://company.com.tw/files/design-assets-2026.zip',
      pageUrl: 'https://company.com.tw/projects',
      tabRiskScore: 0
    });
    expect(benignZip.shouldPause).toBe(false);
  });
});
