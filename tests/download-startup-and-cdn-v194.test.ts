import { describe, expect, it } from 'vitest';
import { isFreshActiveDownloadItem } from '../src/background/download-gate';
import { evaluateDownloadRisk } from '../src/detection/download-risk';

describe('Download Gate — Startup History Replay Filter & Cross-CDN Installer Calibration', () => {
  it('ignores historical chrome://downloads items re-emitted by chrome.downloads.onCreated on browser startup', () => {
    const now = Date.parse('2026-12-14T02:35:00.000Z');

    expect(
      isFreshActiveDownloadItem(
        {
          state: 'complete',
          paused: false,
          startTime: '2026-12-10T10:00:00.000Z',
          endTime: '2026-12-10T10:03:00.000Z'
        },
        now
      )
    ).toBe(false);

    expect(
      isFreshActiveDownloadItem(
        {
          state: 'in_progress',
          paused: true,
          startTime: '2026-12-13T20:00:00.000Z'
        },
        now
      )
    ).toBe(false);

    expect(
      isFreshActiveDownloadItem(
        {
          state: 'in_progress',
          paused: false,
          startTime: '2026-12-13T23:00:00.000Z'
        },
        now
      )
    ).toBe(false);

    expect(
      isFreshActiveDownloadItem(
        {
          state: 'in_progress',
          paused: false,
          startTime: '2026-12-14T02:34:58.000Z'
        },
        now
      )
    ).toBe(true);
  });

  it('does not pause clean 0-risk cross-CDN software installers and OS disk images', () => {
    const osIso = evaluateDownloadRisk({
      filename: 'OS_Install_Media_2026_x64.iso',
      downloadUrl: 'https://downloads.vendor-cdn.example/releases/OS_Install_Media_2026_x64.iso',
      pageUrl: 'https://portal.vendor-docs.example/downloads',
      tabRiskScore: 0
    });
    expect(osIso.shouldPause).toBe(false);
    expect(osIso.score).toBe(55);

    const editorExe = evaluateDownloadRisk({
      filename: 'CodeEditorSetup-x64-1.97.0.exe',
      downloadUrl: 'https://cdn.editor-release.example/stable/CodeEditorSetup-x64-1.97.0.exe',
      pageUrl: 'https://editor.example/download',
      tabRiskScore: 0
    });
    expect(editorExe.shouldPause).toBe(false);
    expect(editorExe.score).toBe(55);

    const releaseDmg = evaluateDownloadRisk({
      filename: 'AppInstaller-arm64.dmg',
      downloadUrl: 'https://objects.githubusercontent.com/github-production-release-asset/AppInstaller-arm64.dmg',
      pageUrl: 'https://github.com/org/repo/releases',
      tabRiskScore: 0
    });
    expect(releaseDmg.shouldPause).toBe(false);
  });

  it('still pauses .exe and .iso downloads when watering-hole, Blob smuggling, or double-extension signals exist', () => {
    const wateringHoleExe = evaluateDownloadRisk({
      filename: 'UpdatePatch.exe',
      downloadUrl: 'https://compromised-news.com.tw/files/UpdatePatch.exe',
      pageUrl: 'https://compromised-news.com.tw/article/1',
      tabRiskScore: 20
    });
    expect(wateringHoleExe.shouldPause).toBe(true);
    expect(wateringHoleExe.score).toBeGreaterThanOrEqual(60);

    const blobIso = evaluateDownloadRisk({
      filename: 'CodecPack.iso',
      downloadUrl: 'blob:https://movie-stream.example/9912',
      pageUrl: 'https://movie-stream.example/watch',
      tabRiskScore: 0,
      isBlobOrData: true
    });
    expect(blobIso.shouldPause).toBe(true);

    const doubleExt = evaluateDownloadRisk({
      filename: '訂單明細.pdf.exe',
      downloadUrl: 'https://cdn.files.example/訂單明細.pdf.exe',
      pageUrl: 'https://shop.example/',
      tabRiskScore: 0
    });
    expect(doubleExt.shouldPause).toBe(true);
  });
});
