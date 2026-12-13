import { describe, expect, it } from 'vitest';
import { analyzeOverlay, hasDeceptiveNotificationText } from '../src/detection/fake-overlay';

describe('Behavioral Deceptive Overlay & Coerced Permission Guard', () => {
  it('detects watering-hole fake browser update modal paired with download trigger', () => {
    const res = analyzeOverlay({
      text: '您的瀏覽器版本過舊，無法自動更新。請立即下載最新版更新檔以繼續瀏覽。',
      coversViewportRatio: 0.65,
      zIndex: 9999,
      hasDownloadAction: true,
      hasCopyAction: false,
      tabHasFingerprintSignal: true
    });
    expect(res.shouldBlock).toBe(true);
    expect(res.category).toBe('fake_system_update');
  });

  it('detects fake media codec download trap', () => {
    const res = analyzeOverlay({
      text: 'Missing Video Codec! Download HD Player Update to watch this video now.',
      coversViewportRatio: 0.5,
      zIndex: 1000,
      hasDownloadAction: true,
      hasCopyAction: false
    });
    expect(res.shouldBlock).toBe(true);
    expect(res.category).toBe('fake_media_codec');
  });

  it('detects fullscreen scareware system infection alert', () => {
    const res = analyzeOverlay({
      text: '系統嚴重警告：您的電腦已中毒！偵測到 5 個病毒，請立即下載防毒修復程式。',
      coversViewportRatio: 1,
      zIndex: 999999,
      hasDownloadAction: true,
      hasCopyAction: false,
      isFullscreen: true
    });
    expect(res.shouldBlock).toBe(true);
    expect(res.category).toBe('system_scareware');
  });

  it('detects coerced push notification prompts', () => {
    expect(hasDeceptiveNotificationText('請點擊「允許」以驗證您不是機器人並繼續觀看影片')).toBe(true);
    expect(hasDeceptiveNotificationText('歡迎來到新聞網站，閱讀今日頭條')).toBe(false);
  });

  it('does not false-positive on normal cookie consent or 2FA OTP paste modals', () => {
    const cookieBanner = analyzeOverlay({
      text: '本網站使用 Cookie 以提供最佳體驗，點擊「接受全部」以繼續瀏覽。',
      coversViewportRatio: 0.3,
      zIndex: 999,
      hasDownloadAction: false,
      hasCopyAction: false
    });
    expect(cookieBanner.suspicious).toBe(false);

    const otpModal = analyzeOverlay({
      text: '兩步驟登入驗證：請輸入或貼上您的 6 位數簡訊驗證碼，並點擊確認執行登入。',
      coversViewportRatio: 0.5,
      zIndex: 2000,
      hasDownloadAction: false,
      hasCopyAction: true
    });
    expect(otpModal.suspicious).toBe(false);
    expect(otpModal.shouldBlock).toBe(false);
  });
});
