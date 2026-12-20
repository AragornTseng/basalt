import { pick } from '../shared/i18n';
import type { ResolvedLocale } from '../shared/types';

export type OverlayCategory =
  | 'fake_system_update'
  | 'command_exec_lure'
  | 'fake_media_codec'
  | 'system_scareware'
  | 'coerced_notification'
  | 'none';

export interface OverlayAnalysisInput {
  text: string;
  coversViewportRatio: number; // 0..1
  zIndex: number;
  hasDownloadAction: boolean;
  hasCopyAction: boolean;
  isFullscreen?: boolean;
  tabHasFingerprintSignal?: boolean;
}

export interface OverlayAnalysisResult {
  suspicious: boolean;
  shouldBlock: boolean;
  category: OverlayCategory;
  score: number;
  title: string;
  reasons: string[];
}

const FAKE_UPDATE_BEHAVIOR_PATTERNS = [
  /(browser|chrome|edge|firefox|system|windows)\s*(?:browser\s+)?(is\s+out\s+of\s+date|update\s+(?:is\s+)?required|update\s+available\s*[-—:]?\s*(?:download|install)|couldn'?t\s+update|critical\s+update|urgent\s+update|security\s+update\s+(?:is\s+)?required)/i,
  /update\s*(your\s*)?(browser|chrome|edge|firefox)\s*(to\s+continue|now|immediately|version)?/i,
  /(?:critical|urgent)\s+(?:chrome\s+|edge\s+|firefox\s+)?(browser|chrome|edge|firefox|system|windows|security)\s+(?:browser\s+)?update/i,
  /(瀏覽器|系統|chrome).{0,12}(版本過舊|需要更新|立即更新|無法自動更新|請下載最新版)/i,
  /(下載|安裝).{0,10}(最新版|更新檔).{0,10}(瀏覽器|系統|chrome)/i
];

const COMMAND_EXEC_LURE_PATTERNS = [
  /(press|hold|按下|同時按).{0,14}(win(dows)?\s*\+\s*r|⊞\s*\+\s*r)/i,
  /(?:執行視窗|run\s+dialog|win(?:dows)?\s*\+\s*r|command\s*\+\s*space|⌘\s*\+\s*space).{0,48}(?:ctrl\s*\+\s*v|cmd\s*\+\s*v|貼上|paste)/i,
  /(?:ctrl\s*\+\s*l|alt\s*\+\s*d|file\s*explorer|檔案總管|網址列|路徑列).{0,48}(?:ctrl\s*\+\s*v|貼上|paste).{0,32}(?:enter|按\s*enter|確認|verify|驗證)/i,
  /(?:ctrl|cmd|command|⌘)\s*\+\s*v.{0,20}(?:press\s+enter|hit\s+enter|按\s*enter|並按\s*enter).{0,28}(?:verify|human|robot|fix|驗證|機器人|修復)/i,
  /(verify you are human|i am not a robot|驗證您是人類|我不是機器人).{0,80}(win\s*\+\s*r|ctrl\s*\+\s*l|powershell|terminal|終端機|執行視窗|檔案總管|複製)/i,
  /(powershell|terminal|終端機).{0,40}(貼上|paste|執行|run).{0,40}(fix|修復|驗證|verify)/i
];

const FAKE_CODEC_BEHAVIOR_PATTERNS = [
  /(missing|outdated|required)\s*(video\s*)?(codec|player|plugin|flash\s*player)/i,
  /(download|install|update)\s*(video\s*)?(codec|hd\s*player|media\s*player|flash\s*player)\s*(to\s*watch|to\s*play|now)?/i,
  /(缺少|需要安裝|更新).{0,10}(解碼器|播放器|專用播放器|影音插件|flash)/i,
  /(下載|安裝).{0,10}(專用播放器|解碼器|codec).{0,14}(觀看|播放|解鎖)/i
];

const SYSTEM_SCAREWARE_PATTERNS = [
  /your\s*(pc|computer|device|system)\s*(is|has been)\s*(infected|compromised|locked|blocked)/i,
  /(antivirus|system\s*security|defender).{0,40}(virus|trojan|malware|infected|alert|threat)/i,
  /(detected|found)\s*\d+\s*(viruses|threats|trojans|malware)/i,
  /(您的|你的)(電腦|裝置|系統).{0,12}(已中毒|遭到感染|偵測到\s*\d*\s*個?病毒|已被鎖定)/i,
  /(立即清除病毒|下載防毒修復|系統嚴重警告)/i
];

const COERCED_NOTIFICATION_PATTERNS = [
  /(click|press|點擊|按)\s*["「『]?(allow|允許)["」』]?.{0,30}(not a robot|human|continue|watch|verify|age|18\+|繼續|觀看|驗證|不是機器人|滿\s*18)/i,
  /(verify|confirm|驗證).{0,20}(age|human|not a robot|年齡|滿\s*18|人類).{0,30}(allow|允許|通知)/i
];

// For DOM modal overlays (when Notification.requestPermission has NOT been called), require explicit browser-notification
// or anti-bot prompt cues and exclude standard GDPR cookie / privacy consent banners!
const DOM_NOTIFICATION_OVERLAY_PATTERNS = [
  /(click|press|點擊|按)\s*["「『]?(allow|允許)["」』]?.{0,36}(notification|notifications|top[- ]?left|browser\s*prompt|not a robot|不是機器人|推播|通知|左上角)/i,
  /(allow|enable|開啟|允許).{0,18}(notifications?|推播通知|桌面通知).{0,28}(verify|continue|watch|human|age|18\+|驗證|繼續|觀看|解鎖)/i
];
const BENIGN_COOKIE_OR_LEGAL_AGE_BANNER_REGEX =
  /\b(cookies?|gdpr|ccpa|cookie\s*policy|privacy\s*policy|cookie\s*preferences|使用\s*cookie|隱私權政策|cookie\s*設定)\b/i;

const COERCED_MEDIA_CAPTURE_PATTERNS = [
  /(click|press|點擊|按).{0,20}(allow|share|開啟|允許|分享).{0,36}(camera|webcam|screen|microphone|鏡頭|視訊|螢幕|畫面).{0,40}(verify|verification|age|18\+|not a robot|human|unlock|hd|watch|play|驗證|年齡|滿\s*18|不是機器人|解鎖|觀看|播放)/i,
  /(face|camera|webcam|screen|臉部|視訊|鏡頭|螢幕畫面).{0,24}(verify|verification|check|age|18\+|not a robot|驗證|確認年齡|滿\s*18|不是機器人).{0,28}(watch|continue|unlock|allow|hd|play|觀看|繼續|解鎖|允許|播放)?/i
];

const COERCED_HARDWARE_PERIPHERAL_PATTERNS = [
  /(driver|firmware|usb|hid|device|audio|controller|security\s*key|驅動|韌體|硬體|裝置|音效|金鑰).{0,28}(error|outdated|corrupt|missing|repair|fix|abnormal|異常|損毀|過舊|缺少|修復|故障)/i,
  /(connect|select|pair|update|連線|選擇|配對|更新).{0,28}(device|usb|hid|keyboard|mouse|controller|firmware|key|裝置|鍵盤|滑鼠|硬體|韌體|金鑰).{0,32}(verify|human|not a robot|18\+|age|unlock|watch|repair|fix|驗證|不是機器人|人類|年齡|解鎖|繼續觀看|修復)/i
];

const HOSTAGE_BSOD_LOCKER_PATTERNS = [
  /(do\s*not\s*turn\s*off|don'?t\s*close|system\s*halted|fatal\s*error|blue\s*screen|stop\s*code|請勿關閉電腦|系統嚴重錯誤|請勿關閉視窗|正在修復磁碟)/i
];

function countMatches(text: string, patterns: RegExp[]): number {
  let count = 0;
  for (const p of patterns) {
    if (p.test(text)) count++;
  }
  return count;
}

export function analyzeOverlay(
  input: OverlayAnalysisInput,
  locale: ResolvedLocale = 'zh_TW'
): OverlayAnalysisResult {
  if (!input.text || input.text.trim().length < 10) {
    return { suspicious: false, shouldBlock: false, category: 'none', score: 0, title: '', reasons: [] };
  }

  const text = input.text.slice(0, 3000);
  const fakeUpdateHits = countMatches(text, FAKE_UPDATE_BEHAVIOR_PATTERNS);
  const cmdExecHits = countMatches(text, COMMAND_EXEC_LURE_PATTERNS);
  const fakeCodecHits = countMatches(text, FAKE_CODEC_BEHAVIOR_PATTERNS);
  const scarewareHits = countMatches(text, SYSTEM_SCAREWARE_PATTERNS);
  const notifHits = BENIGN_COOKIE_OR_LEGAL_AGE_BANNER_REGEX.test(text)
    ? 0
    : countMatches(text, DOM_NOTIFICATION_OVERLAY_PATTERNS);

  let category: OverlayCategory = 'none';
  let baseScore = 0;
  let title = '';
  const reasons: string[] = [];

  if (cmdExecHits > 0) {
    category = 'command_exec_lure';
    baseScore = 60 + Math.min(20, (cmdExecHits - 1) * 15);
    title = pick(locale, '偵測到誘導執行系統指令的偽裝彈窗', 'Blocked Deceptive Command-Execution Overlay');
    reasons.push(
      pick(
        locale,
        '網頁彈窗誘導開啟系統執行視窗（Win+R）或終端機貼上指令',
        'Overlay lures you into opening Run (Win+R) or Terminal to paste commands'
      )
    );
  } else if (scarewareHits > 0) {
    category = 'system_scareware';
    baseScore = 60 + Math.min(20, (scarewareHits - 1) * 15);
    title = pick(locale, '偵測到偽造系統中毒警告彈窗', 'Blocked Fake System Virus Alert Overlay');
    reasons.push(
      pick(
        locale,
        '一般網頁無法掃描本機病毒，此為偽造系統警告以誘導下載程式的行為',
        'Websites cannot scan your device for viruses; this is a fake alert designed to lure software downloads'
      )
    );
  } else if (fakeCodecHits > 0) {
    category = 'fake_media_codec';
    baseScore = 55 + Math.min(20, (fakeCodecHits - 1) * 15);
    title = pick(locale, '偵測到偽造影音解碼器下載彈窗', 'Blocked Fake Video Codec Download Overlay');
    reasons.push(
      pick(
        locale,
        '瀏覽器內建影音播放無需另外安裝外部解碼器或專用播放器',
        'Modern browsers play web video natively without requiring external codecs or standalone players'
      )
    );
  } else if (fakeUpdateHits > 0 && (input.hasDownloadAction || input.isFullscreen || input.tabHasFingerprintSignal)) {
    category = 'fake_system_update';
    baseScore = 50 + Math.min(20, (fakeUpdateHits - 1) * 15);
    title = pick(locale, '偵測到偽造瀏覽器或系統更新彈窗', 'Blocked Fake Browser / System Update Overlay');
    reasons.push(
      pick(
        locale,
        '瀏覽器更新只會由瀏覽器選單自動進行，不會透過網頁浮層要求下載更新檔',
        'Legitimate browser updates run automatically via the browser menu, never via webpage download prompts'
      )
    );
  } else if (notifHits > 0) {
    category = 'coerced_notification';
    baseScore = 50;
    title = pick(locale, '偵測到強制誘導開啟推播通知行為', 'Blocked Coerced Notification Prompt');
    reasons.push(
      pick(
        locale,
        '網頁以驗證或解鎖內容為由誘導授權桌面推播權限',
        'Page attempts to coerce desktop notification permissions under the guise of verification'
      )
    );
  }

  if (category === 'none') {
    return { suspicious: false, shouldBlock: false, category: 'none', score: 0, title: '', reasons: [] };
  }

  let score = baseScore;

  if (input.coversViewportRatio >= 0.25 && input.zIndex >= 500) {
    score += 10;
    reasons.push(pick(locale, '高層級全畫面遮罩覆蓋行為', 'High z-index full-viewport modal takeover'));
  }
  if (input.hasDownloadAction) {
    score += 15;
    reasons.push(
      pick(locale, '浮層結合可執行檔或安裝包下載觸發元件', 'Overlay includes an executable or installer download trigger')
    );
  }
  if (input.hasCopyAction) {
    score += 15;
    reasons.push(pick(locale, '浮層結合剪貼簿指令複製動作', 'Overlay pairs with a clipboard command-copy action'));
  }
  if (input.isFullscreen) {
    score += 20;
    reasons.push(
      pick(locale, '非影音元素強制切換全螢幕偽裝系統畫面', 'Non-video element forced fullscreen to mimic an OS screen')
    );
  }
  if (input.tabHasFingerprintSignal) {
    score += 15;
    reasons.push(
      pick(
        locale,
        '此分頁先前曾執行硬體指紋偵察，符合水坑攻擊行為鏈',
        'Preceded by hardware fingerprinting reconnaissance matching watering-hole attack chains'
      )
    );
  }

  return {
    suspicious: score >= 50,
    shouldBlock: score >= 60,
    category,
    score: Math.min(100, score),
    title,
    reasons
  };
}

export function hasDeceptiveNotificationText(pageText: string): boolean {
  if (!pageText) return false;
  return countMatches(pageText.slice(0, 5000), COERCED_NOTIFICATION_PATTERNS) > 0;
}

export function hasDeceptiveMediaCaptureText(pageText: string): boolean {
  if (!pageText) return false;
  const sample = pageText.slice(0, 5000);
  return (
    countMatches(sample, COERCED_MEDIA_CAPTURE_PATTERNS) > 0 ||
    countMatches(sample, DOM_NOTIFICATION_OVERLAY_PATTERNS) > 0
  );
}

export function hasClickFixPageCues(pageText: string): boolean {
  if (!pageText) return false;
  return countMatches(pageText.slice(0, 5000), COMMAND_EXEC_LURE_PATTERNS) > 0;
}

export function hasDeceptiveHardwareText(pageText: string): boolean {
  if (!pageText) return false;
  const sample = pageText.slice(0, 5000);
  return (
    countMatches(sample, COERCED_HARDWARE_PERIPHERAL_PATTERNS) > 0 ||
    countMatches(sample, COMMAND_EXEC_LURE_PATTERNS) > 0 ||
    countMatches(sample, SYSTEM_SCAREWARE_PATTERNS) > 0
  );
}

export function hasHostageLockerPageCues(pageText: string): boolean {
  if (!pageText) return false;
  const sample = pageText.slice(0, 5000);
  return (
    countMatches(sample, HOSTAGE_BSOD_LOCKER_PATTERNS) > 0 ||
    countMatches(sample, COMMAND_EXEC_LURE_PATTERNS) > 0 ||
    countMatches(sample, SYSTEM_SCAREWARE_PATTERNS) > 0
  );
}
