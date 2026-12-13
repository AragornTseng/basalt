import type { LanguagePreference, ProtectionModuleKey, ResolvedLocale } from './types';

export function normalizeBrowserLangToLocale(rawLang?: string): ResolvedLocale {
  const lower = (rawLang || '').trim().toLowerCase();
  if (lower.startsWith('zh')) {
    return 'zh_TW';
  }
  return 'en';
}

export function detectBrowserLocale(): ResolvedLocale {
  try {
    if (typeof chrome !== 'undefined' && chrome.i18n && typeof chrome.i18n.getUILanguage === 'function') {
      const uiLang = chrome.i18n.getUILanguage();
      if (uiLang) return normalizeBrowserLangToLocale(uiLang);
    }
  } catch {
    // Fallback to navigator.language
  }
  if (typeof navigator !== 'undefined' && navigator.language) {
    return normalizeBrowserLangToLocale(navigator.language);
  }
  return 'zh_TW';
}

export function resolveLocale(pref?: LanguagePreference, browserLangOverride?: string): ResolvedLocale {
  if (pref === 'zh_TW' || pref === 'en') {
    return pref;
  }
  if (browserLangOverride !== undefined) {
    return normalizeBrowserLangToLocale(browserLangOverride);
  }
  return detectBrowserLocale();
}

export function pick(locale: ResolvedLocale, zh: string, en: string): string {
  return locale === 'en' ? en : zh;
}

export interface ModuleCopy {
  key: ProtectionModuleKey;
  title: string;
  desc: string;
}

export function getModuleDescriptions(locale: ResolvedLocale): ModuleCopy[] {
  if (locale === 'en') {
    return [
      {
        key: 'overlayHijack',
        title: 'Fake System UI, Clickjacking, Media Capture & Hostage-Lock Defense',
        desc: 'Blocks nested/Shadow-DOM fake updates, 1px-video fullscreen bypasses, Pointer/Keyboard hostage locks, and coerced push or screen/camera prompts'
      },
      {
        key: 'clipboardGuard',
        title: 'Clipboard Command Injection (Text & Blob), Swap & Unicode Guard',
        desc: 'Blocks covert shell command writes (writeText & ClipboardItem), copy-time swapping, unauthorized reads, and strips hidden Unicode controls'
      },
      {
        key: 'downloadGate',
        title: 'Executable, LoTL Format (.xll / .library-ms / .mobileconfig) & Disk Gate',
        desc: 'Pauses high-risk/LoTL/double-extension/RTLO/Blob downloads and blocks showSaveFilePicker direct-to-disk droppers'
      },
      {
        key: 'skimmerGuard',
        title: 'Zero-Plaintext Skimmer Blocker (All Network, CSS, WebTransport & Relay)',
        desc: 'Never reads typed text — blocks HTTP/WS/WebTransport/fetchLater/Speculation/Image/CSS/FontFace/WebRTC/Worker & cross-page dead-drop relays'
      },
      {
        key: 'tokenExfilWarn',
        title: 'Session Credential Cross-Site Access Monitor (Zero-Plaintext)',
        desc: 'Never reads cookie or storage values — silently logs when scripts access credential keys immediately before transmitting data cross-site'
      },
      {
        key: 'runtimeIsolation',
        title: 'Local/DNS-Rebind, WebUSB/HID Firmware, Folder & Compute Isolation',
        desc: 'Blocks localhost/daemon probes, coerced WebUSB/WebHID peripheral access, transparent webkitdirectory traps, pop-unders, and hidden-tab mining'
      }
    ];
  }

  return [
    {
      key: 'overlayHijack',
      title: '偽造系統介面、人質鎖定（滑鼠／鍵盤／全螢幕）與誘導視訊防護',
      desc: '攔截深層／Shadow DOM 假更新、1px 隱藏影片全螢幕繞過、PointerLock / KeyboardLock 鎖死游標與 Esc，以及誘導推播或螢幕／鏡頭權限'
    },
    {
      key: 'clipboardGuard',
      title: '剪貼簿惡意指令植入（含二進位 ClipboardItem）、內容偷換與隱形字元淨化',
      desc: '阻斷腳本透過文字或 Blob 暗中寫入系統指令、複製時偷換字串、未授權偷讀剪貼簿，並自動剝除隱藏控制字元'
    },
    {
      key: 'downloadGate',
      title: '高風險執行檔、新型系統格式（.xll / .library-ms / .mobileconfig）與直接寫檔把關',
      desc: '涵蓋傳統與新型免執行檔落地格式、雙重副檔名、反轉字元與 Blob 合成下載把關，並阻斷 showSaveFilePicker 繞過下載寫檔'
    },
    {
      key: 'skimmerGuard',
      title: '零明文全通道防側錄（含 WebTransport / fetchLater / CSS / 跨頁死信箱接力）',
      desc: '完全不讀取輸入明文，封鎖 HTTP / WS / QUIC / 關頁延遲發送 / 預載規則 / 像素與 CSS 字型旁路 / WebRTC / Worker 及跨頁接力竊資'
    },
    {
      key: 'tokenExfilWarn',
      title: '工作階段憑證存取後跨站連線監測（零明文讀取）',
      desc: '完全不讀取 Cookie 或儲存區內容值，僅於腳本存取憑證鍵值瞬間發起跨站背景傳輸時靜默記錄'
    },
    {
      key: 'runtimeIsolation',
      title: '本機／DNS 重綁定、WebUSB/HID 硬體韌體、隱藏資料夾上傳與防挖礦隔離',
      desc: '阻斷外網探測本機埠號、誘導刷寫 USB/HID 鍵鼠韌體、透明 webkitdirectory 竊取整包資料夾、彈底分頁綁架與背景算力挖礦'
    }
  ];
}

export function getPopupCopy(locale: ResolvedLocale) {
  if (locale === 'en') {
    return {
      htmlLang: 'en',
      brandName: 'Basalt',
      langSwitchLabel: '繁中',
      langSwitchTitle: '切換為繁體中文',
      active: 'Active',
      paused: 'Paused',
      pause15m: 'Pause 15m',
      resumeNow: 'Resume',
      loading: 'Loading',
      systemPage: 'Browser internal page',
      statusInternalTitle: 'Browser protected page',
      statusInternalDesc: 'Chrome restricts extensions from running on internal pages',
      statusPausedTitle: 'Protection paused',
      statusPausedDesc: 'Click Resume at the top right to re-enable protection',
      statusTempPausedTitle: (mins: number) => `Paused (${mins}m left)`,
      statusTempPausedDesc: 'Protection will resume automatically when the timer expires',
      statusTrustedTitle: 'Trusted site',
      statusTrustedDesc: 'Behavioral blocking is bypassed on this domain & subframes',
      statusTabOnceTitle: 'Allowed on this tab',
      statusTabOnceDesc: 'Stays bypassed on reload; resets when this tab closes',
      statusDangerTitle: 'Suspicious behavior blocked',
      statusWarnTitle: 'Background protection active',
      riskScoreLine: (count: number, score: number) =>
        count > 0 ? `Handled ${count} event${count > 1 ? 's' : ''} on this tab (risk ${score}/100)` : `Page risk score ${score} / 100`,
      statusSafeTitle: 'Page behavior looks normal',
      statusSafeDesc: 'No suspicious script activity or exfiltration',
      allowTabOnce: 'Allow on this tab',
      revokeTabOnce: 'Re-enable on this tab',
      trustThisSite: 'Always trust this site',
      sigTagBlocked: 'Blocked',
      sigTagPaused: 'Paused',
      sigTagWarned: 'Notice',
      onboardingTitle: 'Silent behavioral shield active',
      onboardingDesc: 'Traps and skimmers are blocked quietly in RAM with zero disk logs. Use "Allow on this tab" if a page ever needs temporary bypass.',
      onboardingGotIt: 'Got it',
      statBlocked: 'Blocked',
      statPaused: 'Downloads',
      statWarned: 'Notices',
      privacyFooter: 'Local only · Zero telemetry',
      openOptions: 'Settings & Log'
    };
  }

  return {
    htmlLang: 'zh-Hant',
    brandName: 'Basalt',
    langSwitchLabel: 'EN',
    langSwitchTitle: 'Switch to English',
    active: '運作中',
    paused: '已暫停',
    pause15m: '暫停 15 分鐘',
    resumeNow: '立即恢復',
    loading: '讀取中',
    systemPage: '瀏覽器系統頁面',
    statusInternalTitle: '瀏覽器內建受保護頁面',
    statusInternalDesc: 'Chrome 安全機制限制所有擴充功能介入系統頁面',
    statusPausedTitle: '防護已暫停',
    statusPausedDesc: '點擊右上角按鈕可立即恢復保護',
    statusTempPausedTitle: (mins: number) => `暫時停用中（剩餘 ${mins} 分鐘）`,
    statusTempPausedDesc: '時間到達後將自動恢復所有行為防護',
    statusTrustedTitle: '已加入信任清單',
    statusTrustedDesc: '此網域與內嵌框架皆不會觸發行為攔截',
    statusTabOnceTitle: '此分頁已單次暫時放行',
    statusTabOnceDesc: '重新整理仍有效，關閉此分頁後自動恢復防護',
    statusDangerTitle: '已攔截可疑風險行為',
    statusWarnTitle: '已在背景靜默淨化異常行為',
    riskScoreLine: (count: number, score: number) =>
      count > 0 ? `此分頁已處置 ${count} 項風險行為（評估 ${score}/100）` : `頁面風險評估 ${score} / 100`,
    statusSafeTitle: '目前頁面狀態正常',
    statusSafeDesc: '未發現異常腳本或資料外傳',
    allowTabOnce: '本次分頁暫時放行',
    revokeTabOnce: '恢復此分頁防護',
    trustThisSite: '永久信任這個網站',
    sigTagBlocked: '已攔截',
    sigTagPaused: '已暫停',
    sigTagWarned: '提醒',
    onboardingTitle: '無感純行為防護已就緒',
    onboardingDesc: '惡意彈窗與側錄皆於記憶體靜默攔截、硬碟零紀錄。若少數網站功能受影響，可點選「本次分頁暫時放行」並重新整理。',
    onboardingGotIt: '知道了',
    statBlocked: '今日攔截',
    statPaused: '下載確認',
    statWarned: '異常提醒',
    privacyFooter: '本地運算 · 零資料回傳',
    openOptions: '設定與紀錄'
  };
}

export function getOptionsCopy(locale: ResolvedLocale) {
  if (locale === 'en') {
    return {
      htmlLang: 'en',
      docTitle: 'Basalt Preferences',
      heading: 'Basalt Preferences',
      privacyTag: 'Zero-Plaintext · RAM-Only Log · Zero Network',
      langAuto: 'Auto',
      langZh: '繁體中文',
      langEn: 'English',
      sectionModules: 'Behavioral Protection Modules',
      sectionAllowlist: 'Trusted Sites (Stored Locally Only)',
      allowPlaceholder: 'Enter domain or URL, e.g. example.com',
      btnAdd: 'Add',
      invalidDomainMsg: 'Please enter a valid domain name (e.g. example.com)',
      addedDomainMsg: (dom: string) => `Added ${dom} to trusted sites`,
      emptyAllowlist: 'No trusted sites added yet',
      removeChipTitle: 'Remove',
      sectionLogs: 'Current Session Activity Log (RAM Only · Cleared on Browser Close)',
      filterAll: 'All',
      filterHigh: 'High-Risk Blocks',
      filterSilent: 'Silent Background',
      searchLogsPlaceholder: 'Filter by domain or event...',
      btnClearLogs: 'Clear all',
      emptyLogs: 'No blocked events or notices matching filter',
      actionPaused: 'Paused',
      actionBlocked: 'Blocked',
      actionLogged: 'Logged',
      sectionSelfCheck: 'Local Engine & Privacy Self-Check',
      selfCheckDesc: 'Run an offline diagnostic vector across all 6 behavioral engines and verify zero browsing traces exist on disk.',
      btnRunSelfCheck: 'Run Local Self-Check',
      selfCheckSummaryPass: (count: number, ms: string) =>
        `All ${count} engine & privacy checks passed (${ms} ms · zero disk history)`,
      selfCheckSummaryFail: 'One or more diagnostic checks reported an issue',
      sectionBackup: 'Settings Backup & Reset',
      backupDesc: 'Export or restore your module toggles and trusted sites locally, or reset to factory defaults.',
      btnExport: 'Export JSON',
      btnImport: 'Import JSON',
      btnReset: 'Reset to Defaults',
      statusImported: 'Settings imported successfully',
      statusImportErr: 'Invalid settings JSON file',
      statusResetDone: 'All protection settings restored to defaults',
      shortcutHint: 'Shortcut: Alt+Shift+B',
      footerArch: '100% Local Behavioral Engine · Zero-Plaintext Inspection · Zero Network Requests'
    };
  }

  return {
    htmlLang: 'zh-Hant',
    docTitle: 'Basalt · 偏好設定',
    heading: 'Basalt · 偏好設定',
    privacyTag: '零明文讀取 · 記憶體暫存不落盤 · 零連網',
    langAuto: '自動',
    langZh: '繁體中文',
    langEn: 'English',
    sectionModules: '惡意行為防護模組',
    sectionAllowlist: '信任的網站（僅存於本機）',
    allowPlaceholder: '輸入網域或貼上網址，例如 example.com',
    btnAdd: '新增',
    invalidDomainMsg: '請輸入有效的網域名稱（例如 example.com）',
    addedDomainMsg: (dom: string) => `已將 ${dom} 加入信任清單`,
    emptyAllowlist: '尚未加入任何信任網站',
    removeChipTitle: '移除',
    sectionLogs: '本次瀏覽攔截紀錄（純記憶體暫存 · 關閉瀏覽器自動清空）',
    filterAll: '全部',
    filterHigh: '高風險攔截',
    filterSilent: '背景靜默處理',
    searchLogsPlaceholder: '搜尋網域或事件關鍵字...',
    btnClearLogs: '清除全部',
    emptyLogs: '目前沒有符合篩選條件的攔截紀錄',
    actionPaused: '已暫停下載',
    actionBlocked: '已攔截',
    actionLogged: '背景紀錄',
    sectionSelfCheck: '本機防護引擎與隱私自我檢測',
    selfCheckDesc: '完全離線執行 6 大行為偵測向量與硬碟儲存區稽核，確認防護引擎與純記憶體無痕機制運作正常。',
    btnRunSelfCheck: '執行本機自我檢測',
    selfCheckSummaryPass: (count: number, ms: string) =>
      `全部 ${count} 項防護與隱私檢測通過（耗時 ${ms} ms · 硬碟零瀏覽紀錄殘留）`,
    selfCheckSummaryFail: '部分檢測項目回報異常，請檢查瀏覽器版本或重新載入擴充功能',
    sectionBackup: '設定備份與還原預設值',
    backupDesc: '將您的模組開關與信任清單匯出為本機 JSON 備份檔，或一鍵還原出廠預設防護設定。',
    btnExport: '匯出設定 JSON',
    btnImport: '匯入設定 JSON',
    btnReset: '還原預設值',
    statusImported: '已成功匯入並套用設定',
    statusImportErr: '設定檔格式不正確，無法匯入',
    statusResetDone: '已還原為出廠預設防護設定',
    shortcutHint: '快捷鍵：Alt+Shift+B',
    footerArch: '100% 本機純行為引擎 · 零明文讀取 · 零外部網路連線'
  };
}

export function getWarningCopy(locale: ResolvedLocale) {
  if (locale === 'en') {
    return {
      htmlLang: 'en',
      docTitle: 'Basalt Download Security Check',
      headerBadge: 'Basalt Download Security Check',
      langSwitchLabel: '繁中',
      heading: 'Suspicious Download Paused',
      subtitle:
        'This file exhibits deceptive or high-risk behavioral traits. The download has been paused until you verify its source.',
      loadingFile: 'Loading...',
      notFound: 'Download item not found',
      alreadyHandled: 'This download item has already been handled',
      fileMeta: (pageDomain: string, dlDomain: string, score: number) =>
        `Source page: ${pageDomain} · File host: ${dlDomain} · Risk score: ${score} / 100`,
      detailsSummary: 'View connection & detection details',
      btnCancel: 'Cancel & remove file (Recommended)',
      btnResumeStep1: 'Keep & continue download',
      btnCloseTab: 'Close this security tab',
      confirmWarning:
        'Please double-check: legitimate browser updates and online video players never require downloading standalone installers. Proceed only if you intentionally requested this file.',
      btnResumeFinal: 'I trust this source, resume download',
      bannerCancelled: 'Download cancelled and file removed from disk.',
      bannerResumed: 'Download resumed. Please verify the file carefully before opening it.'
    };
  }

  return {
    htmlLang: 'zh-Hant',
    docTitle: 'Basalt · 下載安全確認',
    headerBadge: 'Basalt · 下載安全確認',
    langSwitchLabel: 'EN',
    heading: '已暫停一項可疑的檔案下載',
    subtitle: '此檔案具有常見的偽裝或風險特徵。在您確認檔案來源可靠之前，系統已先暫停下載。',
    loadingFile: '讀取中...',
    notFound: '找不到對應的下載項目',
    alreadyHandled: '此下載項目已處理完成',
    fileMeta: (pageDomain: string, dlDomain: string, score: number) =>
      `來源頁面：${pageDomain} · 下載來源：${dlDomain} · 風險評估：${score} / 100`,
    detailsSummary: '檢視連線與判斷依據',
    btnCancel: '取消並移除檔案（建議）',
    btnResumeStep1: '保留並繼續下載',
    btnCloseTab: '關閉此安全確認分頁',
    confirmWarning:
      '請再次確認：正規的瀏覽器更新或線上影片播放不會要求另外下載安裝檔。若確定是您主動下載的檔案，可點選下方按鈕放行。',
    btnResumeFinal: '我已確認來源，恢復下載',
    bannerCancelled: '已取消下載並從磁碟移除該檔案。',
    bannerResumed: '已恢復下載，開啟檔案前請再次留意安全性。'
  };
}

export function getBannerCopy(locale: ResolvedLocale) {
  if (locale === 'en') {
    return {
      brandName: 'Basalt',
      badgeHigh: 'Threat Blocked',
      badgeMedium: 'Security Notice',
      detailsSummary: 'Detection details',
      allowOnce: 'Allow on this tab',
      trustSite: 'Always trust site',
      dismiss: 'Dismiss',
      closeAria: 'Close notification'
    };
  }

  return {
    brandName: 'Basalt',
    badgeHigh: '已攔截風險',
    badgeMedium: '安全提醒',
    detailsSummary: '判斷依據',
    allowOnce: '本次分頁暫時放行',
    trustSite: '永久信任此站',
    dismiss: '知道了',
    closeAria: '關閉通知'
  };
}
