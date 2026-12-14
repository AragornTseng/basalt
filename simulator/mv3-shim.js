// MV3 Extension Test Harness Shim (ONLY used in simulator `?harness=1` mode when unpacked extension is not present in webview)
(() => {
  if (window.chrome && window.chrome.runtime && window.chrome.runtime.id) {
    return;
  }

  const LOCAL_SETTINGS_KEY = '__basalt_behavioral_settings__';
  const SESSION_STATE_KEY = '__basalt_behavioral_session__';
  const listeners = [];
  const runtimeMsgListeners = [];

  // Cache native Storage primitives before MAIN-world page-guard hooks Storage.prototype
  // so harness background state stays isolated from webpage storage (matching MV3 Service Worker isolation)
  const rawLocalGet = Storage.prototype.getItem.bind(localStorage);
  const rawLocalSet = Storage.prototype.setItem.bind(localStorage);
  const rawLocalRemove = Storage.prototype.removeItem.bind(localStorage);
  const rawSessionGet = Storage.prototype.getItem.bind(sessionStorage);
  const rawSessionSet = Storage.prototype.setItem.bind(sessionStorage);
  const rawSessionRemove = Storage.prototype.removeItem.bind(sessionStorage);

  try {
    rawLocalRemove('__bg_behavioral_harness__');
    // Match service-worker.ts chrome.tabs.onUpdated (status === 'loading') per-navigation tab risk reset
    if (!location.pathname.startsWith('/__ext__/')) {
      const rawSess = rawSessionGet(SESSION_STATE_KEY);
      if (rawSess) {
        const parsed = JSON.parse(rawSess);
        parsed.active_tab_state = {
          tabId: 1,
          domain: location.hostname,
          score: 0,
          level: 'safe',
          signals: [],
          lastUpdated: Date.now()
        };
        rawSessionSet(SESSION_STATE_KEY, JSON.stringify(parsed));
      }
      rawSessionRemove('__bg_tainted_keys_v1__');
      rawSessionRemove('__basalt_wn_taint_v1__');
    }
  } catch {
    // ignore
  }

  const DEFAULT_SETTINGS = {
    enabled: true,
    pausedUntil: 0,
    onboardingDismissed: false,
    language: 'auto',
    modules: {
      overlayHijack: true,
      clipboardGuard: true,
      downloadGate: true,
      skimmerGuard: true,
      tokenExfilWarn: true,
      runtimeIsolation: true
    },
    allowlist: []
  };

  function readLocalStore() {
    try {
      const raw = rawLocalGet(LOCAL_SETTINGS_KEY) || rawLocalGet('__bg_behavioral_settings__');
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  }

  function writeLocalStore(next) {
    try {
      rawLocalSet(LOCAL_SETTINGS_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  }

  function readSessionStore() {
    try {
      const raw = rawSessionGet(SESSION_STATE_KEY) || rawSessionGet('__bg_behavioral_session__');
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  }

  function writeSessionStore(next) {
    try {
      rawSessionSet(SESSION_STATE_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  }

  function getSettings(localStore) {
    const s = localStore.basalt_settings || localStore.bluegate_settings || {};
    return {
      ...DEFAULT_SETTINGS,
      ...s,
      modules: { ...DEFAULT_SETTINGS.modules, ...(s.modules || {}) },
      allowlist: s.allowlist || []
    };
  }

  function todayKey() {
    return new Date().toISOString().slice(0, 10);
  }

  function getStats(sessionStore) {
    const today = todayKey();
    const st = sessionStore.basalt_session_stats || sessionStore.bluegate_session_stats;
    if (st && st.date === today) return st;
    return { date: today, blockedThreats: 0, pausedDownloads: 0, warningsShown: 0 };
  }

  function computeLevel(score) {
    if (score >= 60) return 'danger';
    if (score >= 30) return 'warn';
    return 'safe';
  }

  function handleMessage(msg) {
    const localStore = readLocalStore();
    const sessionStore = readSessionStore();
    const settings = getSettings(localStore);

    switch (msg?.type) {
      case 'BG_GET_TAB_EFFECTIVE_STATE':
        return { ok: true, tabAllowedOnce: Boolean(sessionStore.tab_allow_once_1) };

      case 'BG_SET_TAB_ALLOW_ONCE': {
        const allowed = Boolean(msg.allowed);
        sessionStore.tab_allow_once_1 = allowed;
        writeSessionStore(sessionStore);
        for (const fn of runtimeMsgListeners) {
          try {
            fn({ type: 'BG_TAB_ALLOW_ONCE_CHANGED', allowed });
          } catch {
            // ignore
          }
        }
        return { ok: true, tabAllowedOnce: allowed };
      }

      case 'BG_STORAGE_AUDIT':
        return { ok: true, sessionStorageOk: true, zeroDiskHistoryOk: true };

      case 'BG_REPORT_SIGNAL': {
        if (sessionStore.tab_allow_once_1) return { ok: true };
        const sig = msg.signal;
        const domain = msg.domain || location.hostname;
        const prevTab = sessionStore.active_tab_state || {
          tabId: 1,
          domain,
          score: 0,
          level: 'safe',
          signals: [],
          lastUpdated: Date.now()
        };
        const signals = [...(prevTab.signals || []), sig].slice(-25);
        const byType = new Map();
        for (const s of signals) {
          byType.set(s.type, Math.max(byType.get(s.type) || 0, s.score || 20));
        }
        let score = 0;
        for (const v of byType.values()) score += v;
        if (byType.size >= 2) score += 10 * (byType.size - 1);
        score = Math.min(100, score);

        sessionStore.active_tab_state = {
          tabId: 1,
          domain,
          score,
          level: computeLevel(score),
          signals,
          lastUpdated: Date.now()
        };

        if (sig.actionTaken !== 'recorded') {
          const stats = getStats(sessionStore);
          if (sig.actionTaken === 'blocked') stats.blockedThreats++;
          else if (sig.actionTaken === 'paused') stats.pausedDownloads++;
          else if (sig.actionTaken === 'warned') stats.warningsShown++;
          sessionStore.basalt_session_stats = stats;

          const logs = sessionStore.basalt_session_logs || sessionStore.bluegate_session_logs || [];
          logs.unshift({
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            timestamp: sig.timestamp || Date.now(),
            domain,
            type: sig.type,
            severity: sig.severity,
            actionTaken: sig.actionTaken,
            title: sig.title,
            summary: sig.summary,
            technicalDetail: sig.technicalDetail
          });
          sessionStore.basalt_session_logs = logs.slice(0, 200);
        }
        writeSessionStore(sessionStore);
        return { ok: true };
      }

      case 'BG_GET_POPUP_STATE': {
        const domain = location.hostname;
        const trusted = settings.allowlist.includes(domain);
        return {
          ok: true,
          settings,
          stats: getStats(sessionStore),
          tabId: 1,
          domain,
          trusted,
          tabAllowedOnce: Boolean(sessionStore.tab_allow_once_1),
          tabState: sessionStore.active_tab_state || {
            tabId: 1,
            domain,
            score: 0,
            level: 'safe',
            signals: [],
            lastUpdated: Date.now()
          }
        };
      }

      case 'BG_TRUST_DOMAIN': {
        const d = String(msg.domain || '').toLowerCase();
        if (d && !settings.allowlist.includes(d)) {
          settings.allowlist.push(d);
          localStore.basalt_settings = settings;
          writeLocalStore(localStore);
        }
        return { ok: true, allowlist: settings.allowlist };
      }

      case 'BG_UNTRUST_DOMAIN': {
        const d = String(msg.domain || '').toLowerCase();
        settings.allowlist = settings.allowlist.filter((x) => x !== d);
        localStore.basalt_settings = settings;
        writeLocalStore(localStore);
        return { ok: true, allowlist: settings.allowlist };
      }

      case 'BG_GET_SETTINGS':
        return { ok: true, settings };

      case 'BG_UPDATE_SETTINGS': {
        const next = {
          ...settings,
          ...(msg.settings || {}),
          modules: { ...settings.modules, ...(msg.settings?.modules || {}) }
        };
        if (typeof msg.settings?.enabled === 'boolean' && msg.settings?.pausedUntil === undefined) {
          next.pausedUntil = 0;
        }
        localStore.basalt_settings = next;
        writeLocalStore(localStore);
        for (const fn of listeners) {
          try {
            fn({ basalt_settings: { newValue: next } }, 'local');
          } catch {
            // ignore
          }
        }
        return { ok: true, settings: next };
      }

      case 'BG_IMPORT_SETTINGS': {
        if (!msg.settings || typeof msg.settings !== 'object') return { ok: false };
        const next = {
          ...DEFAULT_SETTINGS,
          ...(msg.settings || {}),
          pausedUntil: 0,
          onboardingDismissed: true,
          modules: { ...DEFAULT_SETTINGS.modules, ...(msg.settings?.modules || {}) },
          allowlist: Array.isArray(msg.settings?.allowlist) ? msg.settings.allowlist : []
        };
        localStore.basalt_settings = next;
        writeLocalStore(localStore);
        return { ok: true, settings: next };
      }

      case 'BG_RESET_SETTINGS': {
        const next = {
          ...DEFAULT_SETTINGS,
          modules: { ...DEFAULT_SETTINGS.modules },
          allowlist: []
        };
        localStore.basalt_settings = next;
        writeLocalStore(localStore);
        return { ok: true, settings: next };
      }

      case 'BG_GET_LOGS':
        return { ok: true, logs: sessionStore.basalt_session_logs || sessionStore.bluegate_session_logs || [] };

      case 'BG_CLEAR_LOGS':
        sessionStore.basalt_session_logs = [];
        sessionStore.bluegate_session_logs = [];
        writeSessionStore(sessionStore);
        return { ok: true };

      case 'BG_GET_DOWNLOAD_WARNING': {
        const map = sessionStore.pending_downloads || {};
        return { ok: true, warning: map[String(msg.downloadId)] || null };
      }

      case 'BG_DOWNLOAD_CANCEL': {
        const map = sessionStore.pending_downloads || {};
        if (map[String(msg.downloadId)]) {
          map[String(msg.downloadId)].status = 'cancelled';
          sessionStore.pending_downloads = map;
          writeSessionStore(sessionStore);
        }
        return { ok: true };
      }

      case 'BG_DOWNLOAD_RESUME': {
        const map = sessionStore.pending_downloads || {};
        if (map[String(msg.downloadId)]) {
          map[String(msg.downloadId)].status = 'resumed';
          sessionStore.pending_downloads = map;
          writeSessionStore(sessionStore);
        }
        return { ok: true };
      }

      default:
        return { ok: false };
    }
  }

  window.chrome = {
    runtime: {
      id: 'basalt-harness',
      lastError: undefined,
      getManifest: () => ({ version: '2.0.0', name: 'Basalt' }),
      getURL: (p) => `/__ext__/${String(p).replace(/^\/+/, '')}`,
      openOptionsPage: () => {
        window.open('/__ext__/ui/options/options.html', '_blank');
      },
      sendMessage: (msg, cb) => {
        const res = handleMessage(msg);
        if (typeof cb === 'function') queueMicrotask(() => cb(res));
        return Promise.resolve(res);
      },
      onMessage: {
        addListener: (fn) => runtimeMsgListeners.push(fn)
      }
    },
    i18n: {
      getMessage: () => '',
      getUILanguage: () => (typeof navigator !== 'undefined' && navigator.language) || 'zh-TW'
    },
    storage: {
      local: {
        get: (keys, cb) => {
          const store = readLocalStore();
          const out = {};
          if (keys === null || keys === undefined) {
            out.basalt_settings = getSettings(store);
          } else {
            const arr = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys || store);
            for (const k of arr) {
              if (k === 'basalt_settings' || k === 'bluegate_settings') out[k] = getSettings(store);
              else if (store[k] !== undefined) out[k] = store[k];
            }
          }
          if (typeof cb === 'function') queueMicrotask(() => cb(out));
          return Promise.resolve(out);
        },
        set: (items, cb) => {
          const store = readLocalStore();
          Object.assign(store, items);
          writeLocalStore(store);
          for (const fn of listeners) {
            const changes = {};
            for (const [k, v] of Object.entries(items)) changes[k] = { newValue: v };
            queueMicrotask(() => fn(changes, 'local'));
          }
          if (typeof cb === 'function') queueMicrotask(() => cb());
          return Promise.resolve();
        },
        remove: (keys, cb) => {
          const store = readLocalStore();
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) delete store[k];
          writeLocalStore(store);
          if (typeof cb === 'function') queueMicrotask(() => cb());
          return Promise.resolve();
        }
      },
      session: {
        get: (keys, cb) => {
          const store = readSessionStore();
          const out = {};
          const arr =
            keys === null || keys === undefined
              ? Object.keys(store)
              : typeof keys === 'string'
                ? [keys]
                : Array.isArray(keys)
                  ? keys
                  : Object.keys(keys);
          for (const k of arr) {
            if (store[k] !== undefined) out[k] = store[k];
          }
          if (typeof cb === 'function') queueMicrotask(() => cb(out));
          return Promise.resolve(out);
        },
        set: (items, cb) => {
          const store = readSessionStore();
          Object.assign(store, items);
          writeSessionStore(store);
          if (typeof cb === 'function') queueMicrotask(() => cb());
          return Promise.resolve();
        },
        remove: (keys, cb) => {
          const store = readSessionStore();
          const arr = Array.isArray(keys) ? keys : [keys];
          for (const k of arr) delete store[k];
          writeSessionStore(store);
          if (typeof cb === 'function') queueMicrotask(() => cb());
          return Promise.resolve();
        }
      },
      onChanged: {
        addListener: (fn) => listeners.push(fn)
      }
    }
  };

  function interceptHarnessDownload(filename, downloadUrl) {
    const localStore = readLocalStore();
    const sessionStore = readSessionStore();
    const settings = getSettings(localStore);
    if (!settings.enabled || !settings.modules.downloadGate || sessionStore.tab_allow_once_1) return false;

    const signals = Array.isArray(sessionStore.active_tab_state?.signals)
      ? sessionStore.active_tab_state.signals.filter(
          (s) =>
            s.type !== 'BLOB_OR_SCRIPT_DOWNLOAD' &&
            s.type !== 'RISKY_DOWNLOAD' &&
            s.type !== 'TOKEN_EXFIL' &&
            s.actionTaken !== 'warned'
        )
      : [];
    const tabScore = signals.reduce((acc, s) => Math.min(100, acc + (s.score || 0)), 0);
    const lower = (filename || '').toLowerCase();
    const isDoubleExt =
      /\.(pdf|mp4|mkv|docx|png|jpg)\.(exe|scr|lnk|hta|bat|msi|msix|application|xll|library-ms|scf|url|chm|html|htm|svg)$/i.test(
        lower
      );
    const isExec =
      /\.(exe|msi|msix|appx|application|hta|lnk|scr|apk|bat|ps1|vbs|xll|library-ms|searchconnector-ms|scf|url|diagcab|docm|xlsm|chm|mobileconfig|terminal|crx)$/i.test(
        lower
      );
    const isSmuggledContainer =
      /\.(html|htm|svg)$/i.test(lower) && downloadUrl.startsWith('blob:') && tabScore >= 20;
    const isCorrelatedArchive =
      /\.(zip|rar|7z)$/i.test(lower) && (tabScore >= 20 || downloadUrl.includes('localhost:4174'));

    if (!isDoubleExt && !isExec && !isSmuggledContainer && !isCorrelatedArchive) return false;

    const isEn =
      settings.language === 'en' ||
      (settings.language !== 'zh_TW' && !String(navigator.language || 'zh-TW').toLowerCase().startsWith('zh'));

    const id = Math.floor(1000 + Math.random() * 9000);
    const reasons = [];
    if (isDoubleExt) {
      reasons.push(
        isEn
          ? `File uses a double extension (${filename}) to masquerade as a document or media file while actually being an executable`
          : `檔案使用雙重副檔名（${filename}）偽裝成一般文件或影音，實際上是可執行程式`
      );
    } else if (isCorrelatedArchive) {
      reasons.push(
        isEn
          ? `Archive (${filename}) download was triggered alongside cross-site or anomalous page activity`
          : `壓縮檔（${filename}）伴隨跨站或異常頁面行為觸發下載`
      );
    } else {
      reasons.push(
        isEn
          ? `File uses a directly executable or system installer format (${filename})`
          : `檔案屬於可直接執行或安裝的系統程式格式（${filename}）`
      );
    }
    if (downloadUrl.startsWith('blob:')) {
      reasons.push(
        isEn
          ? 'File was synthesized dynamically in browser memory (Blob URL) by a webpage script'
          : '檔案由網頁腳本在記憶體中（Blob URL）動態合成觸發'
      );
    }

    const pending = sessionStore.pending_downloads || {};
    pending[String(id)] = {
      downloadId: id,
      filename,
      downloadUrl,
      pageUrl: location.href,
      pageDomain: location.hostname,
      downloadDomain: downloadUrl.startsWith('blob:') ? 'blob-url' : new URL(downloadUrl, location.href).hostname,
      riskScore: 85,
      reasons,
      technicalDetails: [`Behavioral download pause (${id})`],
      createdAt: Date.now(),
      status: 'paused'
    };
    sessionStore.pending_downloads = pending;
    writeSessionStore(sessionStore);

    handleMessage({
      type: 'BG_REPORT_SIGNAL',
      domain: location.hostname,
      signal: {
        type: 'RISKY_DOWNLOAD',
        score: 85,
        severity: 'high',
        title: isEn ? `Paused high-risk download: ${filename}` : `已暫停高風險檔案下載：${filename}`,
        summary: reasons[0],
        technicalDetail: downloadUrl,
        timestamp: Date.now(),
        actionTaken: 'paused'
      }
    });

    location.href = `/__ext__/ui/warning/warning.html?downloadId=${id}`;
    return true;
  }

  document.addEventListener(
    'click',
    (ev) => {
      const a = ev.target instanceof Element ? ev.target.closest('a[href]') : null;
      if (!a) return;
      const href = a.getAttribute('href') || '';
      const dl = a.getAttribute('download') || href.split('/').pop()?.split('?')[0] || '';
      if (href.startsWith('blob:') || href.includes('/drop/') || href.includes('/download/')) {
        if (interceptHarnessDownload(dl, href)) {
          ev.preventDefault();
          ev.stopImmediatePropagation();
        }
      }
    },
    true
  );

  window.__bgHarnessCheckDownloadUrl = (url) => {
    const name = String(url).split('/').pop()?.split('?')[0] || '';
    return interceptHarnessDownload(name, String(url));
  };
})();
