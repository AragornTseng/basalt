# Basalt — 隱私權政策（Privacy Policy）

最後更新日期：2026 年 12 月 14 日

## 1. 核心承諾：零資料蒐集、零明文讀取、零硬碟紀錄、零網路回傳

**Basalt** 採用 **100% 使用者本機端純行為運算架構**。開發團隊沒有架設任何後端接收伺服器，亦未整合任何第三方分析、遙測或追蹤套件（如 Google Analytics、Sentry 等）。

安裝並使用 Basalt 時，我們 **絕不蒐集、上傳、傳送、分享或販售** 您的任何個人資料，且在插件本機程式碼中亦遵守以下最高隱私邊界：
- **零明文讀取（Zero-Plaintext Inspection）**：Basalt 的表單防側錄與憑證外洩監測模組 **完全不讀取、不複製、不暫存** 您輸入的密碼字元、信用卡號、`document.cookie` 內容、`localStorage` 內容值或任何 `fetch` / `XHR` / `WebSocket` 封包內容字串，僅透過 DOM 欄位屬性時序、外部跨站腳本呼叫堆疊（Call Stack）與跨網域傳輸邊界進行結構化攔截。
- **零硬碟瀏覽紀錄（Volatile RAM Logs Only）**：所有攔截事件紀錄、分頁單次放行狀態與統計計數器 **僅暫存於瀏覽器揮發性記憶體（`chrome.storage.session`）**，當您關閉 Chrome 瀏覽器時即由系統自動徹底銷毀，硬碟上絕不留存任何曾造訪的網站網域或下載檔名（無痕模式 `Incognito` 下連記憶體紀錄亦不寫入）。
- **零雲端同步與零連網（Zero Sync & Zero Network）**：本機模組開關設定僅存放於 `chrome.storage.local`，絕不使用 `chrome.storage.sync` 將任何設定或信任名單同步至雲端帳號。

---

## 2. 本機端最小權限用途說明

為於瀏覽器本地即時阻擋惡意網頁行為，Basalt 僅申請兩項最小必要權限並在您的裝置本機執行處理：

1. **網頁執行期行為防護（`http://*/*`, `https://*/*`）**：
   - 於本機瀏覽器內即時偵測偽造系統彈窗、透明點擊劫持層、剪貼簿惡意系統指令植入、表單跨站背景竊資時序、非預期跨站彈跳視窗及公開外網探測本機埠號之行為。
   - 不會存取 `file:///` 本機硬碟檔案或 `chrome://` 瀏覽器內部設定頁。
2. **下載安全確認（`downloads` 權限）**：
   - 僅於本機檢查下載項目之副檔名結構（如雙重副檔名、執行檔或免執行檔落地格式）與觸發情境，於高風險時暫停下載供您確認；暫停狀態僅存於揮發性記憶體，不會讀取或上傳檔案內容。
3. **本機模組開關儲存（`storage` 權限）**：
   - `chrome.storage.local` **僅儲存** 防護模組開關布林值、新手提示關閉狀態與使用者主動加入的信任網域名單；本次工作階段的攔截紀錄僅存於純記憶體 `chrome.storage.session`，關閉瀏覽器自動清空。

---

## 3. 使用者控制權與法規遵循（GDPR / CCPA / 台灣個資法 / Chrome Web Store 政策）

- 因 Basalt 不進行任何遠端個人資料蒐集或處理（No Personal Data Processing by Data Controller），無任何使用者資料離開您的個人裝置。
- 您可隨時於 Basalt「偏好設定」頁面執行本機防護與隱私自我檢測、獨立關閉任一防護模組、管理信任網站名單、一鍵清除記憶體暫存紀錄，或直接移除本擴充功能以徹底刪除所有本機設定。

---

## English Summary (Chrome Web Store Limited Use & Zero-Plaintext Disclosure)

Basalt processes all security checks **100% locally on your device** and makes **zero external network requests**.
- **Zero-Plaintext Architecture**: Basalt never reads, copies, serializes, or inspects the plaintext values of passwords, credit card inputs, `document.cookie`, `localStorage` values, or HTTP/WebSocket request bodies. Skimmer and credential-exfiltration defenses operate strictly on DOM getter timing, V8 call-stack origin taint, and cross-site boundary checks.
- **Zero Disk History**: All security event logs, per-tab temporary bypass flags, and counters live exclusively in volatile RAM (`chrome.storage.session`) and are automatically destroyed when Chrome closes (and skipped entirely in Incognito windows). Only boolean module toggles and user-configured trusted domains are saved locally in `chrome.storage.local`.
- **Chrome Web Store Limited Use**: Basalt collects, transmits, shares, and sells **zero** user data, strictly adhering to the Chrome Web Store User Data Policy and Limited Use requirements.
