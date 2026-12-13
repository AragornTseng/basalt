export type SignalType =
  | 'FINGERPRINT_BURST'
  | 'SUSPICIOUS_OVERLAY'
  | 'FAKE_CODEC_OR_SCAREWARE'
  | 'FULLSCREEN_HIJACK'
  | 'CLICKFIX_CLIPBOARD'
  | 'CLIPBOARD_SWAP'
  | 'CLIPBOARD_SNOOP'
  | 'COPY_SMUGGLING'
  | 'DECEPTIVE_NOTIFICATION'
  | 'CLICKJACKING_OVERLAY'
  | 'POPUNDER_HIJACK'
  | 'SKIMMER_EXFIL'
  | 'WEBSOCKET_EXFIL'
  | 'WEBRTC_OR_WORKER_EXFIL'
  | 'AUTOFILL_HIJACK'
  | 'TOKEN_EXFIL'
  | 'BLOB_OR_SCRIPT_DOWNLOAD'
  | 'RISKY_DOWNLOAD'
  | 'DIRECT_DISK_DROPPER'
  | 'LOCAL_NETWORK_PROBE'
  | 'FILEJACKING_BLOCK'
  | 'MEDIA_CAPTURE_HIJACK'
  | 'HARDWARE_PERIPHERAL_HIJACK'
  | 'UI_HOSTAGE_LOCK'
  | 'DANGEROUS_PROTOCOL'
  | 'HISTORY_STUFFING'
  | 'ROGUE_SERVICE_WORKER'
  | 'COMPUTE_HIJACKING';

export type Severity = 'low' | 'medium' | 'high';

export type ProtectionModuleKey =
  | 'overlayHijack'
  | 'clipboardGuard'
  | 'downloadGate'
  | 'skimmerGuard'
  | 'tokenExfilWarn'
  | 'runtimeIsolation';

export type LanguagePreference = 'auto' | 'zh_TW' | 'en';
export type ResolvedLocale = 'zh_TW' | 'en';

export interface BasaltSettings {
  enabled: boolean;
  pausedUntil?: number; // Epoch ms for temporary 15-minute pause (auto-resumes when Date.now() >= pausedUntil)
  onboardingDismissed?: boolean; // Dismissible calm first-use tip inside Popup (never opens intrusive tabs)
  language: LanguagePreference;
  modules: Record<ProtectionModuleKey, boolean>;
  allowlist: string[]; // User-managed local allowlist ONLY (zero hardcoded domain lists)
}

export type BlueGateSettings = BasaltSettings;

export interface RiskSignal {
  type: SignalType;
  score: number;
  severity: Severity;
  title: string;
  summary: string;
  technicalDetail?: string;
  timestamp: number;
  actionTaken: 'recorded' | 'warned' | 'blocked' | 'paused';
  silentUi?: boolean;
}

export interface TabRiskState {
  tabId: number;
  domain: string;
  score: number;
  level: 'safe' | 'warn' | 'danger';
  signals: RiskSignal[];
  lastUpdated: number;
  recentBlobDownloadAt?: number;
}

export interface SecurityEventLogEntry {
  id: string;
  timestamp: number;
  domain: string;
  type: SignalType;
  severity: Severity;
  actionTaken: 'recorded' | 'warned' | 'blocked' | 'paused';
  title: string;
  summary: string;
  technicalDetail?: string;
}

export interface DailyStats {
  date: string; // YYYY-MM-DD
  blockedThreats: number;
  pausedDownloads: number;
  warningsShown: number;
}

export interface PendingDownloadWarning {
  downloadId: number;
  filename: string;
  downloadUrl: string;
  pageUrl: string;
  pageDomain: string;
  downloadDomain: string;
  riskScore: number;
  reasons: string[];
  technicalDetails: string[];
  createdAt: number;
  status: 'paused' | 'cancelled' | 'resumed';
}

export interface MainToIsolatedPayload {
  nonce: string;
  signal: Omit<RiskSignal, 'timestamp'>;
}
