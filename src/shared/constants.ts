import type { BasaltSettings, SignalType } from './types';

export const SETTINGS_STORAGE_KEY = 'basalt_settings';
export const LEGACY_SETTINGS_STORAGE_KEY = 'bluegate_settings';

/**
 * 100% Pure Behavioral Configuration — ZERO hardcoded domain blacklists or vendor allowlists.
 */
export const DEFAULT_SETTINGS: BasaltSettings = {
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

export function isProtectionActive(
  settings: Pick<BasaltSettings, 'enabled' | 'pausedUntil'>,
  now = Date.now()
): boolean {
  if (!settings.enabled) return false;
  if (settings.pausedUntil && settings.pausedUntil > now) return false;
  return true;
}

export const SIGNAL_WEIGHTS: Record<SignalType, number> = {
  FINGERPRINT_BURST: 20,
  SUSPICIOUS_OVERLAY: 50,
  FAKE_CODEC_OR_SCAREWARE: 65,
  FULLSCREEN_HIJACK: 75,
  CLICKFIX_CLIPBOARD: 80,
  CLIPBOARD_SWAP: 85,
  CLIPBOARD_SNOOP: 55,
  COPY_SMUGGLING: 45,
  DECEPTIVE_NOTIFICATION: 55,
  CLICKJACKING_OVERLAY: 50,
  POPUNDER_HIJACK: 40,
  SKIMMER_EXFIL: 90,
  WEBSOCKET_EXFIL: 90,
  WEBRTC_OR_WORKER_EXFIL: 90,
  AUTOFILL_HIJACK: 80,
  TOKEN_EXFIL: 15,
  BLOB_OR_SCRIPT_DOWNLOAD: 10,
  RISKY_DOWNLOAD: 65,
  DIRECT_DISK_DROPPER: 85,
  LOCAL_NETWORK_PROBE: 70,
  FILEJACKING_BLOCK: 75,
  MEDIA_CAPTURE_HIJACK: 80,
  HARDWARE_PERIPHERAL_HIJACK: 85,
  UI_HOSTAGE_LOCK: 80,
  DANGEROUS_PROTOCOL: 85,
  HISTORY_STUFFING: 35,
  ROGUE_SERVICE_WORKER: 65,
  COMPUTE_HIJACKING: 65
};

export const RISK_THRESHOLDS = {
  WARN: 30,
  DANGER: 60
} as const;

export const MAX_EVENT_LOG_ENTRIES = 200;

export const BRIDGE_EVENT_NAME = '__basalt_signal_v1__';
