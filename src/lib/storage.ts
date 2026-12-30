import type { ScanHistoryItem, ScanResult, UserSettings } from '../types/inspector';

const STORAGE_KEY = 'link_detective_history_v2';
const LEGACY_KEY = 'tracelink_scan_history_v1';
const SETTINGS_KEY = 'link_detective_settings_v1';
const MAX_HISTORY_ITEMS = 25;

export const DEFAULT_SETTINGS: UserSettings = {
  theme: 'light',
  readingSize: 'standard',
  includeScriptUrls: true,
  followMetaRefresh: true,
  verifyDownloads: true,
};

function isValidScanResult(obj: unknown): obj is ScanResult {
  if (!obj || typeof obj !== 'object') return false;
  const r = obj as Partial<ScanResult>;
  return (
    typeof r.id === 'string' &&
    typeof r.finalUrl === 'string' &&
    Array.isArray(r.hops) &&
    Array.isArray(r.links) &&
    Array.isArray(r.downloads) &&
    Array.isArray(r.stages) &&
    Boolean(r.pageMetadata)
  );
}

export function loadScanHistory(): ScanHistoryItem[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.filter(
          (item): item is ScanHistoryItem =>
            item &&
            typeof item.id === 'string' &&
            typeof item.finalUrl === 'string' &&
            isValidScanResult(item.result)
        );
      }
    }
    // Ignore incompatible legacy v1 records cleanly without crashing
    if (window.localStorage.getItem(LEGACY_KEY)) {
      window.localStorage.removeItem(LEGACY_KEY);
    }
    return [];
  } catch {
    return [];
  }
}

export function saveScanHistory(items: ScanHistoryItem[]): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(items.slice(0, MAX_HISTORY_ITEMS)));
  } catch {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(items.slice(0, 8)));
    } catch {
      // Ignore storage quota errors
    }
  }
}

export function addResultToHistory(
  existing: ScanHistoryItem[],
  result: ScanResult
): ScanHistoryItem[] {
  const entry: ScanHistoryItem = {
    id: result.id,
    inputUrl: result.inputUrl,
    finalUrl: result.finalUrl,
    finalHostname: result.finalHostname,
    pageTitle: result.pageTitle,
    scannedAt: result.scannedAt,
    overallRiskScore: result.overallRiskScore,
    overallRiskLevel: result.overallRiskLevel,
    totalHops: result.summary.totalHops,
    hiddenLinks: result.summary.hiddenLinks,
    totalLinks: result.summary.totalLinks,
    result,
  };

  const filtered = existing.filter(
    (item) =>
      item.result.normalizedStartUrl !== result.normalizedStartUrl &&
      item.inputUrl !== result.inputUrl
  );

  const next = [entry, ...filtered].slice(0, MAX_HISTORY_ITEMS);
  saveScanHistory(next);
  return next;
}

export function removeHistoryItem(
  existing: ScanHistoryItem[],
  id: string
): ScanHistoryItem[] {
  const next = existing.filter((item) => item.id !== id);
  saveScanHistory(next);
  return next;
}

export function clearScanHistory(): ScanHistoryItem[] {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
  return [];
}

export function loadSettings(): UserSettings {
  try {
    const raw = window.localStorage.getItem(SETTINGS_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<UserSettings>;
    return {
      theme:
        parsed.theme === 'dark' || parsed.theme === 'light' || parsed.theme === 'system'
          ? parsed.theme
          : DEFAULT_SETTINGS.theme,
      readingSize:
        parsed.readingSize === 'standard' || parsed.readingSize === 'large' || parsed.readingSize === 'xlarge'
          ? parsed.readingSize
          : DEFAULT_SETTINGS.readingSize,
      includeScriptUrls:
        typeof parsed.includeScriptUrls === 'boolean'
          ? parsed.includeScriptUrls
          : DEFAULT_SETTINGS.includeScriptUrls,
      followMetaRefresh:
        typeof parsed.followMetaRefresh === 'boolean'
          ? parsed.followMetaRefresh
          : DEFAULT_SETTINGS.followMetaRefresh,
      verifyDownloads:
        typeof parsed.verifyDownloads === 'boolean'
          ? parsed.verifyDownloads
          : DEFAULT_SETTINGS.verifyDownloads,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(settings: UserSettings): void {
  try {
    window.localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  } catch {
    // Ignore
  }
}
