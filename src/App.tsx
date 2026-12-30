import {
  AlertTriangle,
  ArrowDown,
  ArrowUpRight,
  CalendarClock,
  Check,
  Clock,
  Copy,
  Database,
  Download,
  Eye,
  FileCode2,
  FileDown,
  FileJson,
  GitBranch,
  Home,
  Link2,
  Loader2,
  Menu,
  MessageSquareText,
  Moon,
  Network,
  PlayCircle,
  Printer,
  Radar,
  Settings,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sun,
  Type,
  WifiOff,
  X,
} from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AdsAndTrapsView } from './components/AdsAndTrapsView';
import { DangerAlertSign } from './components/DangerAlertSign';
import { DiscoveryGraphView } from './components/DiscoveryGraphView';
import { DomainTrustView } from './components/DomainTrustView';
import { DownloadGuardView } from './components/DownloadGuardView';
import { DownloadInspector } from './components/DownloadInspector';
import { HistoryCompareView } from './components/HistoryCompareView';
import { InstallAppView, useOnlineStatus } from './components/InstallAppView';
import { LinksTable } from './components/LinksTable';
import { LookalikeCheckView } from './components/LookalikeCheckView';
import { MessageScannerView } from './components/MessageScannerView';
import { PageInspector } from './components/PageInspector';
import { BatchScannerPanel, QrScannerPanel } from './components/QrAndBatchPanel';
import { RedirectMap } from './components/RedirectMap';
import { RiskGuideView } from './components/RiskGuideView';
import { SafeSimulatorView } from './components/SafeSimulatorView';
import { SafetyCardView } from './components/SafetyCardView';
import { ScanSkeleton } from './components/ScanSkeleton';
import { SettingsView } from './components/SettingsView';
import { ThreatFeedsView } from './components/ThreatFeedsView';
import { apiUrl, getApiErrorMessage } from './lib/api';
import {
  formatLatency,
  formatRelativeTime,
  formatRiskLabel,
  isSafeHttpUrl,
  riskExplanation,
  riskSurfaceClass,
  riskTextClass,
} from './lib/format';
import { buildTextReport, exportScanJson } from './lib/report';
import {
  addResultToHistory,
  clearScanHistory,
  loadScanHistory,
  loadSettings,
  removeHistoryItem,
  saveSettings,
} from './lib/storage';
import { preCheckPastedUrl } from './lib/urlPreCheck';
import type {
  InspectApiError,
  ScanHistoryItem,
  ScanResult,
  UserSettings,
} from './types/inspector';

type NavView =
  | 'home'
  | 'scanner'
  | 'message-scanner'
  | 'domain-trust'
  | 'lookalike'
  | 'safety-card'
  | 'threat-feeds'
  | 'install-app'
  | 'redirects'
  | 'layer-graph'
  | 'hidden-links'
  | 'ads-traps'
  | 'downloads'
  | 'download-guard'
  | 'simulator'
  | 'page-preview'
  | 'history'
  | 'safety-guide'
  | 'settings';

type ScanMode = 'single' | 'batch' | 'qr';

const SAMPLE_LINKS = [
  { label: 'a multi-stop link', url: 'https://httpbin.org/redirect/2' },
  { label: 'a simple webpage', url: 'https://example.com' },
];

export default function App() {
  const [activeView, setActiveView] = useState<NavView>('home');
  const [scanMode, setScanMode] = useState<ScanMode>('single');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [settings, setSettings] = useState<UserSettings>(() => loadSettings());
  const [urlInput, setUrlInput] = useState('');

  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>(() => loadScanHistory());

  const [toast, setToast] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const livePreCheck = useMemo(() => preCheckPastedUrl(urlInput), [urlInput]);
  const isOnline = useOnlineStatus();

  // Sync light/dark theme class on <html>
  useEffect(() => {
    const root = document.documentElement;
    const apply = (isDark: boolean) => {
      root.classList.toggle('dark', isDark);
    };

    if (settings.theme === 'dark') {
      apply(true);
      return;
    }
    if (settings.theme === 'light') {
      apply(false);
      return;
    }
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    apply(mq.matches);
    const handler = (e: MediaQueryListEvent) => apply(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, [settings.theme]);

  // Apply easy-reading text size globally
  useEffect(() => {
    const px =
      settings.readingSize === 'xlarge'
        ? '20px'
        : settings.readingSize === 'large'
          ? '18px'
          : '16px';
    document.documentElement.style.fontSize = px;
  }, [settings.readingSize]);

  // Handle incoming PWA Share Target query parameters
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const sharedUrl = params.get('shared_url') || params.get('url');
    const sharedText = params.get('shared_text');
    if (sharedUrl && sharedUrl.trim()) {
      setUrlInput(sharedUrl.trim());
      setActiveView('scanner');
      window.history.replaceState({}, '', window.location.pathname);
    } else if (sharedText && sharedText.trim()) {
      setActiveView('message-scanner');
      window.history.replaceState({}, '', window.location.pathname);
    }
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    };
  }, []);

  const updateSettings = useCallback((next: UserSettings) => {
    setSettings(next);
    saveSettings(next);
  }, []);

  const toggleQuickTheme = () => {
    const currentlyDark = document.documentElement.classList.contains('dark');
    updateSettings({ ...settings, theme: currentlyDark ? 'light' : 'dark' });
  };

  const cycleReadingSize = () => {
    const next =
      settings.readingSize === 'standard'
        ? 'large'
        : settings.readingSize === 'large'
          ? 'xlarge'
          : 'standard';
    updateSettings({ ...settings, readingSize: next });
    showToast(
      next === 'xlarge'
        ? 'Text size: Extra Large'
        : next === 'large'
          ? 'Text size: Large'
          : 'Text size: Standard'
    );
  };

  const showToast = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current !== null) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
      toastTimerRef.current = null;
    }, 2200);
  }, []);

  const copyToClipboard = useCallback(
    async (text: string, label = 'Copied to clipboard') => {
      try {
        await navigator.clipboard.writeText(text);
        showToast(label);
      } catch {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        try {
          document.execCommand('copy');
          showToast(label);
        } catch {
          showToast('Copy unavailable in this browser');
        } finally {
          document.body.removeChild(textarea);
        }
      }
    },
    [showToast]
  );

  const runInspection = useCallback(
    async (targetUrl: string, goToView: NavView = 'home') => {
      const trimmed = targetUrl.trim();
      if (!trimmed) {
        setScanError('Paste a web address first so we know what to analyze.');
        inputRef.current?.focus();
        return;
      }

      setActiveView(goToView);
      setScanMode('single');
      setUrlInput(trimmed);
      setScanError(null);
      setIsScanning(true);

      try {
        const res = await fetch(apiUrl('/api/inspect'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: trimmed,
            includeScriptUrls: settings.includeScriptUrls,
            followMetaRefresh: settings.followMetaRefresh,
            verifyDownloads: settings.verifyDownloads,
          }),
        });

        const payload = (await res.json()) as ScanResult | InspectApiError;
        if (!res.ok || 'error' in payload) {
          const message =
            'error' in payload && typeof payload.error === 'string'
              ? payload.error
              : 'We could not analyze that link right now. Please try again.';
          setScanError(message);
          return;
        }

        setActiveResult(payload);
        setHistory((prev) => addResultToHistory(prev, payload));
      } catch {
        setScanError(
          getApiErrorMessage(
            'Could not reach the Link Detective service. Check your connection and try again.'
          )
        );
      } finally {
        setIsScanning(false);
      }
    },
    [settings.includeScriptUrls, settings.followMetaRefresh, settings.verifyDownloads]
  );

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (livePreCheck.nonWebScheme) {
      inputRef.current?.focus();
      return;
    }
    void runInspection(urlInput, activeView === 'scanner' ? 'scanner' : 'home');
  };

  const navigate = (view: NavView) => {
    setActiveView(view);
    setMobileMenuOpen(false);
    if (view === 'scanner') {
      window.setTimeout(() => inputRef.current?.focus(), 40);
    }
  };

  const handleSelectHistory = (item: ScanHistoryItem) => {
    setActiveResult(item.result);
    setUrlInput(item.inputUrl);
    setScanError(null);
    setActiveView('home');
  };

  const navItems: { id: NavView; label: string; icon: typeof Home; badge?: number }[] = [
    { id: 'home', label: 'Security Dashboard', icon: Home },
    { id: 'scanner', label: 'Link Scanner', icon: Radar },
    { id: 'message-scanner', label: 'Message Scanner', icon: MessageSquareText },
    { id: 'domain-trust', label: 'Domain & SSL', icon: CalendarClock },
    { id: 'lookalike', label: 'Lookalike Check', icon: Eye },
    { id: 'safety-card', label: 'Safety Card', icon: Share2 },
    {
      id: 'layer-graph',
      label: 'Layer Discovery',
      icon: Network,
    },
    {
      id: 'redirects',
      label: 'Redirect Explorer',
      icon: GitBranch,
      badge: activeResult ? activeResult.summary.totalHops : undefined,
    },
    {
      id: 'hidden-links',
      label: 'Hidden Links',
      icon: Link2,
      badge: activeResult ? activeResult.summary.totalLinks : undefined,
    },
    {
      id: 'ads-traps',
      label: 'Ads & Traps',
      icon: ShieldAlert,
      badge: activeResult?.adWarnings ? activeResult.adWarnings.length : undefined,
    },
    {
      id: 'downloads',
      label: 'Download Inspector',
      icon: FileDown,
      badge: activeResult ? activeResult.summary.downloadCount : undefined,
    },
    { id: 'download-guard', label: 'Download Guard', icon: ShieldCheck },
    { id: 'simulator', label: 'Safe Simulator', icon: PlayCircle },
    { id: 'page-preview', label: 'Page Inspector', icon: FileCode2 },
    { id: 'threat-feeds', label: 'Threat Feeds', icon: Database },
    { id: 'install-app', label: 'Install App', icon: Smartphone },
    {
      id: 'history',
      label: 'Scan History',
      icon: Clock,
      badge: history.length > 0 ? history.length : undefined,
    },
    { id: 'safety-guide', label: 'Safety Guide', icon: AlertTriangle },
    { id: 'settings', label: 'Settings', icon: Settings },
  ];

  const renderScannerBox = (compact = false) => (
    <section aria-label="URL Scanner" className="surface-elevated rounded-xl p-5 sm:p-6">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-rule mb-5">
        {(
          [
            { key: 'single', label: 'Single URL' },
            { key: 'batch', label: 'Batch scan' },
            { key: 'qr', label: 'QR code' },
          ] as { key: ScanMode; label: string }[]
        ).map((tab) => {
          const active = scanMode === tab.key;
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => setScanMode(tab.key)}
              className={`relative pb-3 text-sm font-medium transition-colors duration-150 cursor-pointer whitespace-nowrap ${
                active ? 'text-ink' : 'text-ink-muted hover:text-ink-secondary'
              }`}
            >
              {tab.label}
              {active && (
                <span aria-hidden="true" className="absolute inset-x-0 bottom-[-1px] h-[2px] bg-accent" />
              )}
            </button>
          );
        })}
      </div>

      {scanMode === 'single' ? (
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="flex flex-col sm:flex-row gap-2.5">
            <div className="relative flex-1 min-w-0">
              {livePreCheck.level === 'danger' ? (
                <ShieldAlert
                  className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-risk-high pointer-events-none"
                  aria-hidden="true"
                />
              ) : livePreCheck.level === 'caution' ? (
                <AlertTriangle
                  className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-risk-caution pointer-events-none"
                  aria-hidden="true"
                />
              ) : (
                <Link2
                  className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-ink-muted pointer-events-none"
                  aria-hidden="true"
                />
              )}
              <input
                ref={inputRef}
                type="text"
                inputMode="url"
                value={urlInput}
                onChange={(e) => {
                  setUrlInput(e.target.value);
                  if (scanError) setScanError(null);
                }}
                placeholder="Paste any URL, shortened link, or download page…"
                aria-label="URL to analyze"
                aria-invalid={livePreCheck.level === 'danger'}
                className={`w-full pl-10 pr-10 ${
                  compact ? 'py-2.5 text-sm' : 'py-3.5 text-base'
                } bg-canvas rounded-lg text-ink placeholder:text-ink-muted border ${
                  livePreCheck.level === 'danger'
                    ? 'border-risk-high focus:border-risk-high'
                    : livePreCheck.level === 'caution'
                      ? 'border-risk-caution focus:border-risk-caution'
                      : 'border-transparent focus:border-accent'
                } focus:outline-none transition-colors duration-150`}
              />
              {urlInput && !isScanning && (
                <button
                  type="button"
                  onClick={() => {
                    setUrlInput('');
                    setScanError(null);
                    inputRef.current?.focus();
                  }}
                  aria-label="Clear URL"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-ink-muted hover:text-ink rounded cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              )}
            </div>

            <button
              type="submit"
              disabled={isScanning || livePreCheck.nonWebScheme}
              className={`inline-flex items-center justify-center gap-2 px-6 ${
                compact ? 'py-2.5' : 'py-3.5'
              } text-sm font-semibold text-surface ${
                livePreCheck.level === 'danger'
                  ? 'bg-risk-high hover:opacity-90'
                  : 'bg-accent hover:bg-accent-hover'
              } disabled:opacity-60 disabled:cursor-not-allowed rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer`}
            >
              {isScanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  Analyzing…
                </>
              ) : livePreCheck.nonWebScheme ? (
                'Blocked'
              ) : livePreCheck.level === 'danger' ? (
                'Inspect Safely'
              ) : (
                'Analyze Link'
              )}
            </button>
          </div>

          {livePreCheck.level !== 'none' && (
            <DangerAlertSign
              check={livePreCheck}
              compact={compact}
              onClear={() => {
                setUrlInput('');
                setScanError(null);
                inputRef.current?.focus();
              }}
            />
          )}

          <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-xs text-ink-secondary">
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={settings.followMetaRefresh}
                  onChange={(e) =>
                    updateSettings({ ...settings, followMetaRefresh: e.target.checked })
                  }
                  className="h-3.5 w-3.5 accent-accent"
                />
                Follow auto jumps
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={settings.includeScriptUrls}
                  onChange={(e) =>
                    updateSettings({ ...settings, includeScriptUrls: e.target.checked })
                  }
                  className="h-3.5 w-3.5 accent-accent"
                />
                Inspect script links
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={settings.verifyDownloads}
                  onChange={(e) =>
                    updateSettings({ ...settings, verifyDownloads: e.target.checked })
                  }
                  className="h-3.5 w-3.5 accent-accent"
                />
                Verify downloads
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-ink-muted">
              <span>Try</span>
              {SAMPLE_LINKS.map((sample, i) => (
                <span key={sample.url} className="inline-flex items-center gap-2">
                  {i > 0 && <span>or</span>}
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => void runInspection(sample.url, activeView)}
                    className="text-accent hover:text-accent-hover underline underline-offset-4 decoration-accent/30 hover:decoration-accent font-medium disabled:opacity-50 cursor-pointer"
                  >
                    {sample.label}
                  </button>
                </span>
              ))}
            </div>
          </div>

          {scanError && (
            <div
              role="alert"
              className="flex items-start gap-2.5 px-4 py-3 text-sm text-risk-high bg-risk-high-bg rounded-lg"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
              <p className="leading-relaxed">{scanError}</p>
            </div>
          )}
        </form>
      ) : scanMode === 'batch' ? (
        <BatchScannerPanel
          options={{
            includeScriptUrls: settings.includeScriptUrls,
            followMetaRefresh: settings.followMetaRefresh,
            verifyDownloads: settings.verifyDownloads,
          }}
          onScanComplete={(res) => setHistory((prev) => addResultToHistory(prev, res))}
          onOpenResult={(res) => {
            setActiveResult(res);
            setUrlInput(res.inputUrl);
            setScanMode('single');
          }}
        />
      ) : (
        <QrScannerPanel onDecodedUrl={(decoded) => void runInspection(decoded, 'home')} />
      )}
    </section>
  );

  const renderReportHeader = (result: ScanResult) => (
    <section aria-label="Scan report summary" className="surface-elevated rounded-xl p-6 sm:p-8 space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 pb-6 border-b border-rule">
        <div className="min-w-0 space-y-1">
          <p className="text-xs text-ink-muted tabular-nums">
            Analyzed {formatRelativeTime(result.scannedAt)} · {formatLatency(result.totalDurationMs)}
          </p>
          <h2 className="text-lg sm:text-xl font-semibold text-ink truncate">
            {result.pageTitle || result.finalHostname}
          </h2>
          <p className="text-xs font-mono text-ink-secondary break-all">
            Final destination: {result.finalUrl}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 no-print">
          <button
            type="button"
            onClick={() => void copyToClipboard(buildTextReport(result), 'Copied scan report')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
          >
            <Copy className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            Copy report
          </button>
          <button
            type="button"
            onClick={() => {
              exportScanJson(result);
              showToast('Downloaded JSON report');
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
          >
            <FileJson className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            PDF / Print
          </button>
          {isSafeHttpUrl(result.finalUrl) && (
            <a
              href={result.finalUrl}
              target="_blank"
              rel="noopener noreferrer"
              referrerPolicy="no-referrer"
              className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink hover:bg-surface-muted rounded-md transition-colors duration-150"
            >
              Visit
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          )}
        </div>
      </div>

      {/* Safety verdict + stats */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className={`lg:col-span-5 rounded-xl p-5 ${riskSurfaceClass(result.overallRiskLevel)}`}>
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider opacity-80">
              {result.overallRiskLevel === 'low'
                ? 'Green'
                : result.overallRiskLevel === 'caution'
                  ? 'Yellow'
                  : 'Red'}{' '}
              · Safety check
            </span>
            <span className="text-sm font-mono font-semibold tabular-nums">
              {result.overallRiskScore}/100
            </span>
          </div>
          <div className="mt-1.5 text-xl font-semibold">
            {formatRiskLabel(result.overallRiskLevel)}
          </div>
          <p className="mt-1.5 text-xs leading-relaxed opacity-90">
            {riskExplanation(result.overallRiskLevel)}
          </p>
        </div>

        <dl className="lg:col-span-7 grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div>
            <dt className="text-xs text-ink-muted">Redirects</dt>
            <dd className="mt-1 text-xl font-semibold text-ink tabular-nums">
              {result.summary.redirectCount}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Outside domains</dt>
            <dd className="mt-1 text-xl font-semibold text-ink tabular-nums">
              {result.summary.externalDomains}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Ads / pop-ups</dt>
            <dd
              className={`mt-1 text-xl font-semibold tabular-nums ${
                (result.adWarnings?.length ?? 0) > 0 ? 'text-risk-caution' : 'text-ink'
              }`}
            >
              {result.adWarnings?.length ?? 0}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Suspicious buttons</dt>
            <dd
              className={`mt-1 text-xl font-semibold tabular-nums ${
                result.pageMetadata.buttons.filter((b) => b.isMisleading).length > 0
                  ? 'text-risk-high'
                  : 'text-ink'
              }`}
            >
              {result.pageMetadata.buttons.filter((b) => b.isMisleading).length}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Downloads</dt>
            <dd className="mt-1 text-xl font-semibold text-ink tabular-nums">
              {result.summary.downloadCount}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Malware check</dt>
            <dd className="mt-1 text-sm font-semibold text-ink-secondary">
              {result.reputation?.verdict === 'MALICIOUS' ? (
                <span className="text-risk-high">Flagged</span>
              ) : result.reputation?.verdict === 'SAFE_INDICATORS' ? (
                <span className="text-risk-low">No matches</span>
              ) : (
                <span className="text-ink-muted">Unknown</span>
              )}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Blocked</dt>
            <dd
              className={`mt-1 text-xl font-semibold tabular-nums ${
                result.summary.blockedCount > 0 ? riskTextClass('high') : 'text-ink'
              }`}
            >
              {result.summary.blockedCount}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Total links</dt>
            <dd className="mt-1 text-xl font-semibold text-ink tabular-nums">
              {result.summary.totalLinks}
            </dd>
          </div>
        </dl>
      </div>

      {/* Color legend: never equate Unknown with Safe */}
      <div className="flex flex-wrap gap-x-5 gap-y-1.5 text-[11px] text-ink-muted">
        <span className="text-risk-low">Green: No known issues detected</span>
        <span className="text-risk-caution">Yellow: Caution</span>
        <span className="text-risk-high">Red: Threat or serious warning</span>
        <span>Gray: Unknown / not inspected</span>
      </div>

      {/* Reasons & warnings */}
      <div className="pt-5 border-t border-rule grid grid-cols-1 md:grid-cols-2 gap-6 text-sm">
        <div>
          <h3 className="text-xs font-semibold text-ink-muted">Findings</h3>
          <ul className="mt-2 space-y-1.5 text-ink-secondary list-disc list-inside leading-relaxed">
            {result.overallRiskReasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        </div>
        {(result.warnings.length > 0 || result.blockedRequests.length > 0) && (
          <div>
            <h3 className="text-xs font-semibold text-ink-muted">Warnings &amp; blocked requests</h3>
            <ul className="mt-2 space-y-1.5 text-risk-caution list-disc list-inside leading-relaxed">
              {result.warnings.map((w, i) => (
                <li key={`w-${i}`}>{w}</li>
              ))}
              {result.blockedRequests.slice(0, 4).map((b, i) => (
                <li key={`b-${i}`} className="text-risk-high">
                  Blocked: {b.reason}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* Quick section jump buttons */}
      <div className="flex flex-wrap gap-2 pt-2 no-print">
        <button
          type="button"
          onClick={() => navigate('redirects')}
          className="px-3.5 py-2 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
        >
          Open Redirect Map ({result.summary.totalHops})
        </button>
        <button
          type="button"
          onClick={() => navigate('hidden-links')}
          className="px-3.5 py-2 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
        >
          Explore Links ({result.summary.totalLinks})
        </button>
        <button
          type="button"
          onClick={() => navigate('downloads')}
          className="px-3.5 py-2 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
        >
          Download Inspector ({result.summary.downloadCount})
        </button>
        <button
          type="button"
          onClick={() => navigate('ads-traps')}
          className="px-3.5 py-2 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
        >
          Ads &amp; Traps ({result.adWarnings?.length ?? 0})
        </button>
        <button
          type="button"
          onClick={() => navigate('layer-graph')}
          className="px-3.5 py-2 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
        >
          Multi-Layer Discovery
        </button>
        <button
          type="button"
          onClick={() => navigate('simulator')}
          className="px-3.5 py-2 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
        >
          Safe Simulator
        </button>
        <button
          type="button"
          onClick={() => navigate('page-preview')}
          className="px-3.5 py-2 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
        >
          Safe Page Preview
        </button>
      </div>
    </section>
  );

  const requireResultPrompt = (sectionName: string) => (
    <div className="surface-elevated rounded-xl p-8 max-w-xl">
      <h1 className="text-xl font-semibold text-ink">{sectionName}</h1>
      <p className="mt-2 text-sm text-ink-secondary leading-relaxed">
        Paste and analyze a link first to explore its {sectionName.toLowerCase()}.
      </p>
      <button
        type="button"
        onClick={() => navigate('scanner')}
        className="mt-5 px-5 py-2.5 text-sm font-semibold text-surface bg-accent hover:bg-accent-hover rounded-lg transition-colors duration-150 cursor-pointer"
      >
        Go to Link Scanner
      </button>
    </div>
  );

  const sidebarContent = (
    <nav aria-label="Main navigation" className="flex h-full flex-col bg-surface-muted border-r border-rule/80 px-3 py-5 overflow-y-auto">
      <ul className="space-y-1 flex-1">
        {navItems.map(({ id, label, icon: Icon, badge }) => {
          const active = activeView === id;
          return (
            <li key={id}>
              <button
                type="button"
                onClick={() => navigate(id)}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors duration-150 cursor-pointer ${
                  active
                    ? 'bg-surface text-accent shadow-xs'
                    : 'text-ink-secondary hover:text-ink hover:bg-surface-hover'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{label}</span>
                </span>
                {typeof badge === 'number' && badge > 0 && (
                  <span className="text-xs font-mono tabular-nums text-ink-muted shrink-0">
                    {badge}
                  </span>
                )}
              </button>
            </li>
          );
        })}
      </ul>

      <div className="pt-4 mt-4 border-t border-rule/80 px-3 text-xs text-ink-muted leading-relaxed">
        Static safe inspection only. Files and scripts are never executed.
      </div>
    </nav>
  );

  return (
    <div className="min-h-screen flex flex-col bg-canvas text-ink">
      {/* Top Bar */}
      <header className="sticky top-0 z-40 h-16 bg-canvas/95 backdrop-blur-xs border-b border-rule/80 px-4 sm:px-6 flex items-center justify-between gap-6">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Open navigation menu"
            className="lg:hidden p-2 text-ink-secondary hover:text-ink rounded-md cursor-pointer"
          >
            <Menu className="h-5 w-5" />
          </button>
          <button
            type="button"
            onClick={() => navigate('home')}
            className="font-display text-xl font-semibold tracking-tight text-ink whitespace-nowrap shrink-0 cursor-pointer rounded"
          >
            Link Detective
          </button>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={cycleReadingSize}
            aria-label="Change reading text size"
            title="Change reading text size"
            className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs font-medium text-ink-secondary hover:text-ink hover:bg-surface-muted rounded-lg transition-colors duration-150 cursor-pointer"
          >
            <Type className="h-4 w-4" aria-hidden="true" />
            <span className="hidden sm:inline">
              {settings.readingSize === 'xlarge'
                ? 'Text XL'
                : settings.readingSize === 'large'
                  ? 'Text L'
                  : 'Text'}
            </span>
          </button>

          <button
            type="button"
            onClick={toggleQuickTheme}
            aria-label="Toggle light or dark theme"
            title="Switch theme"
            className="p-2 text-ink-secondary hover:text-ink hover:bg-surface-muted rounded-lg transition-colors duration-150 cursor-pointer"
          >
            {settings.theme === 'dark' ? (
              <Sun className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Moon className="h-4 w-4" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            onClick={() => {
              setActiveResult(null);
              setScanError(null);
              setUrlInput('');
              setScanMode('single');
              navigate('scanner');
            }}
            className="px-4 py-2 text-sm font-medium text-surface bg-accent hover:bg-accent-hover rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer"
          >
            New Scan
          </button>
        </div>
      </header>

      <div className="flex flex-1 min-h-0">
        {/* Desktop Sidebar */}
        <aside className="hidden lg:block w-64 shrink-0 h-[calc(100vh-64px)] sticky top-16">
          {sidebarContent}
        </aside>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 lg:hidden flex">
            <button
              type="button"
              aria-label="Close navigation menu"
              onClick={() => setMobileMenuOpen(false)}
              className="fixed inset-0 bg-ink/30 cursor-pointer"
            />
            <aside className="relative z-10 w-72 max-w-[85vw] h-full shadow-xl">
              <div className="flex items-center justify-between px-5 h-16 bg-surface-muted border-b border-rule/80">
                <span className="font-display text-lg font-semibold text-ink">Link Detective</span>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close menu"
                  className="p-1.5 text-ink-muted hover:text-ink cursor-pointer"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
              <div className="h-[calc(100%-64px)]">{sidebarContent}</div>
            </aside>
          </div>
        )}

        {/* Main Workspace */}
        <main className="flex-1 min-w-0 px-5 sm:px-10 py-8 sm:py-12">
          <div className="max-w-4xl mx-auto space-y-10">
            {!isOnline && (
              <div
                role="status"
                className="flex items-center gap-3 px-4 py-3 rounded-xl bg-risk-caution-bg text-ink text-sm"
              >
                <WifiOff className="h-5 w-5 text-risk-caution shrink-0" aria-hidden="true" />
                <span>You are offline. Saved history, Message Scanner, Lookalike Check, and instant paste checks still work.</span>
              </div>
            )}
            {activeView === 'home' && (
              <>
                <section className="max-w-3xl">
                  <h1 className="text-[1.75rem] sm:text-[2.15rem] font-semibold text-ink leading-[1.18] tracking-[-0.025em]">
                    Discover What&apos;s Behind Every Link.
                  </h1>
                  <p className="mt-4 text-base text-ink-secondary max-w-[58ch] leading-relaxed">
                    See redirects, hidden destinations, download links, and potential security risks before you click.
                  </p>
                </section>

                {renderScannerBox(false)}

                {isScanning ? (
                  <ScanSkeleton />
                ) : activeResult ? (
                  <div className="space-y-8">
                    {renderReportHeader(activeResult)}
                    <RedirectMap
                      result={activeResult}
                      onCopy={(text, label) => void copyToClipboard(text, label)}
                    />
                    <LinksTable
                      links={activeResult.links}
                      onCopy={(text, label) => void copyToClipboard(text, label)}
                      onInspectNext={(url) => void runInspection(url, 'home')}
                    />
                  </div>
                ) : (
                  <section
                    aria-labelledby="how-it-works-heading"
                    className="grid grid-cols-1 md:grid-cols-12 gap-10 md:gap-12 pt-10 border-t border-rule items-start"
                  >
                    <div className="md:col-span-6 space-y-5">
                      <h2 id="how-it-works-heading" className="text-lg sm:text-xl font-semibold text-ink">
                        How It Works
                      </h2>
                      <p className="text-base text-ink-secondary leading-relaxed max-w-[46ch]">
                        Paste any confusing link and Link Detective traces it safely in the background—never clicking ads, never downloading files, and explaining every step in plain language.
                      </p>
                      <ol className="space-y-4 text-sm text-ink-secondary leading-relaxed">
                        <li>
                          <strong className="font-semibold text-ink">1. Check every redirect.</strong>{' '}
                          Follows automatic forwarding stops from start to finish and flags outside websites or blocked addresses.
                        </li>
                        <li>
                          <strong className="font-semibold text-ink">2. Reveal hidden links &amp; downloads.</strong>{' '}
                          Spots invisible elements, embedded frames, tracking parameters, and verifies whether download links are real files.
                        </li>
                        <li>
                          <strong className="font-semibold text-ink">3. Review a simple safety verdict.</strong>{' '}
                          Gives a clear Green, Yellow, or Red check plus an exportable report you can save as JSON or PDF.
                        </li>
                      </ol>
                    </div>

                    <div className="md:col-span-6 surface-soft rounded-xl p-6 sm:p-7">
                      <p className="text-xs font-medium text-ink-muted">
                        Example redirect journey
                      </p>
                      <ol className="mt-4 space-y-2.5 text-sm">
                        <li className="bg-surface rounded-lg px-4 py-3">
                          <div className="font-medium text-ink">1. Link you received</div>
                          <div className="mt-0.5 font-mono text-xs text-ink-muted">
                            short.example/file42
                          </div>
                        </li>
                        <li className="flex justify-center text-ink-muted" aria-hidden="true">
                          <ArrowDown className="h-4 w-4" />
                        </li>
                        <li className="bg-risk-caution-bg rounded-lg px-4 py-3">
                          <div className="flex items-baseline justify-between gap-2">
                            <span className="font-medium text-ink">2. Outside redirect</span>
                            <span className="text-xs font-medium text-risk-caution">Be careful</span>
                          </div>
                          <div className="mt-0.5 font-mono text-xs text-ink-muted">
                            ad-bounce.example/go
                          </div>
                        </li>
                        <li className="flex justify-center text-ink-muted" aria-hidden="true">
                          <ArrowDown className="h-4 w-4" />
                        </li>
                        <li className="bg-accent-soft rounded-lg px-4 py-3">
                          <div className="flex items-baseline justify-between gap-2">
                            <span className="font-medium text-ink">3. Final destination</span>
                            <span className="text-xs font-medium text-accent">Verified</span>
                          </div>
                          <div className="mt-0.5 font-mono text-xs text-ink-muted">
                            files.example.org/guide.pdf
                          </div>
                        </li>
                      </ol>
                    </div>
                  </section>
                )}
              </>
            )}

            {activeView === 'scanner' && (
              <div className="space-y-8">
                <div>
                  <h1 className="text-xl sm:text-2xl font-semibold text-ink">Link Scanner</h1>
                  <p className="mt-1.5 text-sm text-ink-secondary max-w-[60ch]">
                    Analyze a single URL, check up to 10 links in a batch, or decode a QR code image before visiting it.
                  </p>
                </div>
                {renderScannerBox(false)}
                {isScanning && <ScanSkeleton />}
                {!isScanning && activeResult && renderReportHeader(activeResult)}
              </div>
            )}

            {activeView === 'message-scanner' && (
              <MessageScannerView
                onInspectUrl={(url) => void runInspection(url, 'home')}
              />
            )}

            {activeView === 'domain-trust' && (
              <DomainTrustView
                initialUrl={activeResult?.finalUrl || urlInput}
              />
            )}

            {activeView === 'lookalike' && (
              <LookalikeCheckView
                initialUrl={activeResult?.finalUrl || urlInput}
                onInspectUrl={(url) => void runInspection(url, 'home')}
              />
            )}

            {activeView === 'safety-card' && (
              <SafetyCardView
                result={activeResult}
                onCopy={(text, label) => void copyToClipboard(text, label)}
                onGoToScanner={() => navigate('scanner')}
              />
            )}

            {activeView === 'threat-feeds' && <ThreatFeedsView />}

            {activeView === 'install-app' && <InstallAppView />}

            {activeView === 'redirects' &&
              (isScanning ? (
                <ScanSkeleton />
              ) : activeResult ? (
                <div className="space-y-6">
                  {renderReportHeader(activeResult)}
                  <RedirectMap
                    result={activeResult}
                    onCopy={(text, label) => void copyToClipboard(text, label)}
                  />
                </div>
              ) : (
                requireResultPrompt('Redirect Explorer')
              ))}

            {activeView === 'hidden-links' &&
              (isScanning ? (
                <ScanSkeleton />
              ) : activeResult ? (
                <div className="space-y-6">
                  {renderReportHeader(activeResult)}
                  <LinksTable
                    links={activeResult.links}
                    onCopy={(text, label) => void copyToClipboard(text, label)}
                    onInspectNext={(url) => void runInspection(url, 'hidden-links')}
                  />
                </div>
              ) : (
                requireResultPrompt('Hidden Links Explorer')
              ))}

            {activeView === 'layer-graph' && (
              <DiscoveryGraphView
                initialUrl={activeResult?.inputUrl || urlInput}
                options={{
                  includeScriptUrls: settings.includeScriptUrls,
                  followMetaRefresh: settings.followMetaRefresh,
                  verifyDownloads: settings.verifyDownloads,
                }}
                onInspectSingle={(url) => void runInspection(url, 'home')}
              />
            )}

            {activeView === 'ads-traps' &&
              (isScanning ? (
                <ScanSkeleton />
              ) : activeResult ? (
                <div className="space-y-6">
                  {renderReportHeader(activeResult)}
                  <AdsAndTrapsView
                    warnings={activeResult.adWarnings ?? []}
                    onInspectUrl={(url) => void runInspection(url, 'home')}
                  />
                </div>
              ) : (
                requireResultPrompt('Ads & Traps Detector')
              ))}

            {activeView === 'download-guard' && (
              <DownloadGuardView
                activeReputation={activeResult?.reputation}
                onCopy={(text, label) => void copyToClipboard(text, label)}
              />
            )}

            {activeView === 'simulator' && (
              <SafeSimulatorView
                sourceDomain={activeResult?.finalHostname}
                buttons={activeResult?.pageMetadata.buttons ?? []}
              />
            )}

            {activeView === 'downloads' &&
              (isScanning ? (
                <ScanSkeleton />
              ) : activeResult ? (
                <div className="space-y-6">
                  {renderReportHeader(activeResult)}
                  <DownloadInspector
                    downloads={activeResult.downloads}
                    onCopy={(text, label) => void copyToClipboard(text, label)}
                    onInspectNext={(url) => void runInspection(url, 'downloads')}
                  />
                </div>
              ) : (
                requireResultPrompt('Download Inspector')
              ))}

            {activeView === 'page-preview' &&
              (isScanning ? (
                <ScanSkeleton />
              ) : activeResult ? (
                <div className="space-y-6">
                  {renderReportHeader(activeResult)}
                  <PageInspector
                    result={activeResult}
                    onInspectNext={(url) => void runInspection(url, 'home')}
                  />
                </div>
              ) : (
                requireResultPrompt('Page Inspector')
              ))}

            {activeView === 'history' && (
              <HistoryCompareView
                items={history}
                onSelect={handleSelectHistory}
                onRemove={(id) => setHistory((prev) => removeHistoryItem(prev, id))}
                onClearAll={() => {
                  setHistory(clearScanHistory());
                  showToast('Cleared scan history');
                }}
              />
            )}

            {activeView === 'safety-guide' && (
              <RiskGuideView onBack={() => navigate('home')} />
            )}

            {activeView === 'settings' && (
              <SettingsView
                settings={settings}
                historyCount={history.length}
                onUpdate={updateSettings}
                onClearHistory={() => {
                  setHistory(clearScanHistory());
                  showToast('Cleared scan history');
                }}
              />
            )}

            {/* Quiet footer reminder */}
            <footer className="pt-8 border-t border-rule text-xs text-ink-muted flex flex-wrap items-center justify-between gap-3">
              <span>Link Detective checks public addresses safely without opening them in your browser.</span>
              <span className="inline-flex items-center gap-1.5">
                <Download className="h-3 w-3" aria-hidden="true" />
                A clean result does not guarantee a website is safe.
              </span>
            </footer>
          </div>
        </main>
      </div>

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-6 right-6 z-50 inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-surface bg-ink rounded-lg shadow-lg no-print"
        >
          <Check className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          {toast}
        </div>
      )}
    </div>
  );
}
