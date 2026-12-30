import {
  AlertTriangle,
  Check,
  Copy,
  FileSearch,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { type ChangeEvent, useRef, useState } from 'react';
import { apiUrl, getApiErrorMessage } from '../lib/api';
import { formatFileSize } from '../lib/format';
import type { FileScanResult, GuardVerdict, ThreatCheckResult } from '../types/inspector';

interface DownloadGuardViewProps {
  activeReputation?: ThreatCheckResult;
  onCopy: (text: string, label?: string) => void;
}

function verdictStyle(verdict: GuardVerdict): { label: string; bg: string; text: string } {
  switch (verdict) {
    case 'SAFE_INDICATORS':
      return { label: 'Safe indicators found', bg: 'bg-risk-low-bg', text: 'text-risk-low' };
    case 'SUSPICIOUS':
      return { label: 'Suspicious', bg: 'bg-risk-caution-bg', text: 'text-risk-caution' };
    case 'MALICIOUS':
      return { label: 'Malicious indicators', bg: 'bg-risk-high-bg', text: 'text-risk-high' };
    case 'BLOCKED':
      return { label: 'Blocked', bg: 'bg-risk-high-bg', text: 'text-risk-high' };
    default:
      return { label: 'Unknown', bg: 'bg-surface-muted', text: 'text-ink-muted' };
  }
}

export function DownloadGuardView({ activeReputation, onCopy }: DownloadGuardViewProps) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [consentExternal, setConsentExternal] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<FileScanResult | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);

    if (file.size === 0) {
      setError('That file is empty.');
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      setError('Please pick a file under 10 MB for local in-memory safety inspection.');
      return;
    }

    setIsScanning(true);
    try {
      const arrayBuf = await file.arrayBuffer();
      const bytes = new Uint8Array(arrayBuf);
      let binary = '';
      const chunkSize = 0x8000;
      for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
      }
      const contentBase64 = btoa(binary);

      const res = await fetch(apiUrl('/api/scan-file'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileName: file.name,
          mimeType: file.type || 'application/octet-stream',
          contentBase64,
          consentExternalHashLookup: consentExternal,
        }),
      });
      const data = (await res.json()) as FileScanResult | { error?: string };
      if (!res.ok || 'error' in data) {
        setError('error' in data && data.error ? data.error : 'File scan failed.');
        return;
      }
      setScanResult(data as FileScanResult);
    } catch {
      setError(getApiErrorMessage('Could not inspect that file right now.'));
    } finally {
      setIsScanning(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  return (
    <div className="space-y-8">
      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold text-ink">
            Download Guard &amp; File Scanner
          </h1>
          <p className="mt-1.5 text-sm text-ink-secondary max-w-[64ch] leading-relaxed">
            Inspect a downloaded file before opening it. Files are analyzed purely in memory (never saved, extracted, or executed) to verify true format, SHA-256 hash, archive contents, and hidden PDF scripts.
          </p>
        </div>

        <div className="rounded-xl bg-canvas p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <FileSearch className="h-5 w-5 text-accent shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <p className="text-sm font-medium text-ink">
                Choose a file to inspect (up to 10 MB)
              </p>
              <p className="mt-0.5 text-xs text-ink-secondary">
                Supports EXE, MSI, APK, ZIP, RAR, 7Z, PDF, DOCX, XLSX, MKV, MP4, MP3, ISO and more.
              </p>
            </div>
          </div>

          <input
            ref={fileRef}
            type="file"
            onChange={(e) => void handleFileChange(e)}
            className="hidden"
          />
          <button
            type="button"
            disabled={isScanning}
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-surface bg-accent hover:bg-accent-hover disabled:opacity-60 rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                Scanning…
              </>
            ) : (
              <>
                <Upload className="h-4 w-4" aria-hidden="true" />
                Select file
              </>
            )}
          </button>
        </div>

        <label className="flex items-start gap-2.5 text-xs text-ink-secondary cursor-pointer select-none">
          <input
            type="checkbox"
            checked={consentExternal}
            onChange={(e) => setConsentExternal(e.target.checked)}
            className="mt-0.5 h-4 w-4 accent-accent shrink-0"
          />
          <span>
            <strong className="font-medium text-ink">Optional external check consent:</strong> If VirusTotal is configured on this server, send only this file&apos;s SHA-256 fingerprint (never upload the file itself).
          </span>
        </label>

        {error && (
          <div role="alert" className="flex items-start gap-2.5 px-4 py-3 text-sm text-risk-high bg-risk-high-bg rounded-lg">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <p>{error}</p>
          </div>
        )}
      </section>

      {scanResult && (
        <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-6">
          {(() => {
            const v = verdictStyle(scanResult.verdict);
            return (
              <div className={`rounded-xl p-5 ${v.bg} flex flex-col sm:flex-row sm:items-start justify-between gap-4`}>
                <div>
                  <div className={`inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide ${v.text}`}>
                    {scanResult.verdict === 'SAFE_INDICATORS' ? (
                      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                    )}
                    {v.label}
                  </div>
                  <h2 className="mt-1.5 text-lg font-semibold text-ink">
                    {scanResult.verdictHeadline}
                  </h2>
                  <p className="mt-1 text-sm text-ink-secondary leading-relaxed">
                    {scanResult.verdictExplanation}
                  </p>
                </div>
                <span className="text-xs text-ink-muted shrink-0">
                  {new Date(scanResult.scannedAt).toLocaleTimeString()}
                </span>
              </div>
            );
          })()}

          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5 text-sm pt-2 border-b border-rule pb-6">
            <div>
              <dt className="text-xs text-ink-muted">File name</dt>
              <dd className="mt-0.5 font-medium text-ink break-all">{scanResult.fileName}</dd>
            </div>
            <div>
              <dt className="text-xs text-ink-muted">File size</dt>
              <dd className="mt-0.5 font-mono text-ink tabular-nums">
                {formatFileSize(scanResult.sizeBytes)}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-ink-muted">Actual format detected</dt>
              <dd className={`mt-0.5 font-medium ${scanResult.extensionMismatch ? 'text-risk-high' : 'text-ink'}`}>
                {scanResult.detectedFormat}
              </dd>
            </div>
            <div className="sm:col-span-2 lg:col-span-3">
              <dt className="text-xs text-ink-muted">SHA-256 fingerprint</dt>
              <dd className="mt-1 flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-ink break-all">{scanResult.sha256}</span>
                <button
                  type="button"
                  onClick={() => {
                    onCopy(scanResult.sha256, 'Copied SHA-256 hash');
                    setCopiedHash(true);
                    window.setTimeout(() => setCopiedHash(false), 1500);
                  }}
                  className="inline-flex items-center gap-1 text-xs font-medium text-accent cursor-pointer"
                >
                  {copiedHash ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedHash ? 'Copied' : 'Copy'}
                </button>
              </dd>
            </div>
            <div className="sm:col-span-2 lg:col-span-3">
              <dt className="text-xs text-ink-muted">Digital signature check</dt>
              <dd className="mt-0.5 text-sm text-ink-secondary">{scanResult.digitalSignatureNote}</dd>
            </div>
          </dl>

          {scanResult.characteristics.length > 0 && (
            <div className="space-y-3">
              <h3 className="text-base font-semibold text-ink">Suspicious characteristics</h3>
              <ul className="space-y-3">
                {scanResult.characteristics.map((c, idx) => (
                  <li
                    key={idx}
                    className={`rounded-lg p-4 text-sm ${
                      c.severity === 'danger' ? 'bg-risk-high-bg' : 'bg-risk-caution-bg'
                    }`}
                  >
                    <div className="font-semibold text-ink">{c.title}</div>
                    <p className="mt-1 text-ink-secondary">{c.what}</p>
                    <p className="mt-1 text-xs text-ink-secondary">{c.why}</p>
                    <p className="mt-1.5 text-xs font-medium text-ink">Next step: {c.nextStep}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {scanResult.archiveSummary && (
            <div className="space-y-3 pt-4 border-t border-rule">
              <h3 className="text-base font-semibold text-ink">
                Archive contents preview ({scanResult.archiveSummary.totalEntries} items — not extracted)
              </h3>
              {scanResult.archiveSummary.isApkLike && (
                <p className="text-xs text-ink-secondary">
                  This archive has an Android app (APK) structure.
                </p>
              )}
              <ul className="max-h-60 overflow-y-auto divide-y divide-rule bg-canvas rounded-lg px-4 text-xs font-mono">
                {scanResult.archiveSummary.sampleEntries.map((entry, idx) => (
                  <li key={idx} className="py-2 flex items-center justify-between gap-3">
                    <span className={`truncate ${entry.isDangerous ? 'text-risk-high font-semibold' : 'text-ink'}`}>
                      {entry.name}
                      {entry.isDangerous ? ' (runnable)' : ''}
                    </span>
                    <span className="text-ink-muted tabular-nums shrink-0">
                      {formatFileSize(entry.uncompressedSize)}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* External AV / Reputation results */}
          <div className="space-y-3 pt-4 border-t border-rule">
            <h3 className="text-base font-semibold text-ink">External security engines</h3>
            <ul className="divide-y divide-rule text-sm">
              {scanResult.externalChecks.map((check) => (
                <li key={check.provider} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                  <div>
                    <span className="font-medium text-ink">{check.provider}</span>
                    <p className="text-xs text-ink-secondary">{check.summary}</p>
                  </div>
                  <span className="text-xs font-medium text-ink-muted capitalize shrink-0">
                    {check.status.replace('-', ' ')}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      )}

      {/* Reputation status for the currently scanned URL */}
      {activeReputation && (
        <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="text-lg font-semibold text-ink">URL Threat Intelligence Status</h2>
            <span className="text-xs font-medium text-ink-muted">
              {activeReputation.verdict === 'UNKNOWN' ? 'Unknown (not connected)' : activeReputation.verdict}
            </span>
          </div>
          <p className="text-sm text-ink-secondary">{activeReputation.summary}</p>
          <ul className="divide-y divide-rule text-sm">
            {activeReputation.providers.map((p) => (
              <li key={p.provider} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                <div>
                  <span className="font-medium text-ink">{p.provider}</span>
                  <p className="text-xs text-ink-secondary">{p.summary}</p>
                </div>
                <span className="text-xs text-ink-muted capitalize shrink-0">
                  {p.status.replace('-', ' ')}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
