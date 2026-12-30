import jsQR from 'jsqr';
import { AlertTriangle, CheckCircle2, Loader2, QrCode, Upload } from 'lucide-react';
import { type ChangeEvent, useMemo, useRef, useState } from 'react';
import { apiUrl, getApiErrorMessage } from '../lib/api';
import { riskTextClass, shortRiskLabel } from '../lib/format';
import { preCheckPastedUrl } from '../lib/urlPreCheck';
import type { InspectApiError, InspectOptions, ScanResult } from '../types/inspector';
import { DangerAlertSign } from './DangerAlertSign';

interface QrScannerPanelProps {
  onDecodedUrl: (url: string) => void;
}

export function QrScannerPanel({ onDecodedUrl }: QrScannerPanelProps) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decodedText, setDecodedText] = useState<string | null>(null);
  const [isDecoding, setIsDecoding] = useState(false);

  const decodedPreCheck = useMemo(
    () => (decodedText ? preCheckPastedUrl(decodedText) : null),
    [decodedText]
  );

  const handleFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setDecodedText(null);
    setIsDecoding(true);

    try {
      const objectUrl = URL.createObjectURL(file);
      const img = new Image();
      await new Promise<void>((resolve, reject) => {
        img.onload = () => resolve();
        img.onerror = () => reject(new Error('Could not read that image.'));
        img.src = objectUrl;
      });

      const canvas = document.createElement('canvas');
      const maxDim = 1200;
      const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
      canvas.width = Math.max(1, Math.round(img.width * scale));
      canvas.height = Math.max(1, Math.round(img.height * scale));
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('Image scanning is unavailable in this browser.');

      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      URL.revokeObjectURL(objectUrl);

      const code = jsQR(imageData.data, imageData.width, imageData.height, {
        inversionAttempts: 'attemptBoth',
      });

      if (!code || !code.data.trim()) {
        setError('No QR code could be read from that image. Try a clearer, cropped screenshot.');
        return;
      }

      setDecodedText(code.data.trim());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to scan that image.');
    } finally {
      setIsDecoding(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl bg-canvas p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <QrCode className="h-5 w-5 text-accent shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <p className="text-sm font-medium text-ink">Upload a QR code image</p>
            <p className="mt-0.5 text-sm text-ink-secondary">
              Decoded right inside your browser so you never accidentally open an unknown link.
            </p>
          </div>
        </div>
        <input
          ref={fileRef}
          type="file"
          accept="image/*"
          onChange={(e) => void handleFile(e)}
          className="hidden"
        />
        <button
          type="button"
          disabled={isDecoding}
          onClick={() => fileRef.current?.click()}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-surface bg-accent hover:bg-accent-hover disabled:opacity-60 rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer"
        >
          {isDecoding ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              Reading…
            </>
          ) : (
            <>
              <Upload className="h-4 w-4" aria-hidden="true" />
              Choose image
            </>
          )}
        </button>
      </div>

      {error && (
        <div role="alert" className="flex items-start gap-2.5 px-4 py-3 text-sm text-risk-high bg-risk-high-bg rounded-lg">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
          <p>{error}</p>
        </div>
      )}

      {decodedText && decodedPreCheck && decodedPreCheck.level !== 'none' && (
        <DangerAlertSign
          check={decodedPreCheck}
          compact
          onClear={() => setDecodedText(null)}
        />
      )}

      {decodedText && (
        <div
          className={`rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
            decodedPreCheck?.level === 'danger'
              ? 'bg-risk-high-bg'
              : decodedPreCheck?.level === 'caution'
                ? 'bg-risk-caution-bg'
                : 'bg-risk-low-bg'
          }`}
        >
          <div className="min-w-0">
            <div
              className={`flex items-center gap-1.5 text-xs font-semibold ${
                decodedPreCheck?.level === 'danger'
                  ? 'text-risk-high'
                  : decodedPreCheck?.level === 'caution'
                    ? 'text-risk-caution'
                    : 'text-risk-low'
              }`}
            >
              {decodedPreCheck?.level === 'danger' || decodedPreCheck?.level === 'caution' ? (
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              )}
              QR code decoded (not opened yet)
            </div>
            <p className="mt-1 text-sm font-mono text-ink break-all">{decodedText}</p>
          </div>
          <button
            type="button"
            disabled={decodedPreCheck?.nonWebScheme}
            onClick={() => onDecodedUrl(decodedText)}
            className={`px-4 py-2 text-sm font-medium text-surface rounded-md transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed ${
              decodedPreCheck?.level === 'danger'
                ? 'bg-risk-high hover:opacity-90'
                : 'bg-accent hover:bg-accent-hover'
            }`}
          >
            {decodedPreCheck?.nonWebScheme
              ? 'Blocked'
              : decodedPreCheck?.level === 'danger'
                ? 'Inspect Safely'
                : 'Analyze Link'}
          </button>
        </div>
      )}
    </div>
  );
}

interface BatchScannerPanelProps {
  options: InspectOptions;
  onScanComplete: (result: ScanResult) => void;
  onOpenResult: (result: ScanResult) => void;
}

interface BatchItemStatus {
  url: string;
  status: 'pending' | 'scanning' | 'done' | 'error';
  result?: ScanResult;
  error?: string;
}

export function BatchScannerPanel({
  options,
  onScanComplete,
  onOpenResult,
}: BatchScannerPanelProps) {
  const [text, setText] = useState('');
  const [isRunning, setIsRunning] = useState(false);
  const [items, setItems] = useState<BatchItemStatus[]>([]);
  const [inputError, setInputError] = useState<string | null>(null);

  const batchAlerts = useMemo(() => {
    const lines = Array.from(
      new Set(
        text
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
      )
    );
    const flagged: { url: string; level: 'danger' | 'caution'; reason: string }[] = [];
    for (const line of lines) {
      const check = preCheckPastedUrl(line);
      if (check.level !== 'none' && check.reasons.length > 0) {
        flagged.push({ url: line, level: check.level, reason: check.reasons[0] });
      }
    }
    return flagged;
  }, [text]);

  const handleRun = async () => {
    const urls = Array.from(
      new Set(
        text
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean)
      )
    );

    if (urls.length === 0) {
      setInputError('Paste at least one web address (one per line).');
      return;
    }
    if (urls.length > 10) {
      setInputError('Please check up to 10 links at a time.');
      return;
    }

    setInputError(null);
    setIsRunning(true);
    const initial: BatchItemStatus[] = urls.map((url) => ({ url, status: 'pending' }));
    setItems(initial);

    for (let i = 0; i < urls.length; i++) {
      const targetUrl = urls[i];
      setItems((prev) =>
        prev.map((item, idx) => (idx === i ? { ...item, status: 'scanning' } : item))
      );

      try {
        const res = await fetch(apiUrl('/api/inspect'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: targetUrl, ...options }),
        });
        const payload = (await res.json()) as ScanResult | InspectApiError;
        if (!res.ok || 'error' in payload) {
          const message = 'error' in payload ? payload.error : 'Could not check this link.';
          setItems((prev) =>
            prev.map((item, idx) =>
              idx === i ? { ...item, status: 'error', error: message } : item
            )
          );
        } else {
          onScanComplete(payload);
          setItems((prev) =>
            prev.map((item, idx) =>
              idx === i ? { ...item, status: 'done', result: payload } : item
            )
          );
        }
      } catch {
        setItems((prev) =>
          prev.map((item, idx) =>
            idx === i ? { ...item, status: 'error', error: getApiErrorMessage('Connection failed.') } : item
          )
        );
      }
    }

    setIsRunning(false);
  };

  return (
    <div className="space-y-4">
      <textarea
        rows={4}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          if (inputError) setInputError(null);
        }}
        placeholder={'Paste up to 10 links (one per line)\nhttps://example.com\nhttps://httpbin.org/redirect/2'}
        aria-label="Multiple web addresses to check"
        className={`w-full p-4 text-sm font-mono bg-canvas rounded-xl text-ink placeholder:text-ink-muted border ${
          batchAlerts.some((a) => a.level === 'danger')
            ? 'border-risk-high focus:border-risk-high'
            : batchAlerts.length > 0
              ? 'border-risk-caution focus:border-risk-caution'
              : 'border-transparent focus:border-accent'
        } focus:outline-none resize-y`}
      />

      {batchAlerts.length > 0 && (
        <DangerAlertSign
          compact
          check={{
            level: batchAlerts.some((a) => a.level === 'danger') ? 'danger' : 'caution',
            headline:
              batchAlerts.filter((a) => a.level === 'danger').length > 0
                ? `${batchAlerts.filter((a) => a.level === 'danger').length} dangerous link${
                    batchAlerts.filter((a) => a.level === 'danger').length === 1 ? '' : 's'
                  } spotted in your list`
                : `${batchAlerts.length} link${batchAlerts.length === 1 ? '' : 's'} need a closer look`,
            reassurance: 'Nothing in this list has been opened.',
            reasons: batchAlerts.slice(0, 4).map((a) => `${a.url.slice(0, 48)}${a.url.length > 48 ? '…' : ''} — ${a.reason}`),
            nonWebScheme: false,
            isLocalAddress: false,
          }}
        />
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-xs text-ink-muted">
          Checked one by one safely. Results are also saved to Scan History.
        </span>
        <button
          type="button"
          disabled={isRunning}
          onClick={() => void handleRun()}
          className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-surface bg-accent hover:bg-accent-hover disabled:opacity-60 rounded-lg transition-colors duration-150 cursor-pointer"
        >
          {isRunning ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              Checking links…
            </>
          ) : (
            'Analyze all links'
          )}
        </button>
      </div>

      {inputError && (
        <p role="alert" className="text-sm text-risk-high">
          {inputError}
        </p>
      )}

      {items.length > 0 && (
        <div className="rounded-xl bg-canvas divide-y divide-rule overflow-hidden">
          {items.map((item, idx) => (
            <div
              key={`${item.url}-${idx}`}
              className="px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-sm"
            >
              <div className="min-w-0 flex-1">
                <p className="font-mono text-xs text-ink truncate">{item.url}</p>
                {item.status === 'error' && (
                  <p className="mt-0.5 text-xs text-risk-high">{item.error}</p>
                )}
                {item.status === 'done' && item.result && (
                  <p className="mt-0.5 text-xs text-ink-secondary truncate">
                    Lands on {item.result.finalHostname} · {item.result.summary.totalHops} stops ·{' '}
                    {item.result.summary.hiddenLinks} hidden links
                  </p>
                )}
              </div>

              <div className="flex items-center gap-3 shrink-0">
                {item.status === 'pending' && (
                  <span className="text-xs text-ink-muted">Waiting…</span>
                )}
                {item.status === 'scanning' && (
                  <span className="inline-flex items-center gap-1.5 text-xs text-accent">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    Checking
                  </span>
                )}
                {item.status === 'done' && item.result && (
                  <>
                    <span className={`text-xs font-semibold ${riskTextClass(item.result.overallRiskLevel)}`}>
                      {shortRiskLabel(item.result.overallRiskLevel)} ({item.result.overallRiskScore})
                    </span>
                    <button
                      type="button"
                      onClick={() => onOpenResult(item.result!)}
                      className="text-xs font-medium text-accent hover:text-accent-hover cursor-pointer"
                    >
                      Open report
                    </button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
