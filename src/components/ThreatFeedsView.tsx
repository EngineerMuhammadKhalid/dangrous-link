import {
  AlertTriangle,
  CheckCircle2,
  Database,
  HelpCircle,
  Loader2,
  ShieldAlert,
} from 'lucide-react';
import { type FormEvent, useEffect, useState } from 'react';
import { apiUrl, getApiErrorMessage } from '../lib/api';
import type { ThreatCheckResult } from '../types/inspector';

export function ThreatFeedsView() {
  const [urlInput, setUrlInput] = useState('https://example.com');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ThreatCheckResult | null>(null);

  const runCheck = async (target: string) => {
    const trimmed = target.trim();
    if (!trimmed) {
      setError('Enter a web address to check.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(apiUrl('/api/check-reputation'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmed }),
      });
      const data = (await res.json()) as ThreatCheckResult & { error?: string };
      if (!res.ok || data.error) {
        setError(data.error || 'Could not check live threat feeds right now.');
        return;
      }
      setResult(data);
    } catch {
      setError(getApiErrorMessage('Could not reach the threat feed check service.'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void runCheck('https://example.com');
  }, []);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runCheck(urlInput);
  };

  return (
    <div className="max-w-3xl space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-ink leading-tight">
          Threat Feeds
        </h1>
        <p className="text-base text-ink-secondary leading-relaxed max-w-[60ch]">
          See which outside safety databases are currently connected to Link Detective. Unknown always means not checked yet—never assumed safe.
        </p>
      </div>

      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
        <h2 className="text-lg font-semibold text-ink flex items-center gap-2">
          <Database className="h-5 w-5 text-accent" aria-hidden="true" />
          Check a link against connected databases
        </h2>
        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            inputMode="url"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://example.com"
            aria-label="Website address for threat feed check"
            className="flex-1 px-4 py-3 text-base bg-canvas rounded-lg text-ink placeholder:text-ink-muted border border-transparent focus:border-accent focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 px-6 py-3 text-base font-semibold text-surface bg-accent hover:bg-accent-hover disabled:opacity-60 rounded-lg cursor-pointer whitespace-nowrap"
          >
            {loading ? (
              <>
                <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
                Checking…
              </>
            ) : (
              'Check Feeds'
            )}
          </button>
        </form>

        {error && (
          <div role="alert" className="flex items-start gap-2.5 p-4 rounded-lg bg-risk-high-bg text-risk-high text-base">
            <AlertTriangle className="h-5 w-5 shrink-0 mt-0.5" aria-hidden="true" />
            <p>{error}</p>
          </div>
        )}
      </section>

      {result && (
        <div className="space-y-6">
          <section
            className={`rounded-xl p-6 border-l-4 ${
              result.verdict === 'MALICIOUS'
                ? 'bg-risk-high-bg border-risk-high'
                : result.verdict === 'SUSPICIOUS'
                  ? 'bg-risk-caution-bg border-risk-caution'
                  : result.verdict === 'SAFE_INDICATORS'
                    ? 'bg-risk-low-bg border-risk-low'
                    : 'surface-soft border-rule-strong'
            }`}
          >
            <p className="text-lg font-semibold text-ink">{result.summary}</p>
          </section>

          <section className="surface-elevated rounded-xl divide-y divide-rule overflow-hidden">
            {result.providers.map((p) => (
              <div key={p.provider} className="p-6 flex items-start gap-4">
                {p.status === 'clean' ? (
                  <CheckCircle2 className="h-6 w-6 text-risk-low shrink-0 mt-0.5" aria-hidden="true" />
                ) : p.status === 'flagged' ? (
                  <ShieldAlert className="h-6 w-6 text-risk-high shrink-0 mt-0.5" aria-hidden="true" />
                ) : (
                  <HelpCircle className="h-6 w-6 text-ink-muted shrink-0 mt-0.5" aria-hidden="true" />
                )}
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-3">
                    <h3 className="text-lg font-semibold text-ink">{p.provider}</h3>
                    <span
                      className={`text-sm font-medium ${
                        p.status === 'clean'
                          ? 'text-risk-low'
                          : p.status === 'flagged'
                            ? 'text-risk-high'
                            : 'text-ink-muted'
                      }`}
                    >
                      {p.status === 'clean'
                        ? 'Connected — No match found'
                        : p.status === 'flagged'
                          ? 'Connected — Flagged'
                          : p.status === 'not-configured'
                            ? 'Not connected yet'
                            : 'Unavailable'}
                    </span>
                  </div>
                  <p className="text-base text-ink-secondary leading-relaxed">{p.summary}</p>
                </div>
              </div>
            ))}
          </section>

          <section className="surface-soft rounded-xl p-6 space-y-2 text-base text-ink-secondary leading-relaxed">
            <h3 className="text-base font-semibold text-ink">How to connect live feeds</h3>
            <p>
              For privacy and safety, API keys are never typed into the website itself. Add <code className="font-mono text-sm text-ink">GOOGLE_SAFE_BROWSING_API_KEY</code> or <code className="font-mono text-sm text-ink">VIRUSTOTAL_API_KEY</code> as server environment secrets, and Link Detective will automatically turn them on.
            </p>
          </section>
        </div>
      )}
    </div>
  );
}
