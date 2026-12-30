import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Globe,
  HelpCircle,
  Loader2,
  Lock,
  Mail,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { apiUrl, getApiErrorMessage } from '../lib/api';
import type { DomainTrustResult } from '../types/inspector';

interface DomainTrustViewProps {
  initialUrl?: string;
}

function formatReadableDate(iso: string | null): string {
  if (!iso) return 'Not available';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Not available';
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
}

export function DomainTrustView({ initialUrl = '' }: DomainTrustViewProps) {
  const [urlInput, setUrlInput] = useState(initialUrl);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DomainTrustResult | null>(null);

  const runCheck = async (target: string) => {
    const trimmed = target.trim();
    if (!trimmed) {
      setError('Enter a website address first.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(apiUrl('/api/domain-trust'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmed }),
      });
      const data = (await res.json()) as DomainTrustResult & { error?: string };
      if (!res.ok || data.error) {
        setError(data.error || 'Could not check this website right now.');
        return;
      }
      setResult(data);
    } catch {
      setError(getApiErrorMessage('Could not reach the checking service. Please try again.'));
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runCheck(urlInput);
  };

  return (
    <div className="max-w-3xl space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-ink leading-tight">
          Domain &amp; SSL Check
        </h1>
        <p className="text-base text-ink-secondary leading-relaxed max-w-[60ch]">
          Find out how old a website is and whether its security padlock (HTTPS certificate) is genuinely valid. Brand-new websites are often used for quick scams.
        </p>
      </div>

      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            inputMode="url"
            value={urlInput}
            onChange={(e) => {
              setUrlInput(e.target.value);
              if (error) setError(null);
            }}
            placeholder="https://example.com"
            aria-label="Website address to check age and SSL certificate"
            className="flex-1 px-4 py-3.5 text-base bg-canvas rounded-lg text-ink placeholder:text-ink-muted border border-transparent focus:border-accent focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 px-6 py-3.5 text-base font-semibold text-surface bg-accent hover:bg-accent-hover disabled:opacity-60 rounded-lg cursor-pointer whitespace-nowrap"
          >
            {loading ? (
              <>
                <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
                Checking…
              </>
            ) : (
              'Check Website'
            )}
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-2 text-sm text-ink-muted">
          <span>Try:</span>
          <button
            type="button"
            onClick={() => {
              setUrlInput('https://example.com');
              void runCheck('https://example.com');
            }}
            className="text-accent hover:text-accent-hover underline underline-offset-4 cursor-pointer"
          >
            example.com
          </button>
        </div>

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
            className={`rounded-xl p-6 sm:p-8 border-l-4 space-y-2 ${
              result.trustLevel === 'warning'
                ? 'bg-risk-high-bg border-risk-high'
                : result.trustLevel === 'caution'
                  ? 'bg-risk-caution-bg border-risk-caution'
                  : result.trustLevel === 'unknown'
                    ? 'surface-soft border-rule-strong'
                    : 'bg-risk-low-bg border-risk-low'
            }`}
          >
            <div className="flex items-start gap-3.5">
              {result.trustLevel === 'warning' ? (
                <ShieldAlert className="h-7 w-7 text-risk-high shrink-0 mt-0.5" aria-hidden="true" />
              ) : result.trustLevel === 'caution' ? (
                <AlertTriangle className="h-7 w-7 text-risk-caution shrink-0 mt-0.5" aria-hidden="true" />
              ) : result.trustLevel === 'unknown' ? (
                <HelpCircle className="h-7 w-7 text-ink-muted shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-7 w-7 text-risk-low shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div className="space-y-1">
                <h2 className="text-lg sm:text-xl font-semibold text-ink">{result.headline}</h2>
                <p className="text-base text-ink-secondary leading-relaxed">{result.summary}</p>
              </div>
            </div>
          </section>

          <div className="grid sm:grid-cols-2 gap-6">
            {/* Website Age */}
            <section className="surface-elevated rounded-xl p-6 space-y-3">
              <div className="flex items-center gap-2 text-ink">
                <CalendarClock className="h-5 w-5 text-accent" aria-hidden="true" />
                <h3 className="text-lg font-semibold">Website age</h3>
              </div>
              <p className="text-2xl font-semibold text-ink">
                {result.registration.ageLabel}
              </p>
              <p className="text-base text-ink-secondary leading-relaxed">
                {result.registration.note}
              </p>
              <dl className="pt-2 space-y-2 text-sm border-t border-rule">
                <div className="flex justify-between gap-3">
                  <dt className="text-ink-muted">Domain</dt>
                  <dd className="font-mono text-ink text-right break-all">{result.registrableDomain}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-ink-muted">Created</dt>
                  <dd className="text-ink text-right">{formatReadableDate(result.registration.createdDate)}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-ink-muted">Expires</dt>
                  <dd className="text-ink text-right">{formatReadableDate(result.registration.expiresDate)}</dd>
                </div>
                {result.registration.registrar && (
                  <div className="flex justify-between gap-3">
                    <dt className="text-ink-muted">Registrar</dt>
                    <dd className="text-ink text-right">{result.registration.registrar}</dd>
                  </div>
                )}
              </dl>
            </section>

            {/* Security Certificate */}
            <section className="surface-elevated rounded-xl p-6 space-y-3">
              <div className="flex items-center gap-2 text-ink">
                <Lock className="h-5 w-5 text-accent" aria-hidden="true" />
                <h3 className="text-lg font-semibold">Security padlock (SSL)</h3>
              </div>
              <p
                className={`text-2xl font-semibold ${
                  result.ssl.valid === true
                    ? 'text-risk-low'
                    : result.ssl.valid === false
                      ? 'text-risk-high'
                      : 'text-ink-muted'
                }`}
              >
                {result.ssl.valid === true
                  ? 'Valid certificate'
                  : result.ssl.valid === false
                    ? 'Certificate problem'
                    : 'Not verified'}
              </p>
              <p className="text-base text-ink-secondary leading-relaxed">{result.ssl.note}</p>
              <dl className="pt-2 space-y-2 text-sm border-t border-rule">
                <div className="flex justify-between gap-3">
                  <dt className="text-ink-muted">Issued by</dt>
                  <dd className="text-ink text-right">{result.ssl.issuer || 'Not available'}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-ink-muted">Valid until</dt>
                  <dd className="text-ink text-right">{formatReadableDate(result.ssl.validTo)}</dd>
                </div>
                {result.ssl.daysRemaining !== null && (
                  <div className="flex justify-between gap-3">
                    <dt className="text-ink-muted">Days left</dt>
                    <dd className="text-ink text-right tabular-nums">{result.ssl.daysRemaining}</dd>
                  </div>
                )}
              </dl>
            </section>
          </div>

          {/* DNS + Plain Takeaways */}
          <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
            <div className="flex flex-wrap items-center gap-6 text-base text-ink">
              <span className="inline-flex items-center gap-2">
                <Globe className="h-5 w-5 text-accent" aria-hidden="true" />
                {result.dns.ipCount > 0 ? 'Website is live online' : 'No IP address found'}
              </span>
              <span className="inline-flex items-center gap-2">
                <Mail className="h-5 w-5 text-accent" aria-hidden="true" />
                {result.dns.hasMailServer
                  ? `Email records found (${result.dns.mxCount})`
                  : 'No email records found'}
              </span>
            </div>

            <div className="pt-3 border-t border-rule space-y-2">
              <h3 className="text-base font-semibold text-ink">In plain language</h3>
              <ul className="space-y-2 text-base text-ink-secondary leading-relaxed">
                {result.plainTips.map((tip, idx) => (
                  <li key={idx} className="flex items-start gap-2.5">
                    <CheckCircle2 className="h-5 w-5 text-accent shrink-0 mt-0.5" aria-hidden="true" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
