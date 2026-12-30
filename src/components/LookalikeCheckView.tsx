import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { checkBrandImpersonation } from '../lib/brandCheck';

interface LookalikeCheckViewProps {
  initialUrl?: string;
  onInspectUrl: (url: string) => void;
}

const EXAMPLES = [
  { label: 'Fake PayPal example', url: 'https://paypa1-secure.example.com/login' },
  { label: 'Real Google link', url: 'https://accounts.google.com' },
];

export function LookalikeCheckView({ initialUrl = '', onInspectUrl }: LookalikeCheckViewProps) {
  const [input, setInput] = useState(initialUrl);

  const check = useMemo(() => {
    if (input.trim().length < 4) return null;
    return checkBrandImpersonation(input);
  }, [input]);

  return (
    <div className="max-w-3xl space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-ink leading-tight">
          Lookalike Check
        </h1>
        <p className="text-base text-ink-secondary leading-relaxed max-w-[60ch]">
          Scammers make fake websites that look almost identical to real banks, delivery services, or shopping apps—like swapping the letter &ldquo;l&rdquo; for the number &ldquo;1&rdquo;. Paste a link to compare it side by side.
        </p>
      </div>

      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
        <div className="relative">
          <Eye
            className="absolute left-3.5 top-1/2 -translate-y-1/2 h-5 w-5 text-ink-muted pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="text"
            inputMode="url"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Paste a website address to check for fake spellings…"
            aria-label="Website address for lookalike check"
            className="w-full pl-11 pr-10 py-3.5 text-base bg-canvas rounded-lg text-ink placeholder:text-ink-muted border border-transparent focus:border-accent focus:outline-none"
          />
          {input && (
            <button
              type="button"
              onClick={() => setInput('')}
              aria-label="Clear link"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-ink-muted hover:text-ink rounded cursor-pointer"
            >
              <X className="h-5 w-5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-sm text-ink-muted">
          <span>Try:</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex.url}
              type="button"
              onClick={() => setInput(ex.url)}
              className="text-accent hover:text-accent-hover underline underline-offset-4 cursor-pointer"
            >
              {ex.label}
            </button>
          ))}
        </div>
      </section>

      {check && (
        <div className="space-y-6">
          <section
            className={`rounded-xl p-6 sm:p-8 border-l-4 space-y-3 ${
              check.level === 'danger'
                ? 'bg-risk-high-bg border-risk-high'
                : check.level === 'caution'
                  ? 'bg-risk-caution-bg border-risk-caution'
                  : 'bg-risk-low-bg border-risk-low'
            }`}
          >
            <div className="flex items-start gap-3.5">
              {check.level === 'danger' ? (
                <ShieldAlert className="h-7 w-7 text-risk-high shrink-0 mt-0.5" aria-hidden="true" />
              ) : check.level === 'caution' ? (
                <AlertTriangle className="h-7 w-7 text-risk-caution shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-7 w-7 text-risk-low shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div className="space-y-1.5">
                <h2 className="text-lg sm:text-xl font-semibold text-ink">{check.headline}</h2>
                <p className="text-base text-ink-secondary leading-relaxed">{check.explanation}</p>
              </div>
            </div>
          </section>

          {check.suspectedBrand && check.officialDomain && (
            <section className="grid sm:grid-cols-2 gap-4">
              <div className="surface-elevated rounded-xl p-6 space-y-1.5">
                <p className="text-sm font-medium text-ink-muted">Official {check.suspectedBrand} address</p>
                <p className="text-lg font-mono font-semibold text-risk-low break-all">
                  {check.officialDomain}
                </p>
              </div>
              <div className="surface-elevated rounded-xl p-6 space-y-1.5">
                <p className="text-sm font-medium text-ink-muted">Address you pasted</p>
                <p
                  className={`text-lg font-mono font-semibold break-all ${
                    check.level === 'danger' ? 'text-risk-high' : 'text-ink'
                  }`}
                >
                  {check.hostname}
                </p>
              </div>
            </section>
          )}

          <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
            <h3 className="text-lg font-semibold text-ink">What we checked</h3>
            <ul className="space-y-2.5 text-base text-ink-secondary leading-relaxed">
              {check.reasons.map((reason, idx) => (
                <li key={idx} className="flex items-start gap-2.5">
                  <CheckCircle2 className="h-5 w-5 text-accent shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{reason}</span>
                </li>
              ))}
            </ul>

            <div className="pt-4 border-t border-rule flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <p className="text-base font-medium text-ink leading-relaxed max-w-[46ch]">
                {check.advice}
              </p>
              <button
                type="button"
                onClick={() => onInspectUrl(input)}
                className="px-5 py-2.5 text-sm font-semibold text-surface bg-accent hover:bg-accent-hover rounded-lg shrink-0 whitespace-nowrap cursor-pointer"
              >
                Run Full Link Scan
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
