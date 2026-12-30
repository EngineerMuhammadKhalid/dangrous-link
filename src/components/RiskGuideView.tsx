import { ArrowLeft } from 'lucide-react';
import { useEffect, useState } from 'react';
import { apiUrl, getApiErrorMessage } from '../lib/api';
import type { RiskRuleInfo } from '../types/inspector';

interface RiskGuideViewProps {
  onBack: () => void;
}

const PLAIN_CATEGORY: Record<RiskRuleInfo['category'], string> = {
  Exposure: 'Hidden or misleading',
  Redirect: 'Detour or forwarding',
  Domain: 'Website address',
  Scheme: 'Link type',
  Content: 'File download',
};

export function RiskGuideView({ onBack }: RiskGuideViewProps) {
  const [rules, setRules] = useState<RiskRuleInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch(apiUrl('/api/risk-rules'))
      .then((res) => {
        if (!res.ok) throw new Error('Unable to load scoring rules');
        return res.json() as Promise<{ rules: RiskRuleInfo[] }>;
      })
      .then((data) => {
        if (!cancelled) {
          setRules(data.rules ?? []);
          setLoading(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setError(getApiErrorMessage('Could not load the safety guide right now. Please try again.'));
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="max-w-3xl space-y-10">
      <div>
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-ink-secondary hover:text-ink transition-colors duration-150 cursor-pointer"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back to checker
        </button>

        <h1 className="mt-5 text-2xl sm:text-[1.75rem] font-semibold text-ink leading-[1.2]">
          How Link Detective checks if a link is safe
        </h1>
        <p className="mt-3 text-base text-ink-secondary max-w-[60ch] leading-relaxed">
          Every link is scored from 0 to 100 using straightforward warning signs. Higher numbers mean more reasons to pause before clicking.
        </p>
      </div>

      {/* Simple open threshold comparison — no boxed card soup */}
      <dl className="grid grid-cols-1 sm:grid-cols-3 gap-6 py-6 border-y border-rule">
        <div>
          <dt className="text-sm font-semibold text-risk-low">Looks safe (0–24)</dt>
          <dd className="mt-1.5 text-sm text-ink-secondary leading-relaxed">
            Goes where it says, with no hidden tricks or suspicious forwarding.
          </dd>
        </div>
        <div>
          <dt className="text-sm font-semibold text-risk-caution">Worth checking (25–54)</dt>
          <dd className="mt-1.5 text-sm text-ink-secondary leading-relaxed">
            Uses hidden links, link shorteners, or forwarding detours you should preview first.
          </dd>
        </div>
        <div>
          <dt className="text-sm font-semibold text-risk-high">Be careful (55–100)</dt>
          <dd className="mt-1.5 text-sm text-ink-secondary leading-relaxed">
            Shows several red flags at once, like disguised destinations or risky file downloads.
          </dd>
        </div>
      </dl>

      {/* Hairline-ruled table on elevated surface */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8">
        <h2 className="text-lg font-semibold text-ink">Warning signs we look for</h2>
        <p className="mt-1.5 text-sm text-ink-secondary max-w-[58ch]">
          Each warning sign found on a link adds points to its score, up to a maximum of 100.
        </p>

        {loading ? (
          <div className="mt-6 divide-y divide-rule animate-pulse">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="py-4 flex justify-between gap-4">
                <div className="space-y-2 flex-1">
                  <div className="h-4 w-48 bg-surface-muted rounded" />
                  <div className="h-3.5 w-3/4 bg-surface-muted rounded" />
                </div>
                <div className="h-4 w-12 bg-surface-muted rounded" />
              </div>
            ))}
          </div>
        ) : error ? (
          <p className="mt-6 text-sm text-risk-high">{error}</p>
        ) : (
          <div className="mt-6 overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-rule text-xs font-medium text-ink-muted">
                  <th className="py-3 pr-4">Warning sign</th>
                  <th className="py-3 px-3 whitespace-nowrap">Type</th>
                  <th className="py-3 pl-3 text-right whitespace-nowrap">Points</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule">
                {rules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="py-4 pr-4">
                      <div className="text-sm font-medium text-ink">{rule.title}</div>
                      <p className="mt-1 text-sm text-ink-secondary max-w-[56ch] leading-relaxed">
                        {rule.description}
                      </p>
                    </td>
                    <td className="py-4 px-3 text-xs text-ink-muted whitespace-nowrap align-top">
                      {PLAIN_CATEGORY[rule.category]}
                    </td>
                    <td className="py-4 pl-3 text-sm font-mono font-medium text-ink text-right tabular-nums whitespace-nowrap align-top">
                      +{rule.points}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="text-sm text-ink-secondary max-w-[60ch] leading-relaxed space-y-2 pb-4">
        <h3 className="font-semibold text-ink">What Link Detective does and does not do</h3>
        <p>
          Link Detective safely reads public web pages in the background without opening them in your browser or running their code. It stops after 12 detours or 15 seconds, and it never visits private or local network addresses.
        </p>
        <p>
          If a website hides its next step behind a login, a puzzle check, or heavily scrambled browser code, Link Detective will tell you instead of guessing.
        </p>
      </div>
    </div>
  );
}
