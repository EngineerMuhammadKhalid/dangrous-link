import { AlertTriangle, ChevronDown, ChevronUp, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import type { PlainSeverity, PlainWarning } from '../types/inspector';

interface AdsAndTrapsViewProps {
  warnings: PlainWarning[];
  onInspectUrl: (url: string) => void;
}

function severityStyle(sev: PlainSeverity): { label: string; bg: string; text: string } {
  switch (sev) {
    case 'danger':
      return { label: 'Serious warning', bg: 'bg-risk-high-bg', text: 'text-risk-high' };
    case 'caution':
      return { label: 'Caution', bg: 'bg-risk-caution-bg', text: 'text-risk-caution' };
    case 'safe':
      return { label: 'No issues', bg: 'bg-risk-low-bg', text: 'text-risk-low' };
    default:
      return { label: 'Unknown', bg: 'bg-surface-muted', text: 'text-ink-muted' };
  }
}

export function AdsAndTrapsView({ warnings, onInspectUrl }: AdsAndTrapsViewProps) {
  const [openTechId, setOpenTechId] = useState<string | null>(null);

  return (
    <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-6">
      <div className="pb-5 border-b border-rule">
        <h1 className="text-2xl font-semibold text-ink">Ads, Pop-Ups &amp; Fake Buttons</h1>
        <p className="mt-1.5 text-sm text-ink-secondary max-w-[62ch] leading-relaxed">
          Plain-language warnings for advertising redirects, fake download buttons, invisible links, notification prompts, and automatic jumps—without clicking any ads or submitting forms.
        </p>
      </div>

      {warnings.length === 0 ? (
        <div className="py-8 max-w-[54ch]">
          <ShieldCheck className="h-6 w-6 text-risk-low" aria-hidden="true" />
          <p className="mt-3 text-base font-medium text-ink">
            No obvious ad traps or fake download buttons spotted
          </p>
          <p className="mt-1 text-sm text-ink-secondary leading-relaxed">
            Static inspection found no matching ad-redirect domains, pop-under triggers, or misleading download labels on this page. This does not guarantee the page is free of ads triggered later in a live browser.
          </p>
        </div>
      ) : (
        <ul className="space-y-4">
          {warnings.map((w) => {
            const style = severityStyle(w.severity);
            const techOpen = openTechId === w.id;
            return (
              <li key={w.id} className={`rounded-xl p-5 ${style.bg} space-y-3`}>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-x-2 text-xs">
                      <span className={`inline-flex items-center gap-1 font-semibold ${style.text}`}>
                        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                        {style.label}
                      </span>
                      <span aria-hidden="true" className="text-ink-muted">·</span>
                      <span className="text-ink-muted">
                        {w.observed ? 'Observed in page' : 'Predicted behavior'}
                      </span>
                    </div>
                    <h2 className="mt-1 text-base font-semibold text-ink">{w.title}</h2>
                  </div>

                  {w.targetUrl && (
                    <button
                      type="button"
                      onClick={() => onInspectUrl(w.targetUrl!)}
                      className="px-3 py-1.5 text-xs font-medium text-ink bg-surface hover:bg-surface-hover rounded-md cursor-pointer shrink-0"
                    >
                      Inspect destination
                    </button>
                  )}
                </div>

                {/* 4-part plain explanation required by Module 8 */}
                <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-2.5 text-sm">
                  <div>
                    <dt className="text-xs font-semibold text-ink-muted">What did we discover?</dt>
                    <dd className="mt-0.5 text-ink-secondary leading-relaxed">{w.what}</dd>
                  </div>
                  <div>
                    <dt className="text-xs font-semibold text-ink-muted">Why might it be dangerous?</dt>
                    <dd className="mt-0.5 text-ink-secondary leading-relaxed">{w.why}</dd>
                  </div>
                  <div>
                    <dt className="text-xs font-semibold text-ink-muted">What could happen if you click?</dt>
                    <dd className="mt-0.5 text-ink-secondary leading-relaxed">{w.impact}</dd>
                  </div>
                  <div>
                    <dt className="text-xs font-semibold text-ink-muted">What should you do next?</dt>
                    <dd className="mt-0.5 text-ink font-medium leading-relaxed">{w.nextStep}</dd>
                  </div>
                </dl>

                <button
                  type="button"
                  onClick={() => setOpenTechId(techOpen ? null : w.id)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:text-accent-hover cursor-pointer pt-1"
                >
                  {techOpen ? 'Hide technical detail' : 'Show technical detail'}
                  {techOpen ? (
                    <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </button>

                {techOpen && (
                  <p className="text-xs font-mono text-ink-secondary bg-surface/80 rounded-md px-3 py-2 break-all">
                    {w.technical}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
