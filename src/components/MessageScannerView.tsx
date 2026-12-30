import {
  AlertTriangle,
  CheckCircle2,
  Link2,
  MessageSquareText,
  Radar,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { analyzeMessageText } from '../lib/brandCheck';

interface MessageScannerViewProps {
  onInspectUrl: (url: string) => void;
}

const SAMPLE_MESSAGE =
  'URGENT: Your package is held due to an incomplete address. Pay the customs fee within 24 hours at https://dhl-track-fee.example/verify to avoid return.';

export function MessageScannerView({ onInspectUrl }: MessageScannerViewProps) {
  const [text, setText] = useState('');

  const analysis = useMemo(() => {
    if (text.trim().length < 8) return null;
    return analyzeMessageText(text);
  }, [text]);

  return (
    <div className="max-w-3xl space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-ink leading-tight">
          Message Scanner
        </h1>
        <p className="text-base text-ink-secondary leading-relaxed max-w-[60ch]">
          Got a strange text, WhatsApp message, or email? Paste the whole message here. We check the words and pull out every link safely so you do not have to tap anything.
        </p>
      </div>

      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
        <div className="flex items-center justify-between gap-3">
          <label htmlFor="message-input" className="text-base font-semibold text-ink flex items-center gap-2">
            <MessageSquareText className="h-5 w-5 text-accent" aria-hidden="true" />
            Paste your message
          </label>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setText(SAMPLE_MESSAGE)}
              className="text-sm font-medium text-accent hover:text-accent-hover underline underline-offset-4 cursor-pointer"
            >
              Try example
            </button>
            {text && (
              <button
                type="button"
                onClick={() => setText('')}
                className="inline-flex items-center gap-1 text-sm font-medium text-ink-muted hover:text-ink cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
                Clear
              </button>
            )}
          </div>
        </div>

        <textarea
          id="message-input"
          rows={5}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste the full text message, email, or chat message here…"
          className="w-full p-4 text-base leading-relaxed bg-canvas rounded-xl text-ink placeholder:text-ink-muted border border-transparent focus:border-accent focus:outline-none resize-y"
        />

        <p className="text-sm text-ink-muted">
          Checked right inside your browser. Nothing is opened, and your message is never saved.
        </p>
      </section>

      {analysis && (
        <div className="space-y-6">
          {/* Plain verdict banner */}
          <section
            role="status"
            className={`rounded-xl p-6 sm:p-8 space-y-3 border-l-4 ${
              analysis.verdict === 'likely-scam'
                ? 'bg-risk-high-bg border-risk-high'
                : analysis.verdict === 'be-careful'
                  ? 'bg-risk-caution-bg border-risk-caution'
                  : 'bg-risk-low-bg border-risk-low'
            }`}
          >
            <div className="flex items-start gap-3.5">
              {analysis.verdict === 'likely-scam' ? (
                <ShieldAlert className="h-7 w-7 text-risk-high shrink-0 mt-0.5" aria-hidden="true" />
              ) : analysis.verdict === 'be-careful' ? (
                <AlertTriangle className="h-7 w-7 text-risk-caution shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="h-7 w-7 text-risk-low shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div className="space-y-1.5">
                <h2 className="text-lg sm:text-xl font-semibold text-ink">
                  {analysis.headline}
                </h2>
                <p className="text-base text-ink-secondary leading-relaxed">
                  {analysis.summary}
                </p>
              </div>
            </div>

            <div className="pt-2 space-y-1.5">
              <p className="text-sm font-semibold text-ink">What to do next:</p>
              <ul className="space-y-1.5 text-base text-ink leading-relaxed list-disc pl-5">
                {analysis.advice.map((tip, i) => (
                  <li key={i}>{tip}</li>
                ))}
              </ul>
            </div>
          </section>

          {/* Warning phrases */}
          {analysis.flags.length > 0 && (
            <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
              <h3 className="text-lg font-semibold text-ink">
                Red flags found in the wording ({analysis.flags.length})
              </h3>
              <ul className="divide-y divide-rule">
                {analysis.flags.map((flag, i) => (
                  <li key={i} className="py-4 first:pt-0 last:pb-0 space-y-1">
                    <div className="flex items-center gap-2">
                      {flag.severity === 'danger' ? (
                        <ShieldAlert className="h-5 w-5 text-risk-high shrink-0" aria-hidden="true" />
                      ) : (
                        <AlertTriangle className="h-5 w-5 text-risk-caution shrink-0" aria-hidden="true" />
                      )}
                      <span className="text-base font-semibold text-ink">{flag.title}</span>
                    </div>
                    <p className="text-base text-ink-secondary leading-relaxed pl-7">
                      {flag.explanation}
                    </p>
                    <p className="text-sm text-ink-muted pl-7">
                      Found phrase: <span className="font-medium text-ink">&ldquo;{flag.matchedPhrase}&rdquo;</span>
                    </p>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {/* Extracted links */}
          <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
            <h3 className="text-lg font-semibold text-ink flex items-center gap-2">
              <Link2 className="h-5 w-5 text-accent" aria-hidden="true" />
              Links found inside this message ({analysis.links.length})
            </h3>

            {analysis.links.length === 0 ? (
              <p className="text-base text-ink-secondary leading-relaxed">
                No web links were spotted in this message.
              </p>
            ) : (
              <ul className="space-y-3">
                {analysis.links.map((item) => {
                  const isDanger =
                    item.preCheck.level === 'danger' || item.brandCheck?.level === 'danger';
                  const isCaution =
                    !isDanger &&
                    (item.preCheck.level === 'caution' || item.brandCheck?.level === 'caution');

                  return (
                    <li
                      key={item.url}
                      className={`rounded-xl p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                        isDanger
                          ? 'bg-risk-high-bg'
                          : isCaution
                            ? 'bg-risk-caution-bg'
                            : 'bg-canvas'
                      }`}
                    >
                      <div className="min-w-0 space-y-1">
                        <p className="text-sm font-semibold flex items-center gap-1.5">
                          {isDanger ? (
                            <>
                              <ShieldAlert className="h-4 w-4 text-risk-high shrink-0" aria-hidden="true" />
                              <span className="text-risk-high">Suspicious link</span>
                            </>
                          ) : isCaution ? (
                            <>
                              <AlertTriangle className="h-4 w-4 text-risk-caution shrink-0" aria-hidden="true" />
                              <span className="text-risk-caution">Needs review</span>
                            </>
                          ) : (
                            <>
                              <CheckCircle2 className="h-4 w-4 text-risk-low shrink-0" aria-hidden="true" />
                              <span className="text-risk-low">No obvious instant flag</span>
                            </>
                          )}
                        </p>
                        <p className="font-mono text-sm text-ink break-all">{item.url}</p>
                        {item.brandCheck?.level === 'danger' && (
                          <p className="text-sm text-ink-secondary">{item.brandCheck.explanation}</p>
                        )}
                        {item.brandCheck?.level !== 'danger' && item.preCheck.reasons[0] && (
                          <p className="text-sm text-ink-secondary">{item.preCheck.reasons[0]}</p>
                        )}
                      </div>

                      <button
                        type="button"
                        disabled={item.preCheck.nonWebScheme}
                        onClick={() => onInspectUrl(item.url)}
                        className={`inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-surface rounded-lg shrink-0 whitespace-nowrap cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
                          isDanger ? 'bg-risk-high hover:opacity-90' : 'bg-accent hover:bg-accent-hover'
                        }`}
                      >
                        <Radar className="h-4 w-4" aria-hidden="true" />
                        {item.preCheck.nonWebScheme ? 'Blocked' : 'Check safely'}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
