import {
  ArrowDown,
  Ban,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Info,
  Printer,
} from 'lucide-react';
import { useState } from 'react';
import {
  formatLatency,
  plainHopHeadline,
  truncateMiddle,
  verificationLabel,
} from '../lib/format';
import { exportRedirectMapSvg } from '../lib/report';
import type { RedirectHop, ScanResult } from '../types/inspector';

interface RedirectMapProps {
  result: ScanResult;
  onCopy: (text: string, label?: string) => void;
}

export function RedirectMap({ result, onCopy }: RedirectMapProps) {
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [showAllStages, setShowAllStages] = useState(false);

  const handleCopy = (hop: RedirectHop) => {
    onCopy(hop.url, `Copied stop ${hop.index}`);
    setCopiedIndex(hop.index);
    window.setTimeout(() => {
      setCopiedIndex((prev) => (prev === hop.index ? null : prev));
    }, 1500);
  };

  return (
    <div className="space-y-8">
      {/* Interactive Visual Redirect Flowchart */}
      <section aria-labelledby="redirect-map-heading" className="surface-elevated rounded-xl p-6 sm:p-8">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-6 border-b border-rule">
          <div>
            <h2 id="redirect-map-heading" className="text-lg font-semibold text-ink">
              Visual Redirect Map
            </h2>
            <p className="mt-1 text-sm text-ink-secondary max-w-[58ch]">
              {result.hops.length === 1
                ? 'This link went straight to its final page with no detours.'
                : `Follow every verified stop from start to finish. Click any node to expand details.`}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 no-print">
            <button
              type="button"
              onClick={() => exportRedirectMapSvg(result)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
              Save SVG map
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer whitespace-nowrap"
            >
              <Printer className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
              Print / PDF
            </button>
          </div>
        </div>

        {/* Simple color key */}
        <div className="mt-5 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-ink-muted">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-ink" aria-hidden="true" />
            Start
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-risk-caution" aria-hidden="true" />
            External website redirect
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-accent" aria-hidden="true" />
            Final destination
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-risk-high" aria-hidden="true" />
            Blocked destination
          </span>
        </div>

        {/* Flowchart Nodes */}
        <ol className="mt-6 max-w-2xl mx-auto">
          {result.hops.map((hop, idx) => {
            const isFirst = idx === 0;
            const isLast = idx === result.hops.length - 1;
            const isBlocked = hop.type === 'blocked' || hop.verificationStatus === 'blocked';
            const isOpen = selectedIndex === hop.index;

            const nodeSurface = isBlocked
              ? 'bg-risk-high-bg'
              : isLast
                ? 'bg-accent-soft'
                : hop.changedDomain
                  ? 'bg-risk-caution-bg'
                  : 'bg-canvas';

            const roleTag = isBlocked
              ? 'BLOCKED'
              : isLast
                ? 'FINAL DESTINATION'
                : isFirst
                  ? 'START'
                  : hop.type === 'meta-refresh'
                    ? 'AUTOMATIC JUMP'
                    : hop.changedDomain
                      ? 'OUTSIDE REDIRECT'
                      : 'REDIRECT';

            const roleColor = isBlocked
              ? 'text-risk-high'
              : isLast
                ? 'text-accent'
                : hop.changedDomain
                  ? 'text-risk-caution'
                  : 'text-ink-secondary';

            return (
              <li key={`${hop.index}-${hop.url}`}>
                <div className={`rounded-xl p-5 transition-colors duration-150 ${nodeSurface}`}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <button
                      type="button"
                      onClick={() => setSelectedIndex(isOpen ? null : hop.index)}
                      className="text-left min-w-0 flex-1 cursor-pointer rounded"
                    >
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
                        <span className={`font-semibold tracking-wide ${roleColor}`}>
                          {hop.index}. {roleTag}
                        </span>
                        <span aria-hidden="true" className="text-ink-muted">·</span>
                        <span className="text-ink-muted">
                          {verificationLabel(hop.verificationStatus)}
                        </span>
                        {hop.downgradedToHttp && (
                          <>
                            <span aria-hidden="true" className="text-ink-muted">·</span>
                            <span className="font-medium text-risk-high">Dropped encryption</span>
                          </>
                        )}
                      </div>

                      <h3 className="mt-1.5 text-base font-semibold text-ink flex items-center gap-2">
                        {isBlocked && <Ban className="h-4 w-4 text-risk-high shrink-0" aria-hidden="true" />}
                        <span className="truncate">{hop.hostname}</span>
                      </h3>

                      <p className="mt-0.5 text-sm text-ink-secondary">
                        {plainHopHeadline(hop.type, hop.index, result.hops.length)}
                      </p>

                      <p className="mt-1.5 text-xs font-mono text-ink-muted break-all" title={hop.url}>
                        {truncateMiddle(hop.url, 72)}
                      </p>

                      <div className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-accent">
                        <Info className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{isOpen ? 'Hide details' : 'Expand details'}</span>
                        {isOpen ? (
                          <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => handleCopy(hop)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-surface hover:bg-surface-hover rounded-md transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {copiedIndex === hop.index ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-risk-low" aria-hidden="true" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
                          Copy URL
                        </>
                      )}
                    </button>
                  </div>

                  {isOpen && (
                    <div className="mt-4 pt-4 border-t border-rule/80 text-xs space-y-3">
                      <p className="font-mono text-ink break-all leading-relaxed">{hop.url}</p>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-ink-secondary tabular-nums">
                        <span title="Server reply code">
                          Server code:{' '}
                          <strong className="font-mono text-ink">
                            {hop.statusCode ? `${hop.statusCode} ${hop.statusText}` : 'Blocked'}
                          </strong>
                        </span>
                        {hop.latencyMs > 0 && (
                          <span>Response time: {formatLatency(hop.latencyMs)}</span>
                        )}
                        {hop.contentType && (
                          <span>Type: {hop.contentType.split(';')[0]}</span>
                        )}
                      </div>
                      {hop.note && <p className="text-risk-high">{hop.note}</p>}
                      {Object.keys(hop.headers).length > 0 && (
                        <dl className="pt-2 space-y-1.5 border-t border-rule/60">
                          {Object.entries(hop.headers).map(([key, value]) => (
                            <div key={key} className="grid grid-cols-1 sm:grid-cols-[160px_1fr] gap-1">
                              <dt className="font-mono text-ink-muted">{key}</dt>
                              <dd className="font-mono text-ink-secondary break-all">{value}</dd>
                            </div>
                          ))}
                        </dl>
                      )}
                    </div>
                  )}
                </div>

                {!isLast && (
                  <div className="py-2 flex justify-center text-ink-muted" aria-hidden="true">
                    <ArrowDown className="h-5 w-5" />
                  </div>
                )}
              </li>
            );
          })}
        </ol>

        {/* Note distinguishing verified redirects from discovered page links */}
        {result.links.filter((l) => l.category === 'redirect-hint').length > 0 && (
          <p className="mt-6 pt-5 border-t border-rule text-xs text-ink-secondary leading-relaxed max-w-[65ch]">
            <strong>Note:</strong> Only the stops above were actually followed.{' '}
            {result.links.filter((l) => l.category === 'redirect-hint').length} additional forwarding link(s) were observed inside the page or URL parameters and are listed under <strong>Hidden Links</strong>.
          </p>
        )}
      </section>

      {/* 8-Stage Inspection Pipeline Summary */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-ink">How this link was checked</h3>
            <p className="mt-0.5 text-sm text-ink-secondary">
              {result.stages.length}-stage safe inspection without executing remote scripts.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowAllStages((prev) => !prev)}
            className="text-xs font-medium text-accent hover:text-accent-hover cursor-pointer whitespace-nowrap"
          >
            {showAllStages ? 'Hide steps' : 'Show all 8 steps'}
          </button>
        </div>

        {showAllStages && (
          <ol className="mt-5 grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
            {result.stages.map((st) => (
              <li key={st.stage} className="rounded-lg bg-canvas px-4 py-3">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="font-medium text-ink">
                    {st.stage}. {st.label}
                  </span>
                  <span
                    className={`text-xs font-medium ${
                      st.status === 'blocked'
                        ? 'text-risk-high'
                        : st.status === 'warning'
                          ? 'text-risk-caution'
                          : st.status === 'skipped'
                            ? 'text-ink-muted'
                            : 'text-risk-low'
                    }`}
                  >
                    {st.status === 'completed'
                      ? 'Done'
                      : st.status === 'skipped'
                        ? 'Skipped'
                        : st.status === 'warning'
                          ? 'Notice'
                          : 'Blocked'}
                  </span>
                </div>
                <p className="mt-1 text-xs text-ink-secondary leading-relaxed">{st.detail}</p>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  );
}
