import { AlertTriangle, Globe } from 'lucide-react';
import { useState } from 'react';
import type { ScanResult } from '../types/inspector';

interface PageInspectorProps {
  result: ScanResult;
  onInspectNext: (url: string) => void;
}

export function PageInspector({ result, onInspectNext }: PageInspectorProps) {
  const { pageMetadata, externalDomainsList } = result;
  const [iconFailed, setIconFailed] = useState(false);

  return (
    <div className="space-y-8">
      <section aria-labelledby="page-inspector-heading" className="surface-elevated rounded-xl p-6 sm:p-8">
        <div className="pb-6 border-b border-rule">
          <h2 id="page-inspector-heading" className="text-lg font-semibold text-ink">
            Safe Page Preview
          </h2>
          <p className="mt-1 text-sm text-ink-secondary max-w-[60ch]">
            A text-only summary of what this website shows—we never load the untrusted page itself inside Link Detective.
          </p>
        </div>

        <div className="mt-6 flex items-start gap-4">
          <div className="h-11 w-11 rounded-lg bg-canvas flex items-center justify-center shrink-0 overflow-hidden">
            {pageMetadata.faviconUrl && !iconFailed ? (
              <img
                src={pageMetadata.faviconUrl}
                alt={`${pageMetadata.domain} icon`}
                referrerPolicy="no-referrer"
                onError={() => setIconFailed(true)}
                className="h-6 w-6 object-contain"
              />
            ) : (
              <Globe className="h-5 w-5 text-ink-muted" aria-hidden="true" />
            )}
          </div>

          <div className="min-w-0 flex-1">
            <p className="text-xs font-mono text-ink-muted">{pageMetadata.domain}</p>
            <h3 className="mt-0.5 text-lg font-semibold text-ink">
              {pageMetadata.title || pageMetadata.domain}
            </h3>
            <p className="mt-1.5 text-sm text-ink-secondary leading-relaxed max-w-[62ch]">
              {pageMetadata.description || 'This page did not provide a summary description.'}
            </p>
          </div>
        </div>

        <dl className="mt-8 grid grid-cols-2 sm:grid-cols-4 gap-6 pt-6 border-t border-rule">
          <div>
            <dt className="text-xs text-ink-muted">Total links found</dt>
            <dd className="mt-1 text-2xl font-semibold text-ink tabular-nums">
              {pageMetadata.totalLinkCount}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Links outside site</dt>
            <dd className="mt-1 text-2xl font-semibold text-ink tabular-nums">
              {pageMetadata.externalLinkCount}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Download links</dt>
            <dd className="mt-1 text-2xl font-semibold text-ink tabular-nums">
              {pageMetadata.downloadLinkCount}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-ink-muted">Embedded frames</dt>
            <dd className="mt-1 text-2xl font-semibold text-ink tabular-nums">
              {pageMetadata.iframeCount}
            </dd>
          </div>
        </dl>
      </section>

      {/* Buttons found on page */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8">
        <h3 className="text-base font-semibold text-ink">Buttons seen on the page</h3>
        <p className="mt-1 text-sm text-ink-secondary">
          We check whether download or play buttons actually lead to a file or point somewhere unexpected.
        </p>

        {pageMetadata.buttons.length === 0 ? (
          <p className="mt-5 text-sm text-ink-muted">No clear action buttons were detected.</p>
        ) : (
          <div className="mt-5 divide-y divide-rule">
            {pageMetadata.buttons.map((btn, idx) => (
              <div
                key={`${btn.text}-${idx}`}
                className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-sm"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-ink">{btn.text}</span>
                    {btn.isMisleading && (
                      <span className="inline-flex items-center gap-1 text-xs font-medium text-risk-high">
                        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                        Possibly misleading
                      </span>
                    )}
                    {btn.isExternal && !btn.isMisleading && (
                      <span className="text-xs text-ink-muted">Goes to another website</span>
                    )}
                  </div>
                  {btn.targetUrl && (
                    <p className="mt-0.5 text-xs font-mono text-ink-muted truncate max-w-[540px]">
                      {btn.targetUrl}
                    </p>
                  )}
                </div>
                {btn.targetUrl && (
                  <button
                    type="button"
                    onClick={() => onInspectNext(btn.targetUrl!)}
                    className="text-xs font-medium text-accent hover:text-accent-hover cursor-pointer whitespace-nowrap self-start sm:self-center"
                  >
                    Check destination
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* External websites list */}
      {externalDomainsList.length > 0 && (
        <section className="surface-elevated rounded-xl p-6 sm:p-8">
          <h3 className="text-base font-semibold text-ink">
            Other websites connected to this page ({externalDomainsList.length})
          </h3>
          <p className="mt-1 text-sm text-ink-secondary">
            These websites receive links, frames, or redirects from the page you checked.
          </p>
          <ul className="mt-4 flex flex-wrap gap-x-5 gap-y-2 text-sm font-mono text-ink-secondary">
            {externalDomainsList.map((domain) => (
              <li key={domain}>{domain}</li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
