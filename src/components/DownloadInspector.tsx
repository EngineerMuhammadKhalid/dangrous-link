import { ArrowUpRight, Check, Copy, FileDown, Lock } from 'lucide-react';
import { useState } from 'react';
import {
  formatFileSize,
  isSafeHttpUrl,
  riskTextClass,
  shortRiskLabel,
  truncateMiddle,
  verificationLabel,
} from '../lib/format';
import type { DownloadItem } from '../types/inspector';

interface DownloadInspectorProps {
  downloads: DownloadItem[];
  onCopy: (text: string, label?: string) => void;
  onInspectNext: (url: string) => void;
}

function kindLabel(kind: DownloadItem['destinationKind']): { text: string; className: string } {
  switch (kind) {
    case 'direct-file':
      return { text: 'Verified direct file', className: 'text-risk-low' };
    case 'download-page':
      return { text: 'Download page (not a file yet)', className: 'text-risk-caution' };
    case 'blocked':
      return { text: 'Blocked for safety', className: 'text-risk-high' };
    default:
      return { text: 'Unverified file link', className: 'text-ink-muted' };
  }
}

export function DownloadInspector({
  downloads,
  onCopy,
  onInspectNext,
}: DownloadInspectorProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (item: DownloadItem) => {
    onCopy(item.url, 'Copied download link');
    setCopiedId(item.id);
    window.setTimeout(() => {
      setCopiedId((prev) => (prev === item.id ? null : prev));
    }, 1500);
  };

  return (
    <section aria-labelledby="download-inspector-heading" className="surface-elevated rounded-xl p-6 sm:p-8">
      <div className="pb-6 border-b border-rule">
        <h2 id="download-inspector-heading" className="text-lg font-semibold text-ink">
          Download Inspector
        </h2>
        <p className="mt-1 text-sm text-ink-secondary max-w-[62ch]">
          Possible file links found on this page. We never download or run files—links are marked as direct files only when server headers verify it.
        </p>
      </div>

      {downloads.length === 0 ? (
        <div className="py-10 max-w-[56ch]">
          <FileDown className="h-6 w-6 text-ink-muted" aria-hidden="true" />
          <p className="mt-3 text-base font-medium text-ink">No download links spotted</p>
          <p className="mt-1 text-sm text-ink-secondary leading-relaxed">
            No common file formats (MP4, MKV, ZIP, RAR, PDF, EXE, APK, ISO, MP3) or download buttons were detected on this page.
          </p>
        </div>
      ) : (
        <div className="mt-4 divide-y divide-rule">
          {downloads.map((item) => {
            const kind = kindLabel(item.destinationKind);
            const openable = isSafeHttpUrl(item.url) && item.destinationKind !== 'blocked';

            return (
              <div key={item.id} className="py-5 flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
                    <span className="font-mono font-semibold text-ink">{item.extension}</span>
                    <span aria-hidden="true" className="text-ink-muted">·</span>
                    <span className={`font-medium ${kind.className}`}>{kind.text}</span>
                    <span aria-hidden="true" className="text-ink-muted">·</span>
                    <span className="text-ink-muted">{verificationLabel(item.verificationStatus)}</span>
                    {item.authRequired && (
                      <>
                        <span aria-hidden="true" className="text-ink-muted">·</span>
                        <span className="inline-flex items-center gap-1 text-risk-caution font-medium">
                          <Lock className="h-3 w-3" aria-hidden="true" />
                          Login required
                        </span>
                      </>
                    )}
                  </div>

                  <h3 className="text-base font-semibold text-ink break-words">{item.fileName}</h3>
                  <p className="text-xs font-mono text-ink-muted break-all" title={item.url}>
                    {truncateMiddle(item.url, 84)}
                  </p>

                  <div className="pt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-secondary tabular-nums">
                    <span>Host: {item.hostingDomain}</span>
                    <span>Size: {formatFileSize(item.fileSizeBytes)}</span>
                    {item.mimeType && <span>Format: {item.mimeType.split(';')[0]}</span>}
                    <span className={`font-medium ${riskTextClass(item.riskLevel)}`}>
                      Safety: {shortRiskLabel(item.riskLevel)}
                    </span>
                  </div>

                  <p className="text-xs text-ink-muted leading-relaxed">{item.note}</p>
                </div>

                <div className="flex items-center gap-1.5 shrink-0 no-print">
                  <button
                    type="button"
                    onClick={() => handleCopy(item)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer"
                  >
                    {copiedId === item.id ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-risk-low" aria-hidden="true" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
                        Copy
                      </>
                    )}
                  </button>

                  {openable && (
                    <>
                      <button
                        type="button"
                        onClick={() => onInspectNext(item.url)}
                        className="px-3 py-1.5 text-xs font-medium text-accent bg-accent-soft hover:bg-accent hover:text-surface rounded-md transition-colors duration-150 cursor-pointer"
                      >
                        Check next
                      </button>
                      <a
                        href={item.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        referrerPolicy="no-referrer"
                        aria-label={`Open ${item.hostingDomain}`}
                        className="p-1.5 text-ink-muted hover:text-ink hover:bg-surface-muted rounded-md transition-colors duration-150"
                      >
                        <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
                      </a>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
