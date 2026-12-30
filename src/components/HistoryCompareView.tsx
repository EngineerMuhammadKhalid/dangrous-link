import { ArrowLeftRight, Search, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { formatRelativeTime, riskTextClass, shortRiskLabel } from '../lib/format';
import type { ScanHistoryItem } from '../types/inspector';

interface HistoryCompareViewProps {
  items: ScanHistoryItem[];
  onSelect: (item: ScanHistoryItem) => void;
  onRemove: (id: string) => void;
  onClearAll: () => void;
}

export function HistoryCompareView({
  items,
  onSelect,
  onRemove,
  onClearAll,
}: HistoryCompareViewProps) {
  const [query, setQuery] = useState('');
  const [compareIds, setCompareIds] = useState<string[]>([]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (i) =>
        i.finalHostname.toLowerCase().includes(q) ||
        i.inputUrl.toLowerCase().includes(q) ||
        i.pageTitle.toLowerCase().includes(q)
    );
  }, [items, query]);

  const toggleCompare = (id: string) => {
    setCompareIds((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id);
      if (prev.length >= 2) return [prev[1], id];
      return [...prev, id];
    });
  };

  const compared = compareIds
    .map((id) => items.find((i) => i.id === id))
    .filter((i): i is ScanHistoryItem => Boolean(i));

  return (
    <div className="space-y-8">
      <section className="surface-elevated rounded-xl p-6 sm:p-8">
        <div className="flex flex-wrap items-start justify-between gap-4 pb-6 border-b border-rule">
          <div>
            <h1 className="text-2xl sm:text-3xl font-semibold text-ink">Scan History</h1>
            <p className="mt-1 text-sm text-ink-secondary max-w-[58ch]">
              All previous checks stay saved locally in this browser. Pick any two scans to compare them side by side.
            </p>
          </div>
          {items.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setCompareIds([]);
                onClearAll();
              }}
              className="text-xs font-medium text-risk-high hover:underline cursor-pointer whitespace-nowrap"
            >
              Clear all history
            </button>
          )}
        </div>

        {items.length === 0 ? (
          <div className="py-12 max-w-[52ch]">
            <p className="text-base font-medium text-ink">No saved scans yet</p>
            <p className="mt-1.5 text-sm text-ink-secondary leading-relaxed">
              Analyze a link on the Home tab and it will appear here for quick reference and comparison.
            </p>
          </div>
        ) : (
          <div className="mt-5 space-y-5">
            <div className="relative max-w-md">
              <Search
                className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-ink-muted pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search previous scans…"
                aria-label="Search scan history"
                className="w-full pl-10 pr-4 py-2 text-sm bg-canvas rounded-md text-ink placeholder:text-ink-muted border border-transparent focus:border-accent focus:outline-none"
              />
            </div>

            {filtered.length === 0 ? (
              <p className="py-6 text-sm text-ink-muted">No scans match &ldquo;{query}&rdquo;.</p>
            ) : (
              <div className="divide-y divide-rule">
                {filtered.map((item) => {
                  const isPicked = compareIds.includes(item.id);
                  return (
                    <div
                      key={item.id}
                      className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                    >
                      <button
                        type="button"
                        onClick={() => onSelect(item)}
                        className="text-left min-w-0 flex-1 cursor-pointer rounded"
                      >
                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
                          <span className="text-sm font-semibold text-ink truncate">
                            {item.finalHostname}
                          </span>
                          <span className={`text-xs font-medium ${riskTextClass(item.overallRiskLevel)}`}>
                            {shortRiskLabel(item.overallRiskLevel)} ({item.overallRiskScore}/100)
                          </span>
                        </div>
                        <p className="mt-0.5 text-xs font-mono text-ink-muted truncate max-w-[540px]">
                          {item.inputUrl}
                        </p>
                        <p className="mt-1 text-xs text-ink-secondary tabular-nums">
                          {item.totalHops} stops · {item.hiddenLinks} hidden · {item.totalLinks} links ·{' '}
                          {formatRelativeTime(item.scannedAt)}
                        </p>
                      </button>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => toggleCompare(item.id)}
                          className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors duration-150 cursor-pointer ${
                            isPicked
                              ? 'bg-accent text-surface'
                              : 'bg-canvas text-ink-secondary hover:text-ink hover:bg-surface-hover'
                          }`}
                        >
                          <ArrowLeftRight className="h-3.5 w-3.5" aria-hidden="true" />
                          {isPicked ? 'Selected' : 'Compare'}
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelect(item)}
                          className="px-3 py-1.5 text-xs font-medium text-accent hover:bg-accent-soft rounded-md transition-colors duration-150 cursor-pointer"
                        >
                          Open
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setCompareIds((prev) => prev.filter((x) => x !== item.id));
                            onRemove(item.id);
                          }}
                          aria-label={`Delete ${item.finalHostname}`}
                          className="p-1.5 text-ink-muted hover:text-risk-high rounded-md transition-colors duration-150 cursor-pointer"
                        >
                          <Trash2 className="h-4 w-4" aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </section>

      {compared.length === 2 && (
        <section className="surface-elevated rounded-xl p-6 sm:p-8">
          <div className="flex items-center justify-between gap-2 pb-5 border-b border-rule">
            <h2 className="text-xl font-semibold text-ink">Side-by-side comparison</h2>
            <button
              type="button"
              onClick={() => setCompareIds([])}
              className="text-xs font-medium text-ink-muted hover:text-ink cursor-pointer"
            >
              Close comparison
            </button>
          </div>

          <div className="mt-5 overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-rule text-xs font-medium text-ink-muted">
                  <th className="py-2.5 pr-4">Detail</th>
                  <th className="py-2.5 px-3 text-ink font-semibold">{compared[0].finalHostname}</th>
                  <th className="py-2.5 pl-3 text-ink font-semibold">{compared[1].finalHostname}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule tabular-nums">
                <tr>
                  <td className="py-3 pr-4 text-ink-muted">Safety score</td>
                  <td className={`py-3 px-3 font-medium ${riskTextClass(compared[0].overallRiskLevel)}`}>
                    {compared[0].overallRiskScore}/100 ({shortRiskLabel(compared[0].overallRiskLevel)})
                  </td>
                  <td className={`py-3 pl-3 font-medium ${riskTextClass(compared[1].overallRiskLevel)}`}>
                    {compared[1].overallRiskScore}/100 ({shortRiskLabel(compared[1].overallRiskLevel)})
                  </td>
                </tr>
                <tr>
                  <td className="py-3 pr-4 text-ink-muted">Stops followed</td>
                  <td className="py-3 px-3 text-ink">{compared[0].totalHops}</td>
                  <td className="py-3 pl-3 text-ink">{compared[1].totalHops}</td>
                </tr>
                <tr>
                  <td className="py-3 pr-4 text-ink-muted">Hidden links</td>
                  <td className="py-3 px-3 text-ink">{compared[0].hiddenLinks}</td>
                  <td className="py-3 pl-3 text-ink">{compared[1].hiddenLinks}</td>
                </tr>
                <tr>
                  <td className="py-3 pr-4 text-ink-muted">Downloads found</td>
                  <td className="py-3 px-3 text-ink">{compared[0].result.summary.downloadCount}</td>
                  <td className="py-3 pl-3 text-ink">{compared[1].result.summary.downloadCount}</td>
                </tr>
                <tr>
                  <td className="py-3 pr-4 text-ink-muted">Outside websites</td>
                  <td className="py-3 px-3 text-ink">{compared[0].result.summary.externalDomains}</td>
                  <td className="py-3 pl-3 text-ink">{compared[1].result.summary.externalDomains}</td>
                </tr>
                <tr>
                  <td className="py-3 pr-4 text-ink-muted">Tracking links</td>
                  <td className="py-3 px-3 text-ink">{compared[0].result.summary.trackingParamLinks}</td>
                  <td className="py-3 pl-3 text-ink">{compared[1].result.summary.trackingParamLinks}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
