import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Search,
} from 'lucide-react';
import { Fragment, useMemo, useState } from 'react';
import {
  formatCategoryLabel,
  isSafeHttpUrl,
  plainDetectionLabel,
  plainRiskSummary,
  riskTextClass,
  shortRiskLabel,
  truncateMiddle,
  verificationLabel,
} from '../lib/format';
import type { DiscoveredLink, LinkCategory, RiskLevel } from '../types/inspector';

interface LinksTableProps {
  links: DiscoveredLink[];
  onCopy: (text: string, label?: string) => void;
  onInspectNext: (url: string) => void;
}

type CategoryFilter = 'all' | 'tracking' | 'duplicates' | LinkCategory;
type RiskFilter = 'all' | RiskLevel;
type SortKey = 'risk-desc' | 'hidden-first' | 'domain-asc';

const FILTER_TABS: { key: CategoryFilter; label: string }[] = [
  { key: 'all', label: 'All' },
  { key: 'hidden', label: 'Hidden' },
  { key: 'redirect-hint', label: 'Possible redirects' },
  { key: 'download', label: 'Downloads' },
  { key: 'iframe', label: 'Embedded' },
  { key: 'script', label: 'Script links' },
  { key: 'form', label: 'Forms' },
  { key: 'external', label: 'Outside sites' },
  { key: 'internal', label: 'Same site' },
  { key: 'tracking', label: 'Tracking params' },
  { key: 'duplicates', label: 'Duplicates' },
];

export function LinksTable({ links, onCopy, onInspectNext }: LinksTableProps) {
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all');
  const [sortBy, setSortBy] = useState<SortKey>('risk-desc');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const counts = useMemo(() => {
    const map: Record<CategoryFilter, number> = {
      all: links.length,
      hidden: 0,
      'redirect-hint': 0,
      iframe: 0,
      script: 0,
      form: 0,
      download: 0,
      external: 0,
      internal: 0,
      tracking: 0,
      duplicates: 0,
    };
    for (const l of links) {
      map[l.category] += 1;
      if (l.isHidden && l.category !== 'hidden') map.hidden += 1;
      if (l.trackingParams.length > 0) map.tracking += 1;
      if (l.isDuplicate) map.duplicates += 1;
    }
    return map;
  }, [links]);

  const filteredLinks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();

    const list = links.filter((link) => {
      if (categoryFilter === 'hidden') {
        if (!link.isHidden && link.category !== 'hidden') return false;
      } else if (categoryFilter === 'tracking') {
        if (link.trackingParams.length === 0) return false;
      } else if (categoryFilter === 'duplicates') {
        if (!link.isDuplicate) return false;
      } else if (categoryFilter !== 'all' && link.category !== categoryFilter) {
        return false;
      }

      if (riskFilter !== 'all' && link.riskLevel !== riskFilter) return false;

      if (q) {
        const matchUrl = link.url.toLowerCase().includes(q);
        const matchHost = link.hostname.toLowerCase().includes(q);
        const matchLabel = link.label.toLowerCase().includes(q);
        const matchLoc = link.discoveryLocation.toLowerCase().includes(q);
        const matchReason = link.riskReasons.some(
          (r) => plainRiskSummary(r).toLowerCase().includes(q) || r.toLowerCase().includes(q)
        );
        if (!matchUrl && !matchHost && !matchLabel && !matchLoc && !matchReason) {
          return false;
        }
      }

      return true;
    });

    const sorted = [...list];
    sorted.sort((a, b) => {
      if (sortBy === 'hidden-first') {
        if (a.isHidden !== b.isHidden) return a.isHidden ? -1 : 1;
        return b.riskScore - a.riskScore;
      }
      if (sortBy === 'domain-asc') {
        const cmp = a.hostname.localeCompare(b.hostname);
        return cmp !== 0 ? cmp : b.riskScore - a.riskScore;
      }
      if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
      if (a.isHidden !== b.isHidden) return a.isHidden ? -1 : 1;
      return a.hostname.localeCompare(b.hostname);
    });

    return sorted;
  }, [links, categoryFilter, riskFilter, searchQuery, sortBy]);

  const handleCopyLink = (link: DiscoveredLink) => {
    onCopy(link.url, 'Copied URL');
    setCopiedId(link.id);
    window.setTimeout(() => {
      setCopiedId((prev) => (prev === link.id ? null : prev));
    }, 1500);
  };

  const handleCopyAll = () => {
    const urls = Array.from(new Set(filteredLinks.map((l) => l.url)));
    if (urls.length === 0) return;
    onCopy(urls.join('\n'), `Copied ${urls.length} link${urls.length === 1 ? '' : 's'}`);
  };

  return (
    <section aria-labelledby="hidden-links-heading" className="surface-elevated rounded-xl p-6 sm:p-8">
      <div className="space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 id="hidden-links-heading" className="text-xl font-semibold text-ink">
              Hidden Links Explorer
            </h2>
            <p className="mt-1 text-sm text-ink-secondary max-w-[60ch]">
              {links.length === 0
                ? 'No links were extracted from this destination.'
                : `Showing ${filteredLinks.length} of ${links.length} discovered links. Click any row to inspect parameters and risk reasons.`}
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0 no-print">
            {filteredLinks.length > 0 && (
              <button
                type="button"
                onClick={handleCopyAll}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-ink bg-canvas hover:bg-surface-hover rounded-md transition-colors duration-150 cursor-pointer whitespace-nowrap"
              >
                <Copy className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
                Copy all links
              </button>
            )}
            {(categoryFilter !== 'all' || riskFilter !== 'all' || searchQuery.trim()) && (
              <button
                type="button"
                onClick={() => {
                  setCategoryFilter('all');
                  setRiskFilter('all');
                  setSearchQuery('');
                }}
                className="text-xs font-medium text-accent hover:text-accent-hover cursor-pointer whitespace-nowrap"
              >
                Reset filters
              </button>
            )}
          </div>
        </div>

        {links.length > 0 && (
          <>
            <div
              role="tablist"
              aria-label="Filter discovered links"
              className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-rule"
            >
              {FILTER_TABS.map((tab) => {
                const count = counts[tab.key];
                const isActive = categoryFilter === tab.key;
                if (tab.key !== 'all' && count === 0 && !isActive) return null;
                return (
                  <button
                    key={tab.key}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => setCategoryFilter(tab.key)}
                    className={`relative pb-3 text-sm font-medium transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer tabular-nums ${
                      isActive ? 'text-ink' : 'text-ink-muted hover:text-ink-secondary'
                    }`}
                  >
                    {tab.label}
                    <span className="ml-1.5 text-xs font-normal text-ink-muted">{count}</span>
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="absolute inset-x-0 bottom-[-1px] h-[2px] bg-accent"
                      />
                    )}
                  </button>
                );
              })}
            </div>

            <div className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1 min-w-0">
                <Search
                  className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-ink-muted pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search link name, domain, full URL, or location…"
                  aria-label="Search discovered links"
                  className="w-full pl-10 pr-4 py-2 text-sm bg-canvas rounded-md text-ink placeholder:text-ink-muted border border-transparent focus:border-accent focus:outline-none transition-colors duration-150"
                />
              </div>

              <div className="flex items-center gap-2.5 shrink-0">
                <select
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value as RiskFilter)}
                  aria-label="Filter by risk status"
                  className="px-3 py-2 text-sm bg-canvas rounded-md text-ink border border-transparent focus:border-accent focus:outline-none cursor-pointer"
                >
                  <option value="all">All risk levels</option>
                  <option value="high">Potentially dangerous</option>
                  <option value="caution">Be careful</option>
                  <option value="low">No obvious issues</option>
                </select>

                <select
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as SortKey)}
                  aria-label="Sort links"
                  className="px-3 py-2 text-sm bg-canvas rounded-md text-ink border border-transparent focus:border-accent focus:outline-none cursor-pointer"
                >
                  <option value="risk-desc">Riskiest first</option>
                  <option value="hidden-first">Hidden first</option>
                  <option value="domain-asc">Website A–Z</option>
                </select>
              </div>
            </div>
          </>
        )}
      </div>

      {links.length === 0 ? (
        <div className="mt-6 pt-6 border-t border-rule max-w-[58ch]">
          <p className="text-base font-medium text-ink">No links found on this destination</p>
          <p className="mt-1.5 text-sm text-ink-secondary leading-relaxed">
            This destination did not return readable HTML links. Links generated only after clicking inside a browser or behind a login cannot be observed safely.
          </p>
        </div>
      ) : filteredLinks.length === 0 ? (
        <div className="mt-6 pt-8 pb-4 border-t border-rule text-center">
          <p className="text-base font-medium text-ink">No links match those filters</p>
          <button
            type="button"
            onClick={() => {
              setCategoryFilter('all');
              setRiskFilter('all');
              setSearchQuery('');
            }}
            className="mt-3 px-4 py-2 text-sm font-medium text-surface bg-accent rounded-md hover:bg-accent-hover transition-colors duration-150 cursor-pointer"
          >
            Show all {links.length} links
          </button>
        </div>
      ) : (
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-rule text-xs font-medium text-ink-muted">
                <th className="py-3 pr-3">Link name &amp; Full URL</th>
                <th className="py-3 px-3 whitespace-nowrap">Destination domain</th>
                <th className="py-3 px-3 whitespace-nowrap">Link type</th>
                <th className="py-3 px-3 whitespace-nowrap">Discovery location</th>
                <th className="py-3 px-3 whitespace-nowrap text-right">Risk status</th>
                <th className="py-3 pl-3 whitespace-nowrap text-right no-print">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              {filteredLinks.map((link) => {
                const isExpanded = expandedId === link.id;
                const openable = link.isSafeOpenable && isSafeHttpUrl(link.url);

                return (
                  <Fragment key={link.id}>
                    <tr
                      className={`group transition-colors duration-150 ${
                        isExpanded ? 'bg-canvas' : 'hover:bg-canvas/70'
                      }`}
                    >
                      <td className="py-4 pr-3 max-w-[300px]">
                        <button
                          type="button"
                          onClick={() => setExpandedId(isExpanded ? null : link.id)}
                          className="w-full text-left cursor-pointer rounded"
                        >
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="text-sm font-medium text-ink truncate" title={link.label}>
                              {link.label}
                            </span>
                            {isExpanded ? (
                              <ChevronUp className="h-3.5 w-3.5 text-ink-muted shrink-0" aria-hidden="true" />
                            ) : (
                              <ChevronDown
                                className="h-3.5 w-3.5 text-ink-muted opacity-0 group-hover:opacity-100 transition-opacity duration-150 shrink-0"
                                aria-hidden="true"
                              />
                            )}
                          </div>
                          <p className="mt-0.5 text-xs font-mono text-ink-muted truncate" title={link.url}>
                            {truncateMiddle(link.url, 48)}
                          </p>
                          {(link.isHidden || link.isDuplicate || link.trackingParams.length > 0 || link.isMisleadingLabel) && (
                            <div className="mt-1 flex flex-wrap items-center gap-x-2 text-[11px] text-ink-muted">
                              {link.isHidden && <span className="text-risk-caution font-medium">Hidden</span>}
                              {link.isMisleadingLabel && (
                                <span className="text-risk-high font-medium">Misleading text</span>
                              )}
                              {link.trackingParams.length > 0 && (
                                <span>{link.trackingParams.length} tracking param{link.trackingParams.length === 1 ? '' : 's'}</span>
                              )}
                              {link.isDuplicate && <span>Appears {link.occurrenceCount}×</span>}
                            </div>
                          )}
                        </button>
                      </td>

                      <td className="py-4 px-3 text-xs font-mono text-ink-secondary whitespace-nowrap align-top">
                        {link.hostname}
                      </td>

                      <td className="py-4 px-3 text-xs text-ink-secondary whitespace-nowrap align-top">
                        <div>{formatCategoryLabel(link.category)}</div>
                        <div className="mt-0.5 text-[11px] text-ink-muted">
                          {verificationLabel(link.verificationStatus)}
                        </div>
                      </td>

                      <td className="py-4 px-3 text-xs text-ink-secondary whitespace-nowrap align-top">
                        {link.discoveryLocation}
                      </td>

                      <td className="py-4 px-3 whitespace-nowrap text-right align-top">
                        <div className={`text-xs font-semibold ${riskTextClass(link.riskLevel)}`}>
                          {shortRiskLabel(link.riskLevel)}
                        </div>
                        <div className="mt-0.5 text-[11px] font-mono text-ink-muted tabular-nums">
                          {link.riskScore}/100
                        </div>
                      </td>

                      <td className="py-4 pl-3 whitespace-nowrap text-right align-top no-print">
                        <div className="inline-flex items-center justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => handleCopyLink(link)}
                            title="Copy URL"
                            className="inline-flex items-center gap-1 px-2 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink hover:bg-surface-muted rounded-md transition-colors duration-150 cursor-pointer"
                          >
                            {copiedId === link.id ? (
                              <>
                                <Check className="h-3.5 w-3.5 text-risk-low" aria-hidden="true" />
                                Copied
                              </>
                            ) : (
                              <>
                                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                Copy
                              </>
                            )}
                          </button>

                          {openable && (
                            <>
                              <button
                                type="button"
                                onClick={() => onInspectNext(link.url)}
                                className="px-2 py-1.5 text-xs font-medium text-accent hover:bg-accent-soft rounded-md transition-colors duration-150 cursor-pointer"
                              >
                                Analyze
                              </button>
                              <a
                                href={link.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                referrerPolicy="no-referrer"
                                aria-label={`Open ${link.hostname} in a new tab`}
                                className="p-1.5 text-ink-muted hover:text-ink hover:bg-surface-muted rounded-md transition-colors duration-150"
                              >
                                <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                              </a>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="bg-canvas">
                        <td colSpan={6} className="px-4 py-5">
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-sm">
                            <div className="space-y-3 min-w-0">
                              <div>
                                <h3 className="text-xs font-semibold text-ink-muted">Full URL</h3>
                                <p className="mt-1 text-xs font-mono text-ink break-all leading-relaxed">
                                  {link.url}
                                </p>
                              </div>
                              <p className="text-xs text-ink-secondary">
                                <span className="font-medium text-ink">How it was spotted: </span>
                                {link.detectionMethods.map(plainDetectionLabel).join(', ')}.
                              </p>
                              {link.queryParams.length > 0 && (
                                <div>
                                  <h3 className="text-xs font-semibold text-ink-muted">
                                    URL parameters ({link.queryParams.length})
                                  </h3>
                                  <dl className="mt-1.5 space-y-1 text-xs">
                                    {link.queryParams.map((p, idx) => (
                                      <div key={`${p.key}-${idx}`} className="flex flex-wrap gap-x-2">
                                        <dt className={`font-mono font-medium ${p.isTracking ? 'text-risk-caution' : 'text-ink'}`}>
                                          {p.key}
                                          {p.isTracking ? ' (tracking)' : ''}
                                        </dt>
                                        <dd className="font-mono text-ink-muted break-all">{p.value}</dd>
                                      </div>
                                    ))}
                                  </dl>
                                </div>
                              )}
                            </div>

                            <div className="space-y-2">
                              <h3 className="text-xs font-semibold text-ink-muted">
                                Risk assessment ({link.riskScore}/100)
                              </h3>
                              <ul className="space-y-1.5 text-sm text-ink-secondary list-disc list-inside leading-relaxed">
                                {link.riskReasons.map((reason, i) => (
                                  <li key={i}>{plainRiskSummary(reason)}</li>
                                ))}
                              </ul>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
