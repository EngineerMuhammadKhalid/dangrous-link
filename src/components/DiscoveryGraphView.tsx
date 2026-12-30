import { AlertTriangle, CornerDownRight, GitBranch, Loader2 } from 'lucide-react';
import { useState } from 'react';
import { apiUrl, getApiErrorMessage } from '../lib/api';
import { formatLatency, truncateMiddle } from '../lib/format';
import type {
  DiscoveryGraphResult,
  DiscoveryLimits,
  GraphNode,
  InspectOptions,
  NodeSecurityStatus,
} from '../types/inspector';

interface DiscoveryGraphViewProps {
  initialUrl: string;
  options: InspectOptions;
  onInspectSingle: (url: string) => void;
}

function statusMeta(status: NodeSecurityStatus): { label: string; bg: string; text: string } {
  switch (status) {
    case 'safe-indicators':
      return { label: 'No known issues', bg: 'bg-risk-low-bg', text: 'text-risk-low' };
    case 'caution':
      return { label: 'Caution', bg: 'bg-risk-caution-bg', text: 'text-risk-caution' };
    case 'danger':
      return { label: 'Serious warning', bg: 'bg-risk-high-bg', text: 'text-risk-high' };
    case 'blocked':
      return { label: 'Blocked', bg: 'bg-risk-high-bg', text: 'text-risk-high' };
    default:
      return { label: 'Unknown / Not inspected', bg: 'bg-surface-muted', text: 'text-ink-muted' };
  }
}

export function DiscoveryGraphView({
  initialUrl,
  options,
  onInspectSingle,
}: DiscoveryGraphViewProps) {
  const [rootUrl, setRootUrl] = useState(initialUrl);
  const [limits, setLimits] = useState<DiscoveryLimits>({
    maxDepth: 2,
    maxNodes: 8,
    maxBranchesPerNode: 3,
    maxUniqueDomains: 6,
  });
  const [isRunning, setIsRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [graph, setGraph] = useState<DiscoveryGraphResult | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const runGraph = async (target: string, customLimits?: DiscoveryLimits) => {
    const trimmed = target.trim();
    if (!trimmed) {
      setError('Enter a starting link to discover connected destinations.');
      return;
    }
    setError(null);
    setIsRunning(true);
    setSelectedNodeId(null);

    try {
      const res = await fetch(apiUrl('/api/discover-graph'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: trimmed,
          ...(customLimits ?? limits),
          ...options,
        }),
      });
      const data = (await res.json()) as DiscoveryGraphResult | { error?: string };
      if (!res.ok || 'error' in data) {
        setError('error' in data && data.error ? data.error : 'Discovery failed.');
        return;
      }
      setGraph(data as DiscoveryGraphResult);
    } catch {
      setError(getApiErrorMessage('Could not reach the discovery service.'));
    } finally {
      setIsRunning(false);
    }
  };

  const selectedNode: GraphNode | null =
    graph?.nodes.find((n) => n.id === selectedNodeId) ?? null;

  const depthGroups = graph
    ? Array.from(new Set(graph.nodes.map((n) => n.depth))).sort((a, b) => a - b)
    : [];

  return (
    <div className="space-y-8">
      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold text-ink">
            Multi-Layer Link Discovery
          </h1>
          <p className="mt-1.5 text-sm text-ink-secondary max-w-[62ch] leading-relaxed">
            Explore destinations connected beyond the first page—strictly bounded by depth, node, domain, and time limits so it never crawls endlessly.
          </p>
        </div>

        <div className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={rootUrl}
            onChange={(e) => setRootUrl(e.target.value)}
            placeholder="https://example.com"
            aria-label="Starting URL for multi-layer discovery"
            className="flex-1 min-w-0 px-4 py-2.5 text-sm font-mono bg-canvas rounded-lg text-ink placeholder:text-ink-muted border border-transparent focus:border-accent focus:outline-none"
          />
          <button
            type="button"
            disabled={isRunning}
            onClick={() => void runGraph(rootUrl)}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-surface bg-accent hover:bg-accent-hover disabled:opacity-60 rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isRunning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                Exploring layers…
              </>
            ) : (
              <>
                <GitBranch className="h-4 w-4" aria-hidden="true" />
                Explore branches
              </>
            )}
          </button>
        </div>

        {/* Configurable safety limits */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-2 text-xs">
          <label className="space-y-1">
            <span className="text-ink-muted block">Max depth (1–3)</span>
            <select
              value={limits.maxDepth}
              onChange={(e) => setLimits({ ...limits, maxDepth: Number(e.target.value) })}
              className="w-full px-3 py-2 bg-canvas rounded-md text-ink text-sm"
            >
              <option value={1}>1 layer</option>
              <option value={2}>2 layers</option>
              <option value={3}>3 layers</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-ink-muted block">Max destinations</span>
            <select
              value={limits.maxNodes}
              onChange={(e) => setLimits({ ...limits, maxNodes: Number(e.target.value) })}
              className="w-full px-3 py-2 bg-canvas rounded-md text-ink text-sm"
            >
              <option value={5}>5 max</option>
              <option value={8}>8 max</option>
              <option value={12}>12 max</option>
              <option value={16}>16 max</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-ink-muted block">Branches per page</span>
            <select
              value={limits.maxBranchesPerNode}
              onChange={(e) => setLimits({ ...limits, maxBranchesPerNode: Number(e.target.value) })}
              className="w-full px-3 py-2 bg-canvas rounded-md text-ink text-sm"
            >
              <option value={2}>Up to 2</option>
              <option value={3}>Up to 3</option>
              <option value={4}>Up to 4</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-ink-muted block">Domain limit</span>
            <select
              value={limits.maxUniqueDomains}
              onChange={(e) => setLimits({ ...limits, maxUniqueDomains: Number(e.target.value) })}
              className="w-full px-3 py-2 bg-canvas rounded-md text-ink text-sm"
            >
              <option value={4}>4 websites</option>
              <option value={6}>6 websites</option>
              <option value={10}>10 websites</option>
            </select>
          </label>
        </div>

        {error && (
          <div role="alert" className="flex items-start gap-2.5 px-4 py-3 text-sm text-risk-high bg-risk-high-bg rounded-lg">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <p>{error}</p>
          </div>
        )}
      </section>

      {graph && (
        <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-6">
          <div className="flex flex-wrap items-baseline justify-between gap-2 pb-5 border-b border-rule">
            <div>
              <h2 className="text-lg font-semibold text-ink">Discovered Link Tree</h2>
              <p className="mt-1 text-xs text-ink-secondary tabular-nums">
                {graph.nodes.length} destinations discovered in {formatLatency(graph.durationMs)} · gray nodes are unknown or not inspected (never treated as safe).
              </p>
            </div>
            <div className="flex flex-wrap gap-3 text-xs text-ink-muted">
              <span className="text-risk-low">Green: No known issues</span>
              <span className="text-risk-caution">Yellow: Caution</span>
              <span className="text-risk-high">Red: Warning/Blocked</span>
              <span>Gray: Unknown</span>
            </div>
          </div>

          {graph.stoppedReason && (
            <p className="text-xs text-risk-caution bg-risk-caution-bg px-4 py-2.5 rounded-lg">
              {graph.stoppedReason}
            </p>
          )}

          {/* Layer-by-layer hierarchical view */}
          <div className="space-y-6">
            {depthGroups.map((depth) => {
              const layerNodes = graph.nodes.filter((n) => n.depth === depth);
              return (
                <div key={depth} className="space-y-3">
                  <h3 className="text-xs font-semibold text-ink-muted">
                    {depth === 0 ? 'Layer 0 · Starting destination' : `Layer ${depth} · Discovered branches`}
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {layerNodes.map((node) => {
                      const meta = statusMeta(node.securityStatus);
                      const isSelected = selectedNodeId === node.id;
                      return (
                        <button
                          key={node.id}
                          type="button"
                          onClick={() => setSelectedNodeId(isSelected ? null : node.id)}
                          className={`text-left rounded-xl p-4 transition-colors duration-150 cursor-pointer ${meta.bg} ${
                            isSelected ? 'ring-2 ring-accent' : ''
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className={`font-semibold ${meta.text}`}>{meta.label}</span>
                            <span className="text-ink-muted capitalize">{node.inspectionStatus}</span>
                          </div>
                          <div className="mt-1.5 flex items-center gap-1.5">
                            {depth > 0 && (
                              <CornerDownRight className="h-3.5 w-3.5 text-ink-muted shrink-0" aria-hidden="true" />
                            )}
                            <span className="text-sm font-semibold text-ink truncate">
                              {node.pageTitle || node.domain}
                            </span>
                          </div>
                          <p className="mt-0.5 text-xs font-mono text-ink-secondary truncate">
                            {node.domain}
                          </p>
                          <div className="mt-2 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-ink-secondary tabular-nums">
                            <span>{node.discoveredLinkCount} links</span>
                            <span>{node.adIndicators} ad signals</span>
                            <span>{node.downloadIndicators} downloads</span>
                            <span>{node.redirectType}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          {selectedNode && (
            <div className="pt-5 border-t border-rule rounded-xl bg-canvas p-5 space-y-3 text-sm">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <h3 className="text-base font-semibold text-ink">{selectedNode.pageTitle}</h3>
                  <p className="mt-0.5 text-xs font-mono text-ink-secondary break-all">
                    {selectedNode.url}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void runGraph(selectedNode.url, { ...limits, maxDepth: 1 })}
                    className="px-3 py-1.5 text-xs font-medium text-ink bg-surface hover:bg-surface-hover rounded-md cursor-pointer"
                  >
                    Inspect this branch
                  </button>
                  <button
                    type="button"
                    onClick={() => onInspectSingle(selectedNode.url)}
                    className="px-3 py-1.5 text-xs font-medium text-surface bg-accent hover:bg-accent-hover rounded-md cursor-pointer"
                  >
                    Open full report
                  </button>
                </div>
              </div>

              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <dt className="text-ink-muted">Parent URL</dt>
                  <dd className="font-mono text-ink break-all">
                    {selectedNode.parentUrl ? truncateMiddle(selectedNode.parentUrl, 64) : 'Starting URL'}
                  </dd>
                </div>
                <div>
                  <dt className="text-ink-muted">Discovery method</dt>
                  <dd className="text-ink">{selectedNode.discoveryMethod}</dd>
                </div>
                <div>
                  <dt className="text-ink-muted">Note</dt>
                  <dd className="text-ink">{selectedNode.summaryNote}</dd>
                </div>
                <div>
                  <dt className="text-ink-muted">Risk score</dt>
                  <dd className="font-mono text-ink tabular-nums">
                    {selectedNode.inspectionStatus === 'inspected'
                      ? `${selectedNode.riskScore}/100`
                      : 'Not inspected'}
                  </dd>
                </div>
              </dl>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
