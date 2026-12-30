import crypto from 'node:crypto';
import { inspectUrl } from './inspector.ts';
import { isKnownAdHost } from './adDetector.ts';
import { detectDownloadInfo, isShortenerHost, looksLikeDownloadLabel } from './risk.ts';
import { normalizeInputUrl, SafetyError, validateTargetUrl, safeFetchHop } from './safety.ts';
import type { InspectOptions } from '../src/types/inspector.ts';

export type NodeSecurityStatus = 'safe-indicators' | 'caution' | 'danger' | 'unknown' | 'blocked';
export type NodeInspectionStatus = 'inspected' | 'uninspected' | 'blocked' | 'error';

export interface GraphNode {
  id: string;
  depth: number;
  url: string;
  domain: string;
  parentUrl: string | null;
  discoveryMethod: string;
  redirectType: string;
  pageTitle: string;
  discoveredLinkCount: number;
  adIndicators: number;
  downloadIndicators: number;
  securityStatus: NodeSecurityStatus;
  inspectionStatus: NodeInspectionStatus;
  riskScore: number;
  summaryNote: string;
}

export interface GraphEdge {
  fromId: string;
  toId: string;
  label: string;
  kind: 'redirect' | 'discovered-link' | 'ad-redirect' | 'download';
}

export interface DiscoveryLimits {
  maxDepth: number;
  maxNodes: number;
  maxBranchesPerNode: number;
  maxUniqueDomains: number;
}

export interface DiscoveryGraphResult {
  rootUrl: string;
  limitsApplied: DiscoveryLimits;
  nodes: GraphNode[];
  edges: GraphEdge[];
  stoppedReason: string | null;
  durationMs: number;
}

function clamp(n: unknown, min: number, max: number, fallback: number): number {
  const num = typeof n === 'number' && Number.isFinite(n) ? Math.floor(n) : fallback;
  return Math.max(min, Math.min(max, num));
}

function makeNodeId(url: string): string {
  return crypto.createHash('sha1').update(url).digest('hex').slice(0, 10);
}

function mapLevelToStatus(level: 'low' | 'caution' | 'high', blockedCount: number): NodeSecurityStatus {
  if (blockedCount > 0 && level === 'high') return 'danger';
  if (level === 'high') return 'danger';
  if (level === 'caution') return 'caution';
  return 'safe-indicators';
}

export async function discoverRecursiveGraph(
  rawRootUrl: string,
  requestedLimits: Partial<DiscoveryLimits>,
  options: InspectOptions
): Promise<DiscoveryGraphResult> {
  const startedAt = Date.now();
  const MAX_TIME_MS = 20_000;

  // Enforce strict server-side ceilings — never perform unlimited crawling
  const limits: DiscoveryLimits = {
    maxDepth: clamp(requestedLimits.maxDepth, 1, 3, 2),
    maxNodes: clamp(requestedLimits.maxNodes, 2, 16, 8),
    maxBranchesPerNode: clamp(requestedLimits.maxBranchesPerNode, 1, 4, 3),
    maxUniqueDomains: clamp(requestedLimits.maxUniqueDomains, 2, 10, 6),
  };

  const normalizedRoot = normalizeInputUrl(rawRootUrl);
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const visitedUrls = new Set<string>();
  const uniqueDomains = new Set<string>();
  let stoppedReason: string | null = null;

  interface QueueEntry {
    url: string;
    depth: number;
    parentId: string | null;
    parentUrl: string | null;
    discoveryMethod: string;
    edgeKind: GraphEdge['kind'];
  }

  const queue: QueueEntry[] = [
    {
      url: normalizedRoot.toString(),
      depth: 0,
      parentId: null,
      parentUrl: null,
      discoveryMethod: 'Starting link',
      edgeKind: 'redirect',
    },
  ];

  while (queue.length > 0) {
    if (nodes.length >= limits.maxNodes) {
      stoppedReason = `Stopped safely after reaching the node limit (${limits.maxNodes}).`;
      break;
    }
    if (Date.now() - startedAt > MAX_TIME_MS) {
      stoppedReason = 'Stopped safely after reaching the 20-second discovery time limit.';
      break;
    }

    const current = queue.shift()!;
    if (visitedUrls.has(current.url)) continue;
    visitedUrls.add(current.url);

    let host = '';
    try {
      host = new URL(current.url).hostname.toLowerCase();
    } catch {
      continue;
    }

    if (!uniqueDomains.has(host) && uniqueDomains.size >= limits.maxUniqueDomains) {
      const blockedId = makeNodeId(current.url);
      nodes.push({
        id: blockedId,
        depth: current.depth,
        url: current.url,
        domain: host,
        parentUrl: current.parentUrl,
        discoveryMethod: current.discoveryMethod,
        redirectType: 'Not followed',
        pageTitle: host,
        discoveredLinkCount: 0,
        adIndicators: isKnownAdHost(host) ? 1 : 0,
        downloadIndicators: detectDownloadInfo(current.url).isDownload ? 1 : 0,
        securityStatus: 'unknown',
        inspectionStatus: 'uninspected',
        riskScore: 0,
        summaryNote: `Skipped because the domain limit (${limits.maxUniqueDomains}) was reached.`,
      });
      if (current.parentId) {
        edges.push({ fromId: current.parentId, toId: blockedId, label: 'Limit reached', kind: current.edgeKind });
      }
      stoppedReason = `Stopped expanding additional websites at the domain limit (${limits.maxUniqueDomains}).`;
      continue;
    }

    uniqueDomains.add(host);
    const nodeId = makeNodeId(current.url);

    // Avoid following deeper than configured maxDepth — list as uninspected leaf
    if (current.depth > limits.maxDepth) {
      nodes.push({
        id: nodeId,
        depth: current.depth,
        url: current.url,
        domain: host,
        parentUrl: current.parentUrl,
        discoveryMethod: current.discoveryMethod,
        redirectType: 'Not inspected yet',
        pageTitle: host,
        discoveredLinkCount: 0,
        adIndicators: isKnownAdHost(host) ? 1 : 0,
        downloadIndicators: detectDownloadInfo(current.url).isDownload ? 1 : 0,
        securityStatus: 'unknown',
        inspectionStatus: 'uninspected',
        riskScore: 0,
        summaryNote: `Available for manual inspection (beyond depth limit ${limits.maxDepth}).`,
      });
      if (current.parentId) {
        edges.push({ fromId: current.parentId, toId: nodeId, label: current.discoveryMethod, kind: current.edgeKind });
      }
      continue;
    }

    try {
      const scan = await inspectUrl(current.url, {
        ...options,
        // Keep recursive scans snappy
        verifyDownloads: current.depth === 0 ? options.verifyDownloads : false,
      });

      const nodeTitle = scan.pageTitle || scan.finalHostname;
      const adCount = (scan.adWarnings ?? []).filter((w) => w.kind === 'ad-redirect' || w.kind === 'fake-download' || w.kind === 'popup-trigger').length;

      nodes.push({
        id: nodeId,
        depth: current.depth,
        url: scan.finalUrl,
        domain: scan.finalHostname,
        parentUrl: current.parentUrl,
        discoveryMethod: current.discoveryMethod,
        redirectType: scan.summary.redirectCount > 0 ? `${scan.summary.redirectCount} redirect${scan.summary.redirectCount === 1 ? '' : 's'}` : 'Direct page',
        pageTitle: nodeTitle,
        discoveredLinkCount: scan.summary.totalLinks,
        adIndicators: adCount,
        downloadIndicators: scan.summary.downloadCount,
        securityStatus: mapLevelToStatus(scan.overallRiskLevel, scan.summary.blockedCount),
        inspectionStatus: 'inspected',
        riskScore: scan.overallRiskScore,
        summaryNote: scan.overallRiskReasons[0] ?? 'Inspected safely.',
      });

      if (current.parentId) {
        edges.push({
          fromId: current.parentId,
          toId: nodeId,
          label: scan.summary.redirectCount > 0 ? `${scan.summary.redirectCount} redirect(s)` : current.discoveryMethod,
          kind: current.edgeKind,
        });
      }

      // Queue top external / suspicious / download / redirect-hint branches within limits
      if (current.depth < limits.maxDepth) {
        const candidates = scan.links
          .filter((l) => l.isSafeOpenable && l.isExternal && !visitedUrls.has(l.url))
          .sort((a, b) => {
            if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
            if (a.category === 'download' && b.category !== 'download') return -1;
            if (a.category === 'redirect-hint' && b.category !== 'redirect-hint') return -1;
            return 0;
          })
          .slice(0, limits.maxBranchesPerNode);

        for (const cand of candidates) {
          const isAd = isKnownAdHost(cand.hostname);
          const isDl = cand.category === 'download';
          queue.push({
            url: cand.url,
            depth: current.depth + 1,
            parentId: nodeId,
            parentUrl: scan.finalUrl,
            discoveryMethod: cand.discoveryLocation,
            edgeKind: isAd ? 'ad-redirect' : isDl ? 'download' : 'discovered-link',
          });
        }
      }
    } catch (err) {
      const isBlocked = err instanceof SafetyError && err.code === 'BLOCKED_ADDRESS';
      nodes.push({
        id: nodeId,
        depth: current.depth,
        url: current.url,
        domain: host,
        parentUrl: current.parentUrl,
        discoveryMethod: current.discoveryMethod,
        redirectType: isBlocked ? 'Blocked' : 'Unreachable',
        pageTitle: host,
        discoveredLinkCount: 0,
        adIndicators: 0,
        downloadIndicators: 0,
        securityStatus: isBlocked ? 'blocked' : 'unknown',
        inspectionStatus: isBlocked ? 'blocked' : 'error',
        riskScore: 0,
        summaryNote: err instanceof Error ? err.message : 'Could not inspect this destination.',
      });
      if (current.parentId) {
        edges.push({
          fromId: current.parentId,
          toId: nodeId,
          label: isBlocked ? 'Blocked' : 'Unreachable',
          kind: current.edgeKind,
        });
      }
    }
  }

  return {
    rootUrl: normalizedRoot.toString(),
    limitsApplied: limits,
    nodes,
    edges,
    stoppedReason,
    durationMs: Date.now() - startedAt,
  };
}

export interface SimulatedEvent {
  step: number;
  eventType:
    | 'navigation'
    | 'redirect'
    | 'new-tab'
    | 'download-prompt'
    | 'external-switch'
    | 'popup-risk'
    | 'blocked'
    | 'warning';
  kind: 'observed' | 'predicted';
  title: string;
  detail: string;
  url?: string;
}

export interface SimulationResult {
  buttonLabel: string;
  targetUrl: string;
  finalUrl: string | null;
  verdict: 'safe-indicators' | 'caution' | 'danger' | 'unknown' | 'blocked';
  summary: string;
  events: SimulatedEvent[];
  limitationsNote: string;
}

export async function simulateButtonClick(input: {
  buttonLabel: string;
  targetUrl: string;
  sourceDomain?: string;
  targetAttr?: string;
  hasOnclickPopup?: boolean;
}): Promise<SimulationResult> {
  const events: SimulatedEvent[] = [];
  let step = 1;
  let targetObj: URL;

  try {
    targetObj = normalizeInputUrl(input.targetUrl);
  } catch (err) {
    return {
      buttonLabel: input.buttonLabel,
      targetUrl: input.targetUrl,
      finalUrl: null,
      verdict: 'blocked',
      summary: 'This button points to an invalid or unsafe non-web address and was not followed.',
      events: [
        {
          step: 1,
          eventType: 'blocked',
          kind: 'observed',
          title: 'Unsafe destination blocked',
          detail: err instanceof Error ? err.message : 'Non-web or invalid link blocked.',
          url: input.targetUrl,
        },
      ],
      limitationsNote: 'Static safe simulation: no browser actions, scripts, or downloads were executed.',
    };
  }

  const labelLooksDownload = looksLikeDownloadLabel(input.buttonLabel);
  const startHost = targetObj.hostname.toLowerCase();

  if (input.targetAttr === '_blank') {
    events.push({
      step: step++,
      eventType: 'new-tab',
      kind: 'predicted',
      title: 'Opens a new browser tab',
      detail: 'This element is marked to open its destination in a separate tab.',
    });
  }

  if (input.hasOnclickPopup) {
    events.push({
      step: step++,
      eventType: 'popup-risk',
      kind: 'predicted',
      title: 'May trigger a pop-up or extra script action',
      detail: 'Clicking code on this page includes window.open or script navigation patterns.',
    });
  }

  const normalizedSourceDomain = input.sourceDomain?.toLowerCase().replace(/^www\./, '');
  if (normalizedSourceDomain && startHost !== normalizedSourceDomain && !startHost.endsWith('.' + normalizedSourceDomain)) {
    events.push({
      step: step++,
      eventType: 'external-switch',
      kind: 'observed',
      title: `Leaves ${input.sourceDomain} for ${startHost}`,
      detail: 'Clicking this button immediately sends you to a different website.',
      url: targetObj.toString(),
    });
  }

  if (isKnownAdHost(startHost) || isShortenerHost(startHost)) {
    events.push({
      step: step++,
      eventType: 'warning',
      kind: 'predicted',
      title: isKnownAdHost(startHost)
        ? `Routes through advertising site (${startHost})`
        : `Routes through link shortener (${startHost})`,
      detail: 'This intermediate site may show ads or wait screens before forwarding you.',
      url: targetObj.toString(),
    });
  }

  // Safely trace up to 6 HTTP redirects without executing scripts or downloading files
  let current = targetObj;
  let finalUrl: string | null = current.toString();
  let blocked = false;
  const visited = new Set<string>();

  for (let i = 0; i < 6; i++) {
    const key = current.toString();
    if (visited.has(key)) {
      events.push({
        step: step++,
        eventType: 'warning',
        kind: 'observed',
        title: 'Redirect loop detected',
        detail: `Website tried to bounce back to ${current.hostname}. Stopped safely.`,
        url: key,
      });
      break;
    }
    visited.add(key);

    try {
      const validated = await validateTargetUrl(current);
      const res = await safeFetchHop(validated, 4000);
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers['location']) {
        const nextUrl = new URL(res.headers['location'], current);
        events.push({
          step: step++,
          eventType: 'redirect',
          kind: 'observed',
          title: `Redirected from ${current.hostname} to ${nextUrl.hostname}`,
          detail: `Server returned an automatic forward (status ${res.statusCode}).`,
          url: nextUrl.toString(),
        });
        current = nextUrl;
        finalUrl = nextUrl.toString();
        continue;
      }

      const contentType = (res.contentType || '').toLowerCase();
      const disp = (res.headers['content-disposition'] || '').toLowerCase();
      const isDirectFile = disp.includes('attachment') || (!contentType.includes('text/html') && contentType !== '' && !contentType.includes('text/plain'));
      const dlInfo = detectDownloadInfo(current.toString());

      if (isDirectFile) {
        events.push({
          step: step++,
          eventType: 'download-prompt',
          kind: 'observed',
          title: `Download starts (${dlInfo.extension || contentType.split(';')[0]})`,
          detail: 'Server headers indicate clicking this link would start a file download (not downloaded here).',
          url: key,
        });
      } else {
        events.push({
          step: step++,
          eventType: 'navigation',
          kind: 'observed',
          title: `Lands on webpage at ${current.hostname}`,
          detail:
            labelLooksDownload && !dlInfo.isDownload
              ? 'Note: The button label suggests a file download, but this address opens another webpage first.'
              : `Server responded with status ${res.statusCode}.`,
          url: key,
        });
      }
      finalUrl = key;
      break;
    } catch (err) {
      if (err instanceof SafetyError && err.code === 'BLOCKED_ADDRESS') {
        blocked = true;
        events.push({
          step: step++,
          eventType: 'blocked',
          kind: 'observed',
          title: 'Destination blocked for safety',
          detail: err.message,
          url: key,
        });
      } else {
        events.push({
          step: step++,
          eventType: 'warning',
          kind: 'observed',
          title: 'Could not reach destination',
          detail: err instanceof Error ? err.message : 'Network error.',
          url: key,
        });
      }
      break;
    }
  }

  const hasDanger = events.some((e) => e.eventType === 'popup-risk' || (labelLooksDownload && isKnownAdHost(startHost)));
  const hasCaution = events.some((e) => e.eventType === 'warning' || e.eventType === 'external-switch' || e.eventType === 'redirect');

  const verdict: SimulationResult['verdict'] = blocked
    ? 'blocked'
    : hasDanger
      ? 'danger'
      : hasCaution
        ? 'caution'
        : 'safe-indicators';

  return {
    buttonLabel: input.buttonLabel || 'Selected link',
    targetUrl: targetObj.toString(),
    finalUrl,
    verdict,
    summary: blocked
      ? 'Simulation stopped because a destination was restricted or unsafe.'
      : hasDanger
        ? 'This button shows ad, pop-up, or misleading download patterns.'
        : hasCaution
          ? 'This button forwards you or leaves the current website—review the steps below.'
          : 'This button navigated directly with no immediate red flags observed.',
    events,
    limitationsNote:
      'Observed steps were verified via safe HTTP requests. Predicted steps are inferred from attributes and static page code—no remote JavaScript was executed, no forms were submitted, and no CAPTCHAs or logins were bypassed.',
  };
}
