export type RiskLevel = 'low' | 'caution' | 'high';

export type VerificationStatus = 'verified' | 'observed' | 'inferred' | 'blocked';

export type LinkCategory =
  | 'hidden'
  | 'redirect-hint'
  | 'iframe'
  | 'script'
  | 'form'
  | 'download'
  | 'external'
  | 'internal';

export type HopType = 'initial' | 'http-3xx' | 'meta-refresh' | 'final' | 'blocked';

export interface InspectOptions {
  includeScriptUrls: boolean;
  followMetaRefresh: boolean;
  verifyDownloads: boolean;
}

export interface ScanStage {
  stage: number;
  label: string;
  status: 'completed' | 'skipped' | 'warning' | 'blocked';
  detail: string;
}

export interface RedirectHop {
  index: number;
  url: string;
  hostname: string;
  statusCode: number;
  statusText: string;
  type: HopType;
  verificationStatus: VerificationStatus;
  locationTarget?: string;
  latencyMs: number;
  changedDomain: boolean;
  downgradedToHttp: boolean;
  contentType: string;
  headers: Record<string, string>;
  note?: string;
}

export interface DiscoveredLink {
  id: string;
  url: string;
  rawValue: string;
  hostname: string;
  label: string;
  category: LinkCategory;
  detectionMethods: string[];
  discoveryLocation: string;
  verificationStatus: VerificationStatus;
  isHidden: boolean;
  isExternal: boolean;
  isSafeOpenable: boolean;
  isDuplicate: boolean;
  occurrenceCount: number;
  isMisleadingLabel: boolean;
  hasIdnOrUnicode: boolean;
  trackingParams: string[];
  queryParams: { key: string; value: string; isTracking: boolean }[];
  riskScore: number;
  riskLevel: RiskLevel;
  riskReasons: string[];
}

export interface DownloadItem {
  id: string;
  url: string;
  fileName: string;
  extension: string;
  hostingDomain: string;
  label: string;
  mimeType: string | null;
  fileSizeBytes: number | null;
  destinationKind: 'direct-file' | 'download-page' | 'unverified' | 'blocked';
  verificationStatus: VerificationStatus;
  authRequired: boolean;
  statusCode: number | null;
  riskLevel: RiskLevel;
  riskScore: number;
  note: string;
}

export interface PageButtonInfo {
  text: string;
  kind: 'link-button' | 'form-button' | 'submit';
  targetUrl: string | null;
  isExternal: boolean;
  looksLikeDownload: boolean;
  isMisleading: boolean;
}

export interface PageMetadata {
  title: string;
  domain: string;
  description: string;
  faviconUrl: string | null;
  buttons: PageButtonInfo[];
  downloadLinkCount: number;
  externalLinkCount: number;
  iframeCount: number;
  totalLinkCount: number;
}

export interface BlockedOrBrokenItem {
  url: string;
  reason: string;
  statusCode?: number;
  kind: 'blocked' | 'broken';
}

export interface ScanSummary {
  totalHops: number;
  redirectCount: number;
  crossDomainHops: number;
  totalLinks: number;
  hiddenLinks: number;
  redirectHints: number;
  iframeCount: number;
  scriptLinkCount: number;
  formCount: number;
  downloadCount: number;
  verifiedDirectDownloads: number;
  externalDomains: number;
  duplicateLinks: number;
  trackingParamLinks: number;
  highRiskLinks: number;
  cautionRiskLinks: number;
  lowRiskLinks: number;
  brokenCount: number;
  blockedCount: number;
}

export interface ScanResult {
  id: string;
  inputUrl: string;
  normalizedStartUrl: string;
  finalUrl: string;
  finalHostname: string;
  pageTitle: string;
  finalContentType: string;
  scannedAt: string;
  totalDurationMs: number;
  overallRiskScore: number;
  overallRiskLevel: RiskLevel;
  overallRiskReasons: string[];
  options: InspectOptions;
  stages: ScanStage[];
  summary: ScanSummary;
  warnings: string[];
  pageMetadata: PageMetadata;
  hops: RedirectHop[];
  links: DiscoveredLink[];
  downloads: DownloadItem[];
  adWarnings?: PlainWarning[];
  reputation?: ThreatCheckResult;
  blockedRequests: BlockedOrBrokenItem[];
  brokenLinks: BlockedOrBrokenItem[];
  externalDomainsList: string[];
}

export type PlainSeverity = 'safe' | 'caution' | 'danger' | 'unknown';

export interface PlainWarning {
  id: string;
  kind:
    | 'fake-download'
    | 'ad-redirect'
    | 'invisible-link'
    | 'popup-trigger'
    | 'popunder-trigger'
    | 'suspicious-iframe'
    | 'deceptive-label'
    | 'notification-prompt'
    | 'auto-navigation'
    | 'external-unexpected';
  title: string;
  severity: PlainSeverity;
  targetUrl?: string;
  targetDomain?: string;
  visibleText?: string;
  what: string;
  why: string;
  impact: string;
  nextStep: string;
  technical: string;
  observed: boolean;
}

export type GuardVerdict =
  | 'SAFE_INDICATORS'
  | 'SUSPICIOUS'
  | 'MALICIOUS'
  | 'UNKNOWN'
  | 'BLOCKED';

export interface ArchiveEntryInfo {
  name: string;
  compressedSize: number;
  uncompressedSize: number;
  isDangerous: boolean;
}

export interface FileScanResult {
  fileName: string;
  declaredMimeType: string;
  detectedFormat: string;
  detectedExtension: string;
  extensionMismatch: boolean;
  sizeBytes: number;
  sha256: string;
  scannedAt: string;
  verdict: GuardVerdict;
  verdictHeadline: string;
  verdictExplanation: string;
  digitalSignatureNote: string;
  characteristics: {
    title: string;
    severity: PlainSeverity;
    what: string;
    why: string;
    nextStep: string;
  }[];
  archiveSummary?: {
    totalEntries: number;
    suspiciousEntries: number;
    isApkLike: boolean;
    hasZipBombRatio: boolean;
    sampleEntries: ArchiveEntryInfo[];
  };
  externalChecks: {
    provider: 'VirusTotal' | 'Google Safe Browsing' | 'ClamAV';
    status: 'not-configured' | 'consent-required' | 'clean' | 'flagged' | 'unknown' | 'error';
    summary: string;
    detections?: number;
    totalEngines?: number;
  }[];
}

export interface ThreatCheckResult {
  configured: {
    virusTotal: boolean;
    googleSafeBrowsing: boolean;
    clamAv: boolean;
  };
  verdict: GuardVerdict;
  summary: string;
  providers: {
    provider: 'VirusTotal' | 'Google Safe Browsing' | 'ClamAV';
    status: 'not-configured' | 'clean' | 'flagged' | 'unknown' | 'error';
    summary: string;
  }[];
}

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
  verdict: NodeSecurityStatus;
  summary: string;
  events: SimulatedEvent[];
  limitationsNote: string;
}

export interface ScanHistoryItem {
  id: string;
  inputUrl: string;
  finalUrl: string;
  finalHostname: string;
  pageTitle: string;
  scannedAt: string;
  overallRiskScore: number;
  overallRiskLevel: RiskLevel;
  totalHops: number;
  hiddenLinks: number;
  totalLinks: number;
  result: ScanResult;
}

export interface RiskRuleInfo {
  id: string;
  title: string;
  points: number;
  category: 'Exposure' | 'Redirect' | 'Domain' | 'Scheme' | 'Content';
  description: string;
}

export interface InspectApiError {
  error: string;
  code: 'INVALID_URL' | 'BLOCKED_ADDRESS' | 'TIMEOUT' | 'NETWORK_ERROR' | 'RATE_LIMIT' | 'INTERNAL_ERROR';
}

export type ReadingSize = 'standard' | 'large' | 'xlarge';

export interface UserSettings {
  theme: 'light' | 'dark' | 'system';
  readingSize: ReadingSize;
  includeScriptUrls: boolean;
  followMetaRefresh: boolean;
  verifyDownloads: boolean;
}

export interface DomainTrustResult {
  inputUrl: string;
  hostname: string;
  registrableDomain: string;
  checkedAt: string;
  trustLevel: 'good' | 'caution' | 'warning' | 'unknown';
  headline: string;
  summary: string;
  ssl: {
    usesHttps: boolean;
    available: boolean;
    valid: boolean | null;
    issuer: string | null;
    subject: string | null;
    validFrom: string | null;
    validTo: string | null;
    daysRemaining: number | null;
    hostnameMatches: boolean | null;
    note: string;
  };
  registration: {
    available: boolean;
    registrar: string | null;
    createdDate: string | null;
    updatedDate: string | null;
    expiresDate: string | null;
    ageDays: number | null;
    ageLabel: string;
    isVeryNew: boolean;
    source: 'RDAP' | 'unavailable';
    note: string;
  };
  dns: {
    hasIpv4: boolean;
    hasIpv6: boolean;
    hasMailServer: boolean;
    ipCount: number;
    mxCount: number;
    note: string;
  };
  plainTips: string[];
}
