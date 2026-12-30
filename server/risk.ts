import net from 'node:net';
import type { LinkCategory, RedirectHop, RiskLevel, RiskRuleInfo } from '../src/types/inspector.ts';

export const RISK_RULES: RiskRuleInfo[] = [
  {
    id: 'unsafe-scheme',
    title: 'Executable or Non-Web Scheme',
    points: 75,
    category: 'Scheme',
    description:
      'Links using javascript:, data:, or vbscript: can execute inline code instead of opening a normal website.',
  },
  {
    id: 'anchor-mismatch',
    title: 'Misleading Link Text',
    points: 35,
    category: 'Exposure',
    description:
      'The visible text looks like a different website address than where the link actually goes.',
  },
  {
    id: 'punycode',
    title: 'Lookalike / International Characters',
    points: 35,
    category: 'Domain',
    description:
      'Domains using punycode (xn--) or unusual Unicode letters can visually imitate familiar websites.',
  },
  {
    id: 'executable-download',
    title: 'Program or App Installer Download',
    points: 35,
    category: 'Content',
    description:
      'Points directly to an executable, script, or installer file (.exe, .apk, .msi, .scr, .bat, .dmg, .iso).',
  },
  {
    id: 'ip-literal',
    title: 'Direct IP Address Host',
    points: 30,
    category: 'Domain',
    description:
      'Uses a raw numeric network address instead of a registered website name.',
  },
  {
    id: 'hidden-element',
    title: 'Hidden or Cloaked Link',
    points: 25,
    category: 'Exposure',
    description:
      'Link is visually hidden using CSS styles or hidden HTML attributes so visitors cannot easily spot it.',
  },
  {
    id: 'misleading-button',
    title: 'Potentially Deceptive Button Label',
    points: 22,
    category: 'Exposure',
    description:
      'A button or link claims to download or play a file but points to an unrelated outside site or link shortener.',
  },
  {
    id: 'redirect-param',
    title: 'Embedded Forwarding Parameter',
    points: 22,
    category: 'Redirect',
    description:
      'Contains a query parameter like ?url=, ?redirect=, or ?next= (plain or encoded) that bounces you to another site.',
  },
  {
    id: 'shortener',
    title: 'URL Shortener Service',
    points: 20,
    category: 'Redirect',
    description:
      'Uses a shortening domain that hides the real destination until followed.',
  },
  {
    id: 'script-redirect',
    title: 'Automatic Page Jump or Script Redirect',
    points: 20,
    category: 'Redirect',
    description:
      'Found inside an automatic meta-refresh tag or JavaScript redirect call.',
  },
  {
    id: 'http-downgrade',
    title: 'Unencrypted HTTP Connection',
    points: 18,
    category: 'Scheme',
    description:
      'Transitions from an encrypted HTTPS page to an unencrypted HTTP destination.',
  },
  {
    id: 'cross-domain-iframe',
    title: 'Third-Party Embedded Frame',
    points: 18,
    category: 'Exposure',
    description:
      'Loads another website inside an embedded frame, which can conceal ads or extra pages.',
  },
  {
    id: 'risky-tld',
    title: 'Frequently Abused Domain Ending',
    points: 15,
    category: 'Domain',
    description:
      'Uses a top-level domain extension often seen on spam, pop-up redirects, and short-lived pages.',
  },
  {
    id: 'non-standard-port',
    title: 'Non-Standard Network Port',
    points: 15,
    category: 'Domain',
    description:
      'Connects on a port other than standard web ports 80 or 443.',
  },
  {
    id: 'cross-domain-form',
    title: 'Cross-Site Form Target',
    points: 15,
    category: 'Exposure',
    description:
      'Sends form information to a different website than the one hosting the form.',
  },
  {
    id: 'obfuscated-url',
    title: 'Long or Deeply Nested Address',
    points: 12,
    category: 'Domain',
    description:
      'Contains four or more subdomain levels or exceeds 180 characters, making the true website harder to recognize.',
  },
];

const SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'tiny.cc',
  'bl.ink',
  'lnkd.in',
  'trib.al',
  'soo.gd',
  's2r.co',
  'clk.sh',
  'ouo.io',
  'adf.ly',
  'bc.vc',
  'exe.io',
  'linkvertise.com',
  'shrinkme.io',
]);

const RISKY_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'click',
  'top',
  'xyz',
  'loan',
  'buzz',
  'work',
  'monster',
  'rest',
  'zip',
  'mov',
  'cfd',
  'sbs',
  'icu',
]);

export const EXECUTABLE_EXTENSIONS = [
  '.exe',
  '.msi',
  '.apk',
  '.ipa',
  '.scr',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.dmg',
  '.pkg',
  '.iso',
  '.jar',
];

export const ARCHIVE_EXTENSIONS = ['.zip', '.rar', '.7z', '.tar', '.tar.gz', '.tgz', '.gz'];

export const MEDIA_DOC_EXTENSIONS = [
  '.mp4',
  '.mkv',
  '.avi',
  '.mov',
  '.webm',
  '.mp3',
  '.wav',
  '.flac',
  '.m4a',
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.csv',
  '.epub',
];

export const ALL_DOWNLOAD_EXTENSIONS = [
  ...EXECUTABLE_EXTENSIONS,
  ...ARCHIVE_EXTENSIONS,
  ...MEDIA_DOC_EXTENSIONS,
];

const REDIRECT_PARAM_NAMES = new Set([
  'url',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'goto',
  'next',
  'target',
  'dest',
  'destination',
  'continue',
  'out',
  'link',
  'r',
  'u',
  'go',
  'to',
  'forward',
  'return',
  'returnurl',
]);

const TRACKING_PARAM_EXACT = new Set([
  'fbclid',
  'gclid',
  'dclid',
  'msclkid',
  'yclid',
  'twclid',
  'mc_cid',
  'mc_eid',
  'igshid',
  'mkt_tok',
  'aff',
  'aff_id',
  'affiliate',
  'clickid',
  'click_id',
  'subid',
  'sub_id',
  'ref',
  'ref_src',
  's_kwcid',
  '_hsenc',
  '_hsmi',
  'vero_id',
  'oly_anon_id',
]);

export function isTrackingParamName(key: string): boolean {
  const lower = key.toLowerCase();
  return (
    lower.startsWith('utm_') ||
    lower.startsWith('ga_') ||
    lower.startsWith('pk_') ||
    TRACKING_PARAM_EXACT.has(lower)
  );
}

export function extractQueryParamsInfo(urlStr: string): {
  queryParams: { key: string; value: string; isTracking: boolean }[];
  trackingParams: string[];
} {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    return { queryParams: [], trackingParams: [] };
  }
  const queryParams: { key: string; value: string; isTracking: boolean }[] = [];
  const trackingSet = new Set<string>();
  let count = 0;

  for (const [key, value] of parsed.searchParams.entries()) {
    if (count >= 24) break;
    const isTracking = isTrackingParamName(key);
    queryParams.push({
      key: key.slice(0, 80),
      value: value.slice(0, 140),
      isTracking,
    });
    if (isTracking) trackingSet.add(key);
    count += 1;
  }

  return {
    queryParams,
    trackingParams: Array.from(trackingSet),
  };
}

export function scoreToLevel(score: number): RiskLevel {
  if (score >= 55) return 'high';
  if (score >= 25) return 'caution';
  return 'low';
}

export function isShortenerHost(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^www\./, '');
  return SHORTENER_DOMAINS.has(clean);
}

export function hasSuspiciousUnicodeOrIdn(hostname: string): boolean {
  if (!hostname) return false;
  if (hostname.toLowerCase().includes('xn--')) return true;
  return /[^\x00-\x7f]/.test(hostname);
}

export function detectDownloadInfo(urlStr: string): {
  isDownload: boolean;
  isExecutable: boolean;
  isArchive: boolean;
  extension: string;
  fileName: string;
} {
  let pathname = '';
  try {
    pathname = decodeURIComponent(new URL(urlStr).pathname);
  } catch {
    pathname = urlStr.split('?')[0];
  }
  const lowerPath = pathname.toLowerCase();
  const baseName = pathname.split('/').filter(Boolean).pop() || '';

  const matchedExt =
    EXECUTABLE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext)) ??
    ARCHIVE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext)) ??
    MEDIA_DOC_EXTENSIONS.find((ext) => lowerPath.endsWith(ext)) ??
    '';

  const isExecutable = EXECUTABLE_EXTENSIONS.some((ext) => lowerPath.endsWith(ext));
  const isArchive = ARCHIVE_EXTENSIONS.some((ext) => lowerPath.endsWith(ext));

  return {
    isDownload: Boolean(matchedExt),
    isExecutable,
    isArchive,
    extension: matchedExt ? matchedExt.replace(/^\./, '').toUpperCase() : '',
    fileName: baseName.slice(0, 140),
  };
}

export function tryDecodeEmbeddedUrl(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      return new URL(trimmed).toString();
    } catch {
      return null;
    }
  }

  if (/^https?%3a%2f%2f/i.test(trimmed)) {
    try {
      const decoded = decodeURIComponent(trimmed);
      if (/^https?:\/\//i.test(decoded)) {
        return new URL(decoded).toString();
      }
    } catch {
      return null;
    }
  }

  if (trimmed.length >= 16 && trimmed.length <= 1024 && /^[A-Za-z0-9+/=_-]+$/.test(trimmed)) {
    try {
      const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const decoded = Buffer.from(normalized, 'base64').toString('utf-8').trim();
      if (/^https?:\/\/[A-Za-z0-9.-]+/i.test(decoded) && !/[\x00-\x08\x0e-\x1f]/.test(decoded)) {
        return new URL(decoded).toString();
      }
    } catch {
      return null;
    }
  }

  return null;
}

export function extractRedirectParams(urlStr: string): { param: string; targetUrl: string; isBase64: boolean }[] {
  const found: { param: string; targetUrl: string; isBase64: boolean }[] = [];
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    return found;
  }

  for (const [key, value] of parsed.searchParams.entries()) {
    const lowerKey = key.toLowerCase();
    const looksLikeRedirectParam = REDIRECT_PARAM_NAMES.has(lowerKey);
    const decoded = tryDecodeEmbeddedUrl(value);
    if (decoded && (looksLikeRedirectParam || /^https?:/i.test(decoded))) {
      const isBase64 = !/^https?:/i.test(value.trim()) && !/^https?%3a/i.test(value.trim());
      found.push({ param: key, targetUrl: decoded, isBase64 });
    }
  }

  return found;
}

function detectDomainTextMismatch(label: string, actualHost: string): boolean {
  const trimmed = label.trim();
  if (!trimmed || trimmed.length > 120) return false;
  const match = trimmed.match(/^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:\/|$)/i);
  if (!match) return false;
  const claimedHost = match[1].toLowerCase().replace(/^www\./, '');
  const realHost = actualHost.toLowerCase().replace(/^www\./, '');
  if (!claimedHost || !realHost || claimedHost === realHost) return false;
  if (realHost.endsWith(`.${claimedHost}`) || claimedHost.endsWith(`.${realHost}`)) return false;
  return /\.[a-z]{2,}$/i.test(claimedHost);
}

export function looksLikeDownloadLabel(text: string): boolean {
  return /\b(download|get file|direct link|mirror|watch now|play now|stream now|start download|fast download|claim file|pdf|mp4|mkv|zip|apk)\b/i.test(
    text
  );
}

export interface ScoreLinkInput {
  url: string;
  rawValue: string;
  hostname: string;
  label: string;
  category: LinkCategory;
  isHidden: boolean;
  isExternal: boolean;
  detectionMethods: string[];
  pageProtocol: string;
}

export function scoreLink(input: ScoreLinkInput): {
  score: number;
  level: RiskLevel;
  reasons: string[];
  isMisleadingLabel: boolean;
  hasIdnOrUnicode: boolean;
} {
  let score = 0;
  const reasons: string[] = [];
  let isMisleadingLabel = false;
  let hasIdnOrUnicode = false;
  const lowerRaw = input.rawValue.trim().toLowerCase();

  if (
    lowerRaw.startsWith('javascript:') ||
    lowerRaw.startsWith('data:') ||
    lowerRaw.startsWith('vbscript:')
  ) {
    score += 75;
    reasons.push(`Uses executable/non-web scheme (${lowerRaw.split(':')[0]}:)`);
  }

  let parsed: URL | null = null;
  try {
    parsed = new URL(input.url);
  } catch {
    parsed = null;
  }

  if (parsed) {
    if (input.pageProtocol === 'https:' && parsed.protocol === 'http:') {
      score += 18;
      reasons.push('Downgrades from HTTPS to unencrypted HTTP');
    }

    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host && net.isIP(host) !== 0) {
      score += 30;
      reasons.push('Uses a raw IP address instead of a domain name');
    }

    if (hasSuspiciousUnicodeOrIdn(host)) {
      hasIdnOrUnicode = true;
      score += 35;
      reasons.push('Contains punycode or unusual Unicode characters that can imitate another domain');
    }

    if (isShortenerHost(host)) {
      score += 20;
      reasons.push(`Uses URL shortener (${host}) that hides the final destination`);
    }

    const tld = host.split('.').pop() ?? '';
    if (RISKY_TLDS.has(tld)) {
      score += 15;
      reasons.push(`Uses a frequently abused domain extension (.${tld})`);
    }

    if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
      score += 15;
      reasons.push(`Connects over non-standard port :${parsed.port}`);
    }

    const labels = host.split('.');
    if (labels.length >= 4 && net.isIP(host) === 0) {
      score += 12;
      reasons.push('Deeply nested subdomain structure');
    } else if (input.url.length > 180) {
      score += 12;
      reasons.push('Unusually long URL that can obscure query parameters');
    }

    const redirectParams = extractRedirectParams(input.url);
    if (redirectParams.length > 0) {
      const sample = redirectParams[0];
      score += sample.isBase64 ? 26 : 22;
      reasons.push(
        sample.isBase64
          ? `Contains base64-encoded redirect parameter (?${sample.param}=)`
          : `Contains embedded redirect parameter (?${sample.param}=)`
      );
    }

    const dl = detectDownloadInfo(input.url);
    if (dl.isExecutable) {
      score += 35;
      reasons.push('Points directly to an executable or installer download');
    } else if (dl.isArchive) {
      score += 10;
      reasons.push('Points to a compressed archive file');
    }

    if (detectDomainTextMismatch(input.label, host)) {
      isMisleadingLabel = true;
      score += 35;
      reasons.push('Visible link text displays a different domain than its real destination');
    }

    if (
      looksLikeDownloadLabel(input.label) &&
      input.isExternal &&
      !dl.isDownload &&
      (isShortenerHost(host) || redirectParams.length > 0 || RISKY_TLDS.has(tld))
    ) {
      isMisleadingLabel = true;
      score += 22;
      reasons.push('Button label suggests a download or stream, but leads to a shortener or redirect');
    }
  }

  if (input.isHidden) {
    score += 25;
    reasons.push(
      `Visually hidden or cloaked (${input.detectionMethods.join(', ') || 'CSS/attribute'})`
    );
  }

  if (
    input.category === 'script' ||
    input.detectionMethods.some((m) => /meta refresh|location\.|window\.open|atob/i.test(m))
  ) {
    score += 20;
    reasons.push('Triggered by a meta-refresh or script redirect pattern');
  }

  if (input.category === 'iframe' && input.isExternal) {
    score += 18;
    reasons.push('Embeds a third-party domain inside an iframe');
  }

  if (input.category === 'form' && input.isExternal) {
    score += 15;
    reasons.push('Submits form data to a different domain');
  }

  const finalScore = Math.min(100, Math.max(0, score));
  return {
    score: finalScore,
    level: scoreToLevel(finalScore),
    reasons: reasons.length > 0 ? reasons : ['Standard navigable link with no flagged patterns'],
    isMisleadingLabel,
    hasIdnOrUnicode,
  };
}

export function scoreOverallScan(
  hops: RedirectHop[],
  links: {
    riskScore: number;
    isHidden: boolean;
    riskLevel: RiskLevel;
    category: LinkCategory;
    isMisleadingLabel: boolean;
    hasIdnOrUnicode: boolean;
  }[],
  blockedCount: number
): { score: number; level: RiskLevel; reasons: string[] } {
  let score = 0;
  const reasons: string[] = [];

  const redirectCount = Math.max(0, hops.length - 1);
  const crossDomainHops = hops.filter((h) => h.changedDomain).length;
  const downgraded = hops.some((h) => h.downgradedToHttp);
  const metaRefreshCount = hops.filter((h) => h.type === 'meta-refresh').length;

  if (redirectCount >= 4) {
    score += 25;
    reasons.push(`Long redirect path (${redirectCount} automatic stops)`);
  } else if (redirectCount >= 2) {
    score += 12;
    reasons.push(`Passes through ${redirectCount} automatic redirects`);
  }

  if (crossDomainHops >= 2) {
    score += 22;
    reasons.push(`Switches between websites ${crossDomainHops} times`);
  } else if (crossDomainHops === 1) {
    score += 8;
    reasons.push('Takes you to a different website than the link you started with');
  }

  if (downgraded) {
    score += 18;
    reasons.push('Drops from a secure encrypted connection to an unencrypted one');
  }

  if (metaRefreshCount > 0) {
    score += 14;
    reasons.push('Uses an automatic page jump instead of a standard website forward');
  }

  const hiddenCount = links.filter((l) => l.isHidden).length;
  const highCount = links.filter((l) => l.riskLevel === 'high').length;
  const misleadingCount = links.filter((l) => l.isMisleadingLabel).length;
  const idnCount = links.filter((l) => l.hasIdnOrUnicode).length;
  const iframeCount = links.filter((l) => l.category === 'iframe').length;

  if (highCount > 0) {
    score += Math.min(30, 12 + highCount * 4);
    reasons.push(`${highCount} high-risk link${highCount === 1 ? '' : 's'} found on the destination page`);
  }

  if (misleadingCount > 0) {
    score += 16;
    reasons.push(`${misleadingCount} potentially misleading button or link label${misleadingCount === 1 ? '' : 's'} detected`);
  }

  if (idnCount > 0) {
    score += 15;
    reasons.push(`${idnCount} link${idnCount === 1 ? '' : 's'} using lookalike international characters`);
  }

  if (hiddenCount >= 3) {
    score += 18;
    reasons.push(`${hiddenCount} hidden links found on the page`);
  } else if (hiddenCount > 0) {
    score += 10;
    reasons.push(`${hiddenCount} hidden link${hiddenCount === 1 ? '' : 's'} found on the page`);
  }

  if (iframeCount >= 2) {
    score += 10;
    reasons.push(`${iframeCount} embedded third-party frames found`);
  }

  if (blockedCount > 0) {
    score += 10;
    reasons.push(`${blockedCount} unsafe or restricted request${blockedCount === 1 ? '' : 's'} were blocked`);
  }

  const finalScore = Math.min(100, Math.max(0, score));
  return {
    score: finalScore,
    level: scoreToLevel(finalScore),
    reasons:
      reasons.length > 0
        ? reasons
        : ['No obvious warning signs found on this path or page'],
  };
}
