import crypto from 'node:crypto';
import * as cheerio from 'cheerio';
import type { AnyNode, Element } from 'domhandler';
import { analyzeAdsAndTraps } from './adDetector.ts';
import {
  detectDownloadInfo,
  extractQueryParamsInfo,
  extractRedirectParams,
  looksLikeDownloadLabel,
  scoreLink,
  scoreOverallScan,
  tryDecodeEmbeddedUrl,
} from './risk.ts';
import { checkUrlThreatReputation } from './scanner.ts';
import {
  normalizeInputUrl,
  safeFetchHop,
  safeHeadCheck,
  SafetyError,
  validateTargetUrl,
} from './safety.ts';
import type {
  BlockedOrBrokenItem,
  DiscoveredLink,
  DownloadItem,
  HopType,
  InspectOptions,
  LinkCategory,
  PageButtonInfo,
  PageMetadata,
  RedirectHop,
  ScanResult,
  ScanStage,
  VerificationStatus,
} from '../src/types/inspector.ts';

const MAX_HOPS = 12;
const TOTAL_TIMEOUT_MS = 15_000;
const MAX_DISCOVERED_LINKS = 250;
const MAX_HEAD_VERIFY = 6;

const DATA_URL_ATTRS = [
  'data-href',
  'data-url',
  'data-link',
  'data-redirect',
  'data-target',
  'data-src',
  'data-go',
  'data-download',
  'data-orig-url',
];

function detectHiddenStyle(styleStr: string): string[] {
  const s = styleStr.toLowerCase().replace(/\s+/g, '');
  const reasons: string[] = [];

  if (s.includes('display:none')) reasons.push('display:none');
  if (s.includes('visibility:hidden')) reasons.push('visibility:hidden');
  if (/opacity:0(?:\.0+)?(?:;|$)/.test(s)) reasons.push('opacity:0');
  if (/font-size:0(?:px|em|rem|%)?(?:;|$)/.test(s)) reasons.push('font-size:0');
  if (/(?:^|;)width:0(?:px|em|rem|%)?(?:;|$)/.test(s)) reasons.push('width:0');
  if (/(?:^|;)height:0(?:px|em|rem|%)?(?:;|$)/.test(s)) reasons.push('height:0');
  if (/(?:left|top|right):-\d{3,}px/.test(s)) reasons.push('off-screen CSS');
  if (/text-indent:-\d{3,}px/.test(s)) reasons.push('negative text-indent');
  if (s.includes('clip:rect(0')) reasons.push('clip:rect(0)');
  if (s.includes('pointer-events:none') && s.includes('opacity:')) reasons.push('pointer-events:none');

  return reasons;
}

function getHiddenReasons($: cheerio.CheerioAPI, node: AnyNode): string[] {
  const reasons = new Set<string>();
  let current: AnyNode | null = node;
  let depth = 0;

  while (current && current.type === 'tag' && depth < 4) {
    const el = current as Element;
    const attribs = el.attribs ?? {};

    if ('hidden' in attribs) {
      reasons.add('hidden attribute');
    }
    if (attribs['aria-hidden'] === 'true') {
      reasons.add('aria-hidden');
    }
    if (typeof attribs.style === 'string' && attribs.style.trim()) {
      for (const r of detectHiddenStyle(attribs.style)) {
        reasons.add(r);
      }
    }
    const cls = (attribs.class ?? '').toLowerCase();
    const hiddenClass = cls.match(/\b(?:sr-only|visually-hidden|d-none|hidden|hide|invisible|offscreen)\b/);
    if (hiddenClass && depth <= 1) {
      reasons.add(`class:${hiddenClass[0]}`);
    }

    current = el.parent;
    depth += 1;
  }

  return Array.from(reasons);
}

function parseMetaRefreshTarget(content: string): string | null {
  const match = content.match(/^\s*\d*\s*(?:[;,]\s*)?url\s*=\s*(.+)$/i);
  if (!match) return null;
  let target = match[1].trim();
  if (
    (target.startsWith("'") && target.endsWith("'")) ||
    (target.startsWith('"') && target.endsWith('"'))
  ) {
    target = target.slice(1, -1).trim();
  }
  return target || null;
}

function extractMetaRefreshFromHtml(html: string): { target: string; raw: string } | null {
  const $ = cheerio.load(html);
  let found: { target: string; raw: string } | null = null;

  $('meta').each((_, el) => {
    if (found) return;
    const httpEquiv = ($(el).attr('http-equiv') ?? '').toLowerCase();
    if (httpEquiv === 'refresh') {
      const content = $(el).attr('content') ?? '';
      const target = parseMetaRefreshTarget(content);
      if (target) {
        found = { target, raw: content };
      }
    }
  });

  return found;
}

function resolveSafeUrl(raw: string, baseUrl: URL): { resolved: string; hostname: string; isSafeOpenable: boolean } | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('mailto:') || trimmed.startsWith('tel:')) {
    return null;
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:')
  ) {
    return {
      resolved: trimmed.slice(0, 320),
      hostname: `${lower.split(':')[0]}: scheme`,
      isSafeOpenable: false,
    };
  }

  try {
    const u = new URL(trimmed, baseUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return null;
    }
    return {
      resolved: u.toString(),
      hostname: u.hostname.toLowerCase(),
      isSafeOpenable: true,
    };
  } catch {
    return null;
  }
}

function cleanLabel(text: string, fallback: string): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (!normalized) return fallback;
  return normalized.length > 90 ? `${normalized.slice(0, 87)}...` : normalized;
}

function isSameSiteDomain(hostA: string, hostB: string): boolean {
  const a = hostA.toLowerCase().replace(/^www\./, '');
  const b = hostB.toLowerCase().replace(/^www\./, '');
  if (!a || !b) return false;
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

interface CandidateLink {
  url: string;
  rawValue: string;
  hostname: string;
  label: string;
  category: LinkCategory;
  detectionMethods: Set<string>;
  discoveryLocation: string;
  verificationStatus: VerificationStatus;
  isHidden: boolean;
  isExternal: boolean;
  isSafeOpenable: boolean;
  occurrenceCount: number;
}

function parsePageDetails(
  html: string,
  baseUrl: URL,
  options: InspectOptions
): {
  pageTitle: string;
  metaDescription: string;
  faviconUrl: string | null;
  buttons: PageButtonInfo[];
  links: DiscoveredLink[];
  blockedItems: BlockedOrBrokenItem[];
  warnings: string[];
} {
  const $ = cheerio.load(html);
  const warnings: string[] = [];
  const blockedItems: BlockedOrBrokenItem[] = [];
  const pageTitle = cleanLabel($('title').first().text(), baseUrl.hostname);
  const metaDescription = cleanLabel(
    $('meta[name="description"]').attr('content') ||
      $('meta[property="og:description"]').attr('content') ||
      '',
    ''
  );

  // Safely resolve favicon URL (must be http/https)
  let faviconUrl: string | null = null;
  const rawIcon =
    $('link[rel="icon"]').attr('href') ||
    $('link[rel="shortcut icon"]').attr('href') ||
    $('link[rel="apple-touch-icon"]').attr('href') ||
    '';
  if (rawIcon) {
    const resolvedIcon = resolveSafeUrl(rawIcon, baseUrl);
    if (resolvedIcon?.isSafeOpenable) {
      faviconUrl = resolvedIcon.resolved;
    }
  }

  const baseHost = baseUrl.hostname.toLowerCase();
  const map = new Map<string, CandidateLink>();
  const urlOccurrenceCounts = new Map<string, number>();

  const register = (input: {
    raw: string;
    label: string;
    preferredCategory?: LinkCategory;
    methods: string[];
    discoveryLocation: string;
    verificationStatus: VerificationStatus;
    isHidden?: boolean;
  }) => {
    const resolvedInfo = resolveSafeUrl(input.raw, baseUrl);
    if (!resolvedInfo) return;

    if (!resolvedInfo.isSafeOpenable) {
      blockedItems.push({
        url: resolvedInfo.resolved.slice(0, 120),
        reason: 'Unsafe non-web link scheme blocked from inspection.',
        kind: 'blocked',
      });
    }

    urlOccurrenceCounts.set(
      resolvedInfo.resolved,
      (urlOccurrenceCounts.get(resolvedInfo.resolved) ?? 0) + 1
    );

    const isExternal = resolvedInfo.isSafeOpenable
      ? !isSameSiteDomain(resolvedInfo.hostname, baseHost)
      : true;

    let category: LinkCategory = input.preferredCategory ?? (isExternal ? 'external' : 'internal');
    if (input.isHidden && category !== 'iframe' && category !== 'form' && category !== 'script') {
      category = 'hidden';
    } else if (!input.preferredCategory && resolvedInfo.isSafeOpenable) {
      const dl = detectDownloadInfo(resolvedInfo.resolved);
      if (dl.isDownload) {
        category = 'download';
      }
    }

    const key = `${category}::${resolvedInfo.resolved}`;
    const existing = map.get(key);
    if (existing) {
      for (const m of input.methods) existing.detectionMethods.add(m);
      existing.occurrenceCount += 1;
      if (input.isHidden) existing.isHidden = true;
      if (existing.label === '(no visible text)' && input.label) {
        existing.label = input.label;
      }
    } else {
      if (map.size >= MAX_DISCOVERED_LINKS * 2) return;
      map.set(key, {
        url: resolvedInfo.resolved,
        rawValue: input.raw.trim().slice(0, 320),
        hostname: resolvedInfo.hostname,
        label: cleanLabel(input.label, '(no visible text)'),
        category,
        detectionMethods: new Set(input.methods),
        discoveryLocation: input.discoveryLocation,
        verificationStatus: resolvedInfo.isSafeOpenable ? input.verificationStatus : 'blocked',
        isHidden: Boolean(input.isHidden),
        isExternal,
        isSafeOpenable: resolvedInfo.isSafeOpenable,
        occurrenceCount: 1,
      });
    }

    // Surface decoded forwarding query parameters
    if (resolvedInfo.isSafeOpenable) {
      const redirectParams = extractRedirectParams(resolvedInfo.resolved);
      for (const rp of redirectParams) {
        const rpResolved = resolveSafeUrl(rp.targetUrl, baseUrl);
        if (!rpResolved || rpResolved.resolved === resolvedInfo.resolved) continue;
        const rpKey = `redirect-hint::${rpResolved.resolved}`;
        const rpExternal = !isSameSiteDomain(rpResolved.hostname, baseHost);
        const rpMethod = rp.isBase64
          ? `Base64 ?${rp.param}= param`
          : `Query ?${rp.param}= param`;

        const existingRp = map.get(rpKey);
        if (existingRp) {
          existingRp.detectionMethods.add(rpMethod);
          existingRp.occurrenceCount += 1;
        } else if (map.size < MAX_DISCOVERED_LINKS * 2) {
          map.set(rpKey, {
            url: rpResolved.resolved,
            rawValue: rp.targetUrl.slice(0, 320),
            hostname: rpResolved.hostname,
            label: `Forwarding address from ?${rp.param}=`,
            category: 'redirect-hint',
            detectionMethods: new Set([rpMethod]),
            discoveryLocation: 'URL forwarding parameter',
            verificationStatus: 'inferred',
            isHidden: Boolean(input.isHidden),
            isExternal: rpExternal,
            isSafeOpenable: rpResolved.isSafeOpenable,
            occurrenceCount: 1,
          });
        }
      }
    }
  };

  // Extract visible buttons & download-like controls
  const buttons: PageButtonInfo[] = [];
  $('a[href], button, input[type="submit"], input[type="button"]').each((_, el) => {
    if (buttons.length >= 24) return;
    const tag = el.tagName.toLowerCase();
    const cls = ($(el).attr('class') ?? '').toLowerCase();
    const role = ($(el).attr('role') ?? '').toLowerCase();
    const rawText =
      $(el).text() || $(el).attr('value') || $(el).attr('aria-label') || $(el).attr('title') || '';
    const text = cleanLabel(rawText, '');
    if (!text) return;

    const isBtnAnchor =
      tag === 'a' &&
      (cls.includes('btn') ||
        cls.includes('button') ||
        role === 'button' ||
        looksLikeDownloadLabel(text));

    if (tag === 'a' && !isBtnAnchor) return;

    let targetUrl: string | null = null;
    let isExternal = false;
    let isMisleading = false;

    if (tag === 'a') {
      const info = resolveSafeUrl($(el).attr('href') ?? '', baseUrl);
      if (info) {
        targetUrl = info.resolved;
        isExternal = info.isSafeOpenable ? !isSameSiteDomain(info.hostname, baseHost) : true;
        if (
          looksLikeDownloadLabel(text) &&
          isExternal &&
          !detectDownloadInfo(info.resolved).isDownload
        ) {
          isMisleading = true;
        }
      }
    } else if (tag === 'button' || tag === 'input') {
      const formAction = $(el).closest('form').attr('action') || '';
      if (formAction) {
        const info = resolveSafeUrl(formAction, baseUrl);
        if (info) {
          targetUrl = info.resolved;
          isExternal = info.isSafeOpenable ? !isSameSiteDomain(info.hostname, baseHost) : true;
        }
      }
    }

    buttons.push({
      text,
      kind:
        tag === 'a'
          ? 'link-button'
          : ($(el).attr('type') ?? '').toLowerCase() === 'submit'
            ? 'submit'
            : 'form-button',
      targetUrl,
      isExternal,
      looksLikeDownload: looksLikeDownloadLabel(text),
      isMisleading,
    });
  });

  // 1. Anchor links <a>
  $('a[href]').each((_, el) => {
    const rawHref = $(el).attr('href') ?? '';
    const hiddenReasons = getHiddenReasons($, el);
    const hasImg = $(el).find('img').length > 0;
    const imgAlt = $(el).find('img[alt]').first().attr('alt') ?? '';
    const text = $(el).text() || imgAlt || $(el).attr('title') || $(el).attr('aria-label') || '';
    const isEmptyAnchor = !text.replace(/\s+/g, '').trim() && $(el).find('img,svg').length === 0;
    const methods: string[] = [hasImg ? 'image link' : '<a href>'];

    if (hiddenReasons.length > 0) {
      methods.push(...hiddenReasons);
    } else if (isEmptyAnchor && !rawHref.startsWith('#')) {
      methods.push('empty link text');
    }

    const isHidden = hiddenReasons.length > 0 || (isEmptyAnchor && !rawHref.startsWith('#'));

    register({
      raw: rawHref,
      label: text || (isEmptyAnchor ? '(empty anchor)' : rawHref),
      methods,
      discoveryLocation: isHidden
        ? 'Hidden page element'
        : hasImg
          ? 'Image link'
          : 'Page link',
      verificationStatus: 'observed',
      isHidden,
    });
  });

  // 2. Image map <area href>
  $('area[href]').each((_, el) => {
    const rawHref = $(el).attr('href') ?? '';
    const hiddenReasons = getHiddenReasons($, el);
    const alt = $(el).attr('alt') ?? 'Image map overlay link';
    register({
      raw: rawHref,
      label: alt,
      preferredCategory: 'hidden',
      methods: ['<area href> overlay', ...hiddenReasons],
      discoveryLocation: 'Image overlay map',
      verificationStatus: 'observed',
      isHidden: true,
    });
  });

  // 3. Meta refresh directives
  $('meta[http-equiv]').each((_, el) => {
    const eq = ($(el).attr('http-equiv') ?? '').toLowerCase();
    if (eq !== 'refresh') return;
    const content = $(el).attr('content') ?? '';
    const target = parseMetaRefreshTarget(content);
    if (target) {
      register({
        raw: target,
        label: `Automatic page jump (${content.slice(0, 40)})`,
        preferredCategory: 'redirect-hint',
        methods: ['<meta refresh>'],
        discoveryLocation: 'Page head directive',
        verificationStatus: 'observed',
        isHidden: true,
      });
    }
  });

  // 4. Embedded iframes & frames
  $('iframe[src], frame[src]').each((_, el) => {
    const rawSrc = $(el).attr('src') ?? '';
    const hiddenReasons = getHiddenReasons($, el);
    const width = ($(el).attr('width') ?? '').trim();
    const height = ($(el).attr('height') ?? '').trim();
    const isTiny =
      width === '0' || width === '1' || height === '0' || height === '1' ||
      width === '0px' || height === '0px';
    const methods = [`<${el.tagName} src>`, ...hiddenReasons];
    if (isTiny) methods.push(`tiny frame (${width || '?'}x${height || '?'})`);

    register({
      raw: rawSrc,
      label: $(el).attr('title') || `Embedded ${el.tagName}`,
      preferredCategory: 'iframe',
      methods,
      discoveryLocation: isTiny ? 'Tiny embedded frame' : 'Embedded frame',
      verificationStatus: 'observed',
      isHidden: hiddenReasons.length > 0 || isTiny,
    });
  });

  // 5. Form submission actions & hidden URL inputs
  $('form[action]').each((_, el) => {
    const rawAction = $(el).attr('action') ?? '';
    const method = ($(el).attr('method') ?? 'GET').toUpperCase();
    const hiddenReasons = getHiddenReasons($, el);
    register({
      raw: rawAction,
      label: `Form submit (${method})`,
      preferredCategory: 'form',
      methods: [`<form action> (${method})`, ...hiddenReasons],
      discoveryLocation: 'Page form',
      verificationStatus: 'observed',
      isHidden: hiddenReasons.length > 0,
    });
  });

  $('input[type="hidden"][value]').each((_, el) => {
    const val = $(el).attr('value') ?? '';
    const decoded = tryDecodeEmbeddedUrl(val);
    if (decoded) {
      const name = $(el).attr('name') || 'hidden field';
      register({
        raw: decoded,
        label: `Hidden input "${name}"`,
        preferredCategory: 'redirect-hint',
        methods: ['<input type="hidden">'],
        discoveryLocation: 'Hidden form field',
        verificationStatus: 'inferred',
        isHidden: true,
      });
    }
  });

  // 6. Data-* attributes carrying hidden destination URLs
  for (const attr of DATA_URL_ATTRS) {
    $(`[${attr}]`).each((_, el) => {
      const val = ($(el).attr(attr) ?? '').trim();
      if (!val) return;
      const decoded = tryDecodeEmbeddedUrl(val);
      const rawCandidate = decoded ?? (/^https?:\/\//i.test(val) || val.startsWith('/') ? val : '');
      if (!rawCandidate) return;
      const hiddenReasons = getHiddenReasons($, el);
      register({
        raw: rawCandidate,
        label: cleanLabel($(el).text(), `Button data (${attr})`),
        preferredCategory: 'redirect-hint',
        methods: [`${attr}${decoded && decoded !== val ? ' (decoded)' : ''}`, ...hiddenReasons],
        discoveryLocation: `HTML attribute (${attr})`,
        verificationStatus: 'inferred',
        isHidden: hiddenReasons.length > 0,
      });
    });
  }

  // 7. Inline script URLs & redirect calls (optional, never executed)
  if (options.includeScriptUrls) {
    let scriptCount = 0;
    $('script:not([src])').each((_, el) => {
      scriptCount += 1;
      if (scriptCount > 40) return;
      const code = $(el).html() ?? '';
      if (!code) return;

      const redirectCallRegex =
        /(?:window\.)?(?:location(?:\.href)?|location\.replace|location\.assign|window\.open)\s*(?:=|\()\s*['"]([^'"]{4,320})['"]/gi;
      let m: RegExpExecArray | null;
      while ((m = redirectCallRegex.exec(code)) !== null) {
        const candidate = m[1];
        if (!/^https?:\/\//i.test(candidate) && !candidate.startsWith('/')) continue;
        register({
          raw: candidate,
          label: 'Automatic jump inside page script',
          preferredCategory: 'script',
          methods: ['window.location / open'],
          discoveryLocation: 'Inline page script',
          verificationStatus: 'inferred',
          isHidden: true,
        });
      }

      const atobRegex = /atob\s*\(\s*['"]([A-Za-z0-9+/=_-]{16,400})['"]\s*\)/g;
      while ((m = atobRegex.exec(code)) !== null) {
        const decoded = tryDecodeEmbeddedUrl(m[1]);
        if (decoded) {
          register({
            raw: decoded,
            label: 'Encoded URL inside script',
            preferredCategory: 'script',
            methods: ['atob() encoded URL'],
            discoveryLocation: 'Encoded script string',
            verificationStatus: 'inferred',
            isHidden: true,
          });
        }
      }

      const urlLiteralRegex = /['"](https?:\/\/[^'"\\\s<>]{6,260})['"]/gi;
      let scriptUrlHits = 0;
      while ((m = urlLiteralRegex.exec(code)) !== null && scriptUrlHits < 25) {
        const rawUrl = m[1];
        if (/^https?:\/\/(?:www\.)?(?:w3\.org|schema\.org|ogp\.me)/i.test(rawUrl)) continue;
        scriptUrlHits += 1;
        register({
          raw: rawUrl,
          label: 'Address inside page script',
          preferredCategory: 'script',
          methods: ['inline <script>'],
          discoveryLocation: 'Inline page script',
          verificationStatus: 'observed',
          isHidden: false,
        });
      }
    });
  }

  const scored: DiscoveredLink[] = Array.from(map.values()).map((item) => {
    const methods = Array.from(item.detectionMethods);
    const { score, level, reasons, isMisleadingLabel, hasIdnOrUnicode } = scoreLink({
      url: item.url,
      rawValue: item.rawValue,
      hostname: item.hostname,
      label: item.label,
      category: item.category,
      isHidden: item.isHidden,
      isExternal: item.isExternal,
      detectionMethods: methods,
      pageProtocol: baseUrl.protocol,
    });

    const { queryParams, trackingParams } = item.isSafeOpenable
      ? extractQueryParamsInfo(item.url)
      : { queryParams: [], trackingParams: [] };

    const totalOccurrences = Math.max(
      item.occurrenceCount,
      urlOccurrenceCounts.get(item.url) ?? 1
    );

    const id = crypto
      .createHash('sha1')
      .update(`${item.category}:${item.url}`)
      .digest('hex')
      .slice(0, 12);

    return {
      id,
      url: item.url,
      rawValue: item.rawValue,
      hostname: item.hostname,
      label: item.label,
      category: item.category,
      detectionMethods: methods,
      discoveryLocation: item.discoveryLocation,
      verificationStatus: item.verificationStatus,
      isHidden: item.isHidden,
      isExternal: item.isExternal,
      isSafeOpenable: item.isSafeOpenable,
      isDuplicate: totalOccurrences > 1,
      occurrenceCount: totalOccurrences,
      isMisleadingLabel,
      hasIdnOrUnicode,
      trackingParams,
      queryParams,
      riskScore: score,
      riskLevel: level,
      riskReasons: reasons,
    };
  });

  scored.sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    if (a.isHidden !== b.isHidden) return a.isHidden ? -1 : 1;
    return a.hostname.localeCompare(b.hostname);
  });

  if (scored.length > MAX_DISCOVERED_LINKS) {
    warnings.push(
      `Showing the top ${MAX_DISCOVERED_LINKS} of ${scored.length} discovered links (prioritized by risk and hidden status).`
    );
  }

  return {
    pageTitle,
    metaDescription,
    faviconUrl,
    buttons,
    links: scored.slice(0, MAX_DISCOVERED_LINKS),
    blockedItems,
    warnings,
  };
}

function parseFilenameFromDisposition(disposition: string | null): string | null {
  if (!disposition) return null;
  const utf8Match = disposition.match(/filename\*\s*=\s*UTF-8''([^;\s]+)/i);
  if (utf8Match) {
    try {
      return decodeURIComponent(utf8Match[1]).slice(0, 140);
    } catch {
      return utf8Match[1].slice(0, 140);
    }
  }
  const plainMatch = disposition.match(/filename\s*=\s*"?([^";]+)"?/i);
  return plainMatch ? plainMatch[1].trim().slice(0, 140) : null;
}

async function detectAndVerifyDownloads(
  links: DiscoveredLink[],
  finalHop: RedirectHop,
  verifyDownloads: boolean
): Promise<{ downloads: DownloadItem[]; broken: BlockedOrBrokenItem[]; blocked: BlockedOrBrokenItem[] }> {
  const candidates: DownloadItem[] = [];
  const broken: BlockedOrBrokenItem[] = [];
  const blocked: BlockedOrBrokenItem[] = [];

  // Check if the final URL itself is a direct download file
  const finalDl = detectDownloadInfo(finalHop.url);
  if (finalDl.isDownload || (finalHop.headers['content-disposition'] ?? '').toLowerCase().includes('attachment')) {
    const rawLen = finalHop.headers['content-length'];
    const sizeBytes =
      typeof rawLen === 'string' && /^\d+$/.test(rawLen) ? Number.parseInt(rawLen, 10) : null;
    const isHtml = (finalHop.contentType || '').toLowerCase().includes('text/html');
    const dispName = parseFilenameFromDisposition(finalHop.headers['content-disposition'] ?? null);
    candidates.push({
      id: 'final-destination',
      url: finalHop.url,
      fileName: dispName || finalDl.fileName || finalHop.hostname,
      extension: finalDl.extension || (isHtml ? 'HTML' : 'FILE'),
      hostingDomain: finalHop.hostname,
      label: 'Final submitted destination',
      mimeType: finalHop.contentType || null,
      fileSizeBytes: sizeBytes,
      destinationKind: isHtml ? 'download-page' : 'direct-file',
      verificationStatus: 'verified',
      authRequired: finalHop.statusCode === 401 || finalHop.statusCode === 403,
      statusCode: finalHop.statusCode,
      riskLevel: finalDl.isExecutable ? 'high' : 'low',
      riskScore: finalDl.isExecutable ? 55 : 10,
      note: isHtml
        ? 'This address opened a download page rather than an actual file.'
        : 'Server headers confirmed this address points to a file.',
    });
  }

  for (const link of links) {
    if (!link.isSafeOpenable) continue;
    const info = detectDownloadInfo(link.url);
    const labelSuggestsDl = looksLikeDownloadLabel(link.label);
    if (!info.isDownload && link.category !== 'download' && !labelSuggestsDl) continue;
    if (candidates.some((c) => c.url === link.url)) continue;
    if (candidates.length >= 25) break;

    candidates.push({
      id: link.id,
      url: link.url,
      fileName: info.fileName || 'Unknown file',
      extension: info.extension || (labelSuggestsDl ? 'LINK' : 'FILE'),
      hostingDomain: link.hostname,
      label: link.label,
      mimeType: null,
      fileSizeBytes: null,
      destinationKind: 'unverified',
      verificationStatus: 'observed',
      authRequired: false,
      statusCode: null,
      riskLevel: link.riskLevel,
      riskScore: link.riskScore,
      note: info.isDownload
        ? 'Looks like a file link based on its web address (not verified directly yet).'
        : 'Button text mentions downloading, but the destination does not end in a file name.',
    });
  }

  if (verifyDownloads) {
    const toVerify = candidates
      .filter((c) => c.verificationStatus !== 'verified' && c.extension !== 'LINK')
      .slice(0, MAX_HEAD_VERIFY);

    for (const item of toVerify) {
      try {
        const head = await safeHeadCheck(item.url, 3000);
        item.statusCode = head.statusCode;
        item.mimeType = head.contentType;
        item.fileSizeBytes = head.contentLength;
        const dispName = parseFilenameFromDisposition(head.contentDisposition);
        if (dispName) item.fileName = dispName;

        if (head.statusCode === 401 || head.statusCode === 403) {
          item.authRequired = true;
          item.destinationKind = 'download-page';
          item.verificationStatus = 'verified';
          item.note = 'Requires login or permission before this file can be inspected.';
        } else if (head.statusCode >= 400) {
          item.verificationStatus = 'verified';
          item.note = `Could not reach file (server replied ${head.statusCode}).`;
          broken.push({
            url: item.url,
            reason: `File check returned status ${head.statusCode}.`,
            statusCode: head.statusCode,
            kind: 'broken',
          });
        } else if (head.statusCode >= 300 && head.statusCode < 400) {
          item.destinationKind = 'download-page';
          item.verificationStatus = 'observed';
          item.note = 'This download link forwards to another page before serving a file.';
        } else {
          const isHtml = (head.contentType ?? '').toLowerCase().includes('text/html');
          const isAttachment = (head.contentDisposition ?? '').toLowerCase().includes('attachment');
          if (!isHtml || isAttachment) {
            item.destinationKind = 'direct-file';
            item.verificationStatus = 'verified';
            item.note = 'Verified as a direct downloadable file via server headers.';
          } else {
            item.destinationKind = 'download-page';
            item.verificationStatus = 'verified';
            item.note = 'Leads to an intermediate web page rather than a direct file.';
          }
        }
      } catch (err) {
        if (err instanceof SafetyError && err.code === 'BLOCKED_ADDRESS') {
          item.destinationKind = 'blocked';
          item.verificationStatus = 'blocked';
          item.note = 'Blocked because this address points to a restricted or internal network.';
          blocked.push({
            url: item.url,
            reason: err.message,
            kind: 'blocked',
          });
        } else {
          item.note = 'Could not verify file details automatically (the site may block quick checks).';
        }
      }
    }
  }

  return { downloads: candidates, broken, blocked };
}

export async function inspectUrl(
  rawInput: string,
  options: InspectOptions
): Promise<ScanResult> {
  const startClock = Date.now();
  const stages: ScanStage[] = [];
  const blockedRequests: BlockedOrBrokenItem[] = [];
  const brokenLinks: BlockedOrBrokenItem[] = [];

  // Stage 1: Validate URL
  const initialUrl = normalizeInputUrl(rawInput);
  stages.push({
    stage: 1,
    label: 'Validate address',
    status: 'completed',
    detail: `Confirmed valid ${initialUrl.protocol.replace(':', '').toUpperCase()} address.`,
  });

  const hops: RedirectHop[] = [];
  const warnings: string[] = [];
  const visited = new Set<string>();

  let currentUrl = initialUrl;
  let finalHtml = '';
  let finalContentType = '';
  let previousHost = '';
  let previousProtocol = '';

  for (let i = 0; i < MAX_HOPS; i++) {
    const remainingMs = TOTAL_TIMEOUT_MS - (Date.now() - startClock);
    if (remainingMs <= 500) {
      warnings.push('Stopped after reaching the 15-second safety time limit.');
      break;
    }

    const urlKey = currentUrl.toString();
    if (visited.has(urlKey)) {
      warnings.push(`Redirect loop detected returning to ${currentUrl.hostname}. Stopped tracing.`);
      break;
    }
    visited.add(urlKey);

    let validated;
    try {
      validated = await validateTargetUrl(currentUrl);
    } catch (err) {
      if (i === 0) throw err;
      const reason = err instanceof Error ? err.message : 'Blocked destination.';
      warnings.push(`Stopped following link because hop ${i + 1} was blocked: ${reason}`);
      blockedRequests.push({
        url: urlKey,
        reason,
        kind: 'blocked',
      });
      hops.push({
        index: i + 1,
        url: urlKey,
        hostname: currentUrl.hostname.toLowerCase(),
        statusCode: 0,
        statusText: 'Blocked',
        type: 'blocked',
        verificationStatus: 'blocked',
        latencyMs: 0,
        changedDomain: previousHost !== '' && !isSameSiteDomain(previousHost, currentUrl.hostname),
        downgradedToHttp: previousProtocol === 'https:' && currentUrl.protocol === 'http:',
        contentType: '',
        headers: {},
        note: reason,
      });
      break;
    }

    const res = await safeFetchHop(validated, remainingMs);

    const currentHost = currentUrl.hostname.toLowerCase();
    const changedDomain = previousHost !== '' && !isSameSiteDomain(previousHost, currentHost);
    const downgradedToHttp = previousProtocol === 'https:' && currentUrl.protocol === 'http:';

    if (res.statusCode >= 400) {
      brokenLinks.push({
        url: urlKey,
        reason: `Website responded with error ${res.statusCode}.`,
        statusCode: res.statusCode,
        kind: 'broken',
      });
    }

    const isHttpRedirect =
      res.statusCode >= 300 && res.statusCode < 400 && Boolean(res.headers['location']);

    let hopType: HopType = 'final';
    let nextUrl: URL | null = null;
    let locationTarget: string | undefined;

    if (isHttpRedirect) {
      hopType = i === 0 ? 'initial' : 'http-3xx';
      try {
        nextUrl = new URL(res.headers['location'], currentUrl);
        locationTarget = nextUrl.toString();
      } catch {
        warnings.push(`Stop ${i + 1} sent a broken forwarding address.`);
      }
    } else {
      const contentTypeLower = (res.contentType || '').toLowerCase();
      const isHtml = contentTypeLower.includes('text/html') || contentTypeLower.includes('xhtml');

      if (isHtml && res.body && options.followMetaRefresh) {
        const meta = extractMetaRefreshFromHtml(res.body);
        if (meta) {
          try {
            const metaUrl = new URL(meta.target, currentUrl);
            if (metaUrl.protocol === 'http:' || metaUrl.protocol === 'https:') {
              hopType = 'meta-refresh';
              nextUrl = metaUrl;
              locationTarget = metaUrl.toString();
            } else {
              blockedRequests.push({
                url: meta.target.slice(0, 120),
                reason: `Blocked unsupported jump scheme (${metaUrl.protocol}).`,
                kind: 'blocked',
              });
            }
          } catch {
            // Leave as final hop
          }
        }
      }

      if (res.truncated) {
        warnings.push('Page was larger than 1.5 MB, so only the first portion was inspected.');
      }

      if (!nextUrl) {
        finalHtml = isHtml ? res.body : '';
        finalContentType = res.contentType;
        if (res.statusCode === 401 || res.statusCode === 403) {
          warnings.push('This page appears to require sign-in or access verification, so inner links could not be fully inspected.');
        } else if (!isHtml && res.statusCode >= 200 && res.statusCode < 400) {
          warnings.push(
            `Final destination returned "${res.contentType || 'a non-web file'}" rather than a webpage.`
          );
        }
      }
    }

    hops.push({
      index: i + 1,
      url: urlKey,
      hostname: currentHost,
      statusCode: res.statusCode,
      statusText: res.statusText || (res.statusCode >= 300 && res.statusCode < 400 ? 'Redirect' : 'OK'),
      type: i === 0 && !nextUrl ? 'final' : hopType,
      verificationStatus: 'verified',
      locationTarget,
      latencyMs: res.latencyMs,
      changedDomain,
      downgradedToHttp,
      contentType: res.contentType,
      headers: res.headers,
    });

    if (!nextUrl) break;

    if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
      warnings.push(`Stopped because the next stop used an unsupported link type (${nextUrl.protocol}).`);
      blockedRequests.push({
        url: nextUrl.toString().slice(0, 120),
        reason: `Unsupported scheme "${nextUrl.protocol}" blocked.`,
        kind: 'blocked',
      });
      break;
    }

    if (i === MAX_HOPS - 1) {
      warnings.push(`Stopped after following ${MAX_HOPS} automatic redirects for safety.`);
      break;
    }

    previousHost = currentHost;
    previousProtocol = currentUrl.protocol;
    currentUrl = nextUrl;
  }

  if (hops.length === 0) {
    throw new SafetyError('No response received from that website.', 'NETWORK_ERROR');
  }

  stages.push({
    stage: 2,
    label: 'Initial response',
    status: hops[0].statusCode >= 400 ? 'warning' : 'completed',
    detail: `First website replied with status ${hops[0].statusCode || 'blocked'}.`,
  });

  stages.push({
    stage: 3,
    label: 'Follow redirects',
    status: blockedRequests.length > 0 ? 'blocked' : hops.length > 1 ? 'completed' : 'completed',
    detail:
      hops.length === 1
        ? 'No automatic forwarding stops found.'
        : `Followed ${hops.length - 1} automatic forwarding stop${hops.length - 1 === 1 ? '' : 's'}.`,
  });

  const finalHop = hops[hops.length - 1];
  const finalUrlObj = new URL(finalHop.url);

  // Stage 4 & 5: Parse links & page metadata
  const parsed = finalHtml
    ? parsePageDetails(finalHtml, finalUrlObj, options)
    : {
        pageTitle: finalUrlObj.hostname,
        metaDescription: '',
        faviconUrl: null,
        buttons: [],
        links: [],
        blockedItems: [],
        warnings: [],
      };

  warnings.push(...parsed.warnings);
  blockedRequests.push(...parsed.blockedItems);

  stages.push({
    stage: 4,
    label: 'Extract page links',
    status: finalHtml ? 'completed' : 'skipped',
    detail: finalHtml
      ? `Found ${parsed.links.length} link${parsed.links.length === 1 ? '' : 's'} without executing page scripts.`
      : 'Skipped because the final address did not return an HTML webpage.',
  });

  stages.push({
    stage: 5,
    label: 'Inspect page details',
    status: finalHtml ? 'completed' : 'skipped',
    detail: finalHtml
      ? `Captured title, description, and ${parsed.buttons.length} button${parsed.buttons.length === 1 ? '' : 's'}.`
      : 'No HTML page details available to inspect.',
  });

  // Stage 6: Download detection & safe HEAD verification
  const dlCheck = await detectAndVerifyDownloads(
    parsed.links,
    finalHop,
    options.verifyDownloads
  );
  brokenLinks.push(...dlCheck.broken);
  blockedRequests.push(...dlCheck.blocked);

  const verifiedDirectCount = dlCheck.downloads.filter(
    (d) => d.destinationKind === 'direct-file' && d.verificationStatus === 'verified'
  ).length;

  stages.push({
    stage: 6,
    label: 'Check download links',
    status: dlCheck.downloads.length > 0 ? 'completed' : 'completed',
    detail:
      dlCheck.downloads.length === 0
        ? 'No download files identified.'
        : `Found ${dlCheck.downloads.length} potential download${dlCheck.downloads.length === 1 ? '' : 's'} (${verifiedDirectCount} verified direct file${verifiedDirectCount === 1 ? '' : 's'}).`,
  });

  // Stage 7: Safety assessment & optional external reputation check
  const adWarnings = finalHtml ? analyzeAdsAndTraps(finalHtml, finalUrlObj) : [];
  const reputation = await checkUrlThreatReputation(finalHop.url);
  const overall = scoreOverallScan(hops, parsed.links, blockedRequests.length);
  const elevatedScore =
    reputation.verdict === 'MALICIOUS'
      ? 100
      : adWarnings.some((w) => w.severity === 'danger')
        ? Math.max(overall.score, 62)
        : overall.score;
  const elevatedLevel =
    elevatedScore >= 55 ? 'high' : elevatedScore >= 25 ? 'caution' : 'low';

  stages.push({
    stage: 7,
    label: 'Safety assessment',
    status: elevatedLevel === 'high' ? 'warning' : 'completed',
    detail: `Calculated score ${elevatedScore}/100 (${adWarnings.length} ad/trap warning${adWarnings.length === 1 ? '' : 's'}).`,
  });

  const externalDomainsSet = new Set<string>();
  for (const link of parsed.links) {
    if (link.isExternal && link.isSafeOpenable) {
      externalDomainsSet.add(link.hostname);
    }
  }
  const externalDomainsList = Array.from(externalDomainsSet).sort();

  const iframeCount = parsed.links.filter((l) => l.category === 'iframe').length;

  const pageMetadata: PageMetadata = {
    title: parsed.pageTitle,
    domain: finalHop.hostname,
    description: parsed.metaDescription,
    faviconUrl: parsed.faviconUrl,
    buttons: parsed.buttons,
    downloadLinkCount: dlCheck.downloads.length,
    externalLinkCount: parsed.links.filter((l) => l.isExternal).length,
    iframeCount,
    totalLinkCount: parsed.links.length,
  };

  const summary = {
    totalHops: hops.length,
    redirectCount: Math.max(0, hops.length - 1),
    crossDomainHops: hops.filter((h) => h.changedDomain).length,
    totalLinks: parsed.links.length,
    hiddenLinks: parsed.links.filter((l) => l.isHidden).length,
    redirectHints: parsed.links.filter((l) => l.category === 'redirect-hint').length,
    iframeCount,
    scriptLinkCount: parsed.links.filter((l) => l.category === 'script').length,
    formCount: parsed.links.filter((l) => l.category === 'form').length,
    downloadCount: dlCheck.downloads.length,
    verifiedDirectDownloads: verifiedDirectCount,
    externalDomains: externalDomainsList.length,
    duplicateLinks: parsed.links.filter((l) => l.isDuplicate).length,
    trackingParamLinks: parsed.links.filter((l) => l.trackingParams.length > 0).length,
    highRiskLinks: parsed.links.filter((l) => l.riskLevel === 'high').length,
    cautionRiskLinks: parsed.links.filter((l) => l.riskLevel === 'caution').length,
    lowRiskLinks: parsed.links.filter((l) => l.riskLevel === 'low').length,
    brokenCount: brokenLinks.length,
    blockedCount: blockedRequests.length,
  };

  // Stage 8: Report generated
  stages.push({
    stage: 8,
    label: 'Generate report',
    status: 'completed',
    detail: 'Report ready to inspect, copy, or export.',
  });

  return {
    id: crypto.randomUUID(),
    inputUrl: rawInput.trim(),
    normalizedStartUrl: initialUrl.toString(),
    finalUrl: finalHop.url,
    finalHostname: finalHop.hostname,
    pageTitle: parsed.pageTitle,
    finalContentType: finalContentType || finalHop.contentType || 'text/html',
    scannedAt: new Date().toISOString(),
    totalDurationMs: Date.now() - startClock,
    overallRiskScore: elevatedScore,
    overallRiskLevel: elevatedLevel,
    overallRiskReasons: overall.reasons,
    options,
    stages,
    summary,
    warnings,
    pageMetadata,
    hops,
    links: parsed.links,
    downloads: dlCheck.downloads,
    adWarnings,
    reputation,
    blockedRequests,
    brokenLinks,
    externalDomainsList,
  };
}
