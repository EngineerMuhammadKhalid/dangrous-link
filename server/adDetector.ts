import * as cheerio from 'cheerio';
import { detectDownloadInfo, isShortenerHost, looksLikeDownloadLabel } from './risk.ts';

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

const AD_NETWORK_PATTERNS = [
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'adnxs.com',
  'popads.net',
  'popcash.net',
  'propellerads.com',
  'propellerclick.com',
  'adsterra',
  'highperformanceformat.com',
  'profitabledisplaynetwork.com',
  'mgid.com',
  'outbrain.com',
  'taboola.com',
  'exoclick.com',
  'clickadu.com',
  'juicyads.com',
  'trafficjunky.com',
  'revcontent.com',
  'hilltopads.com',
  'onclickalgo.com',
  'ad-maven.com',
  'admaven',
  'pushwelcome',
  'monetag',
  'ouo.io',
  'adf.ly',
  'bc.vc',
  'linkvertise.com',
  'shrinkme.io',
  'exe.io',
  'clk.sh',
];

export function isKnownAdHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return AD_NETWORK_PATTERNS.some((p) => lower.includes(p));
}

function isSameSite(a: string, b: string): boolean {
  const x = a.toLowerCase().replace(/^www\./, '');
  const y = b.toLowerCase().replace(/^www\./, '');
  return Boolean(x && y && (x === y || x.endsWith(`.${y}`) || y.endsWith(`.${x}`)));
}

function normalizeHost(raw: string, baseUrl: URL): { url: string; host: string } | null {
  try {
    const parsed = new URL(raw, baseUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return { url: parsed.toString(), host: parsed.hostname.toLowerCase() };
  } catch {
    return null;
  }
}

export function analyzeAdsAndTraps(html: string, baseUrl: URL): PlainWarning[] {
  const $ = cheerio.load(html);
  const warnings: PlainWarning[] = [];
  const seen = new Set<string>();
  const baseHost = baseUrl.hostname.toLowerCase();

  const push = (w: Omit<PlainWarning, 'id'>) => {
    const key = `${w.kind}::${w.targetUrl ?? w.title}`;
    if (seen.has(key) || warnings.length >= 60) return;
    seen.add(key);
    warnings.push({ ...w, id: `ad-${warnings.length + 1}` });
  };

  // 1. Fake download buttons, deceptive labels, ad redirects, and invisible links
  $('a[href]').each((_, el) => {
    const rawHref = ($(el).attr('href') ?? '').trim();
    const resolved = normalizeHost(rawHref, baseUrl);
    const label = ($(el).text() || $(el).attr('title') || $(el).attr('aria-label') || '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 80);
    const style = ($(el).attr('style') ?? '').toLowerCase().replace(/\s+/g, '');
    const isHidden =
      'hidden' in (el.attribs ?? {}) ||
      style.includes('display:none') ||
      style.includes('visibility:hidden') ||
      /opacity:0(?:\.0+)?(?:;|$)/.test(style) ||
      /(?:left|top):-\d{3,}px/.test(style);

    if (!resolved) return;
    const isExt = !isSameSite(resolved.host, baseHost);
    const dl = detectDownloadInfo(resolved.url);
    const adHost = isKnownAdHost(resolved.host);
    const shortener = isShortenerHost(resolved.host);

    if (adHost) {
      push({
        kind: 'ad-redirect',
        title: `Advertising link to ${resolved.host}`,
        severity: 'caution',
        targetUrl: resolved.url,
        targetDomain: resolved.host,
        visibleText: label || undefined,
        what: `A link on this page points to a known advertising or redirect domain (${resolved.host}).`,
        why: 'Ad-redirect sites often open extra tabs, track your browsing, or bounce you through multiple offers.',
        impact: 'Clicking it may take you away from what you wanted and open unwanted ads or pop-ups.',
        nextStep: 'Skip this link unless you intentionally want to visit the advertiser.',
        technical: `Matched known ad/redirect pattern on host "${resolved.host}" (href="${rawHref.slice(0, 120)}").`,
        observed: true,
      });
    }

    if (looksLikeDownloadLabel(label) && isExt && !dl.isDownload && (adHost || shortener)) {
      push({
        kind: 'fake-download',
        title: `Suspicious download button "${label}"`,
        severity: 'danger',
        targetUrl: resolved.url,
        targetDomain: resolved.host,
        visibleText: label,
        what: `This button says "${label}", but it points to ${resolved.host} instead of an actual file.`,
        why: 'Pages often use bright "Download" buttons that actually lead to ads, shorteners, or unrelated software.',
        impact: 'Clicking it could send you to spam pages, deceptive alerts, or an unwanted installer.',
        nextStep: 'Do not click this button. Verify the real destination domain before downloading anything.',
        technical: `Download-intent label paired with external non-file URL on ${shortener ? 'shortener' : 'ad'} host "${resolved.host}".`,
        observed: true,
      });
    } else if (label) {
      const domainMatch = label.match(/^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:\/|$)/i);
      if (domainMatch && !isSameSite(domainMatch[1], resolved.host) && /\.[a-z]{2,}$/i.test(domainMatch[1])) {
        push({
          kind: 'deceptive-label',
          title: `Text says "${domainMatch[1]}" but goes elsewhere`,
          severity: 'danger',
          targetUrl: resolved.url,
          targetDomain: resolved.host,
          visibleText: label,
          what: `The visible text displays "${domainMatch[1]}", but clicking sends you to "${resolved.host}".`,
          why: 'Mismatched link text is a common phishing and trick-redirect technique.',
          impact: 'You could end up on a lookalike site expecting a trusted service.',
          nextStep: 'Do not trust this link. Type the real website address into your browser yourself.',
          technical: `Displayed host "${domainMatch[1]}" mismatches href host "${resolved.host}".`,
          observed: true,
        });
      }
    }

    if (isHidden && isExt) {
      push({
        kind: 'invisible-link',
        title: `Hidden outside link to ${resolved.host}`,
        severity: 'caution',
        targetUrl: resolved.url,
        targetDomain: resolved.host,
        visibleText: label || '(invisible)',
        what: `This link to ${resolved.host} is hidden from normal view using page styling.`,
        why: 'Legitimate links are rarely made invisible; hidden links are sometimes used for click hijacking or tracking.',
        impact: 'An invisible overlay could catch clicks meant for another part of the page.',
        nextStep: 'Be cautious interacting with this page and inspect links before clicking buttons.',
        technical: `Anchor styled hidden (inline style/attribute) pointing to external host "${resolved.host}".`,
        observed: true,
      });
    }
  });

  // 2. Suspicious iframes
  $('iframe[src], frame[src]').each((_, el) => {
    const rawSrc = ($(el).attr('src') ?? '').trim();
    const resolved = normalizeHost(rawSrc, baseUrl);
    if (!resolved) return;
    const isExt = !isSameSite(resolved.host, baseHost);
    const width = ($(el).attr('width') ?? '').trim();
    const height = ($(el).attr('height') ?? '').trim();
    const style = ($(el).attr('style') ?? '').toLowerCase();
    const isTiny = width === '0' || width === '1' || height === '0' || height === '1' || style.includes('display:none') || style.includes('opacity:0');
    const adHost = isKnownAdHost(resolved.host);
    const hasSandbox = 'sandbox' in (el.attribs ?? {});

    if (isExt && (adHost || isTiny || !hasSandbox)) {
      push({
        kind: 'suspicious-iframe',
        title: `${isTiny ? 'Hidden' : 'Unrestricted'} embedded box from ${resolved.host}`,
        severity: adHost || isTiny ? 'caution' : 'unknown',
        targetUrl: resolved.url,
        targetDomain: resolved.host,
        what: `This page embeds content from another website (${resolved.host})${isTiny ? ' in a tiny or invisible frame' : ''}.`,
        why: 'Embedded third-party boxes can load ads, trackers, or surprise pop-ups without you noticing.',
        impact: 'The outside website can track your visit or display deceptive buttons inside this page.',
        nextStep: 'Avoid entering passwords or clicking prompts inside embedded boxes from unfamiliar websites.',
        technical: `<iframe src="${resolved.host}" sandbox=${hasSandbox ? 'yes' : 'no'} size=${width || 'auto'}x${height || 'auto'}>.`,
        observed: true,
      });
    }
  });

  // 3. Meta refresh auto navigation
  $('meta[http-equiv]').each((_, el) => {
    if (($(el).attr('http-equiv') ?? '').toLowerCase() !== 'refresh') return;
    const content = $(el).attr('content') ?? '';
    const match = content.match(/url\s*=\s*['"]?([^'";]+)/i);
    if (match) {
      const target = normalizeHost(match[1].trim(), baseUrl);
      push({
        kind: 'auto-navigation',
        title: `Automatic page jump${target ? ` to ${target.host}` : ''}`,
        severity: 'caution',
        targetUrl: target?.url,
        targetDomain: target?.host,
        what: `This page is set up to move your browser automatically${target ? ` to ${target.host}` : ''}.`,
        why: 'Automatic jumps let websites skip past your approval and drop you onto another site.',
        impact: 'You may be moved to an unfamiliar or ad-heavy website after a few seconds.',
        nextStep: 'Verify where the jump leads in the Redirect Explorer before opening the page.',
        technical: `<meta http-equiv="refresh" content="${content.slice(0, 120)}">`,
        observed: true,
      });
    }
  });

  // 4. Inline script patterns (read strictly as inert text, never executed)
  let popupFound = false;
  let popunderFound = false;
  let notifFound = false;
  let autoNavFound = false;

  $('script').each((_, el) => {
    const src = $(el).attr('src');
    if (src) {
      const resolved = normalizeHost(src, baseUrl);
      if (resolved && isKnownAdHost(resolved.host)) {
        push({
          kind: 'ad-redirect',
          title: `Advertising script loaded from ${resolved.host}`,
          severity: 'caution',
          targetUrl: resolved.url,
          targetDomain: resolved.host,
          what: `This page loads an advertising or pop-up script from ${resolved.host}.`,
          why: 'External ad scripts commonly trigger pop-ups, overlays, or extra tabs when you click anywhere on the page.',
          impact: 'Even clicking empty space or a regular button could launch unexpected tabs.',
          nextStep: 'Avoid interacting heavily with this page and never grant notification permissions.',
          technical: `<script src="${resolved.url.slice(0, 120)}"> matched ad network list.`,
          observed: true,
        });
      }
      return;
    }

    const code = $(el).html() ?? '';
    if (!code) return;

    if (!popupFound && /\bwindow\.open\s*\(/i.test(code)) {
      popupFound = true;
      push({
        kind: 'popup-trigger',
        title: 'Pop-up window trigger detected in page code',
        severity: 'caution',
        what: 'This page contains code designed to open new browser tabs or pop-up windows.',
        why: 'Pop-up code is often attached to buttons so one click opens both your link and an advertisement.',
        impact: 'A new tab or window could open unexpectedly while you browse.',
        nextStep: 'Close any surprise tabs immediately without downloading or clicking inside them.',
        technical: 'Observed window.open() call in inline <script> text (not executed).',
        observed: true,
      });
    }

    if (!popunderFound && /\b(?:window\.open[\s\S]{0,180}\.blur\s*\(|\.focus\s*\(\s*\)\s*;[\s\S]{0,80}window\.open)/i.test(code)) {
      popunderFound = true;
      push({
        kind: 'popunder-trigger',
        title: 'Possible pop-under behavior detected',
        severity: 'danger',
        what: 'This page contains code that tries to open a new window and push it behind your current tab.',
        why: 'Pop-unders deliberately stay hidden so you may not notice an ad or suspicious page until later.',
        impact: 'Unwanted websites could remain open behind your browser window.',
        nextStep: 'Check your open browser tabs after visiting and avoid downloading anything from unexpected windows.',
        technical: 'Observed window.open() paired with blur()/focus() pattern in inline <script>.',
        observed: true,
      });
    }

    if (!notifFound && /Notification\.requestPermission|PushManager|pushNotification/i.test(code)) {
      notifFound = true;
      push({
        kind: 'notification-prompt',
        title: 'Browser notification prompt detected',
        severity: 'caution',
        what: 'This page may ask for permission to send browser notifications.',
        why: 'Aggressive sites trick users into clicking "Allow" (often claiming you must prove you are human) to send spam alerts.',
        impact: 'Allowing notifications can flood your phone or computer with fake virus alerts and ads.',
        nextStep: 'Click "Block" or ignore any notification request from unfamiliar websites.',
        technical: 'Observed Notification.requestPermission / PushManager reference in inline <script>.',
        observed: true,
      });
    }

    if (!autoNavFound && /setTimeout\s*\([\s\S]{0,180}(?:location\.href|location\.replace|location\.assign)/i.test(code)) {
      autoNavFound = true;
      push({
        kind: 'auto-navigation',
        title: 'Timed automatic redirect in page code',
        severity: 'caution',
        what: 'Page code appears to wait briefly and then automatically send your browser somewhere else.',
        why: 'Timed redirects are frequently used on ad-countdown and download mirror pages.',
        impact: 'Your screen may suddenly change to another website without another click.',
        nextStep: 'Inspect the redirect links listed in Hidden Links before visiting.',
        technical: 'Observed setTimeout() combined with location navigation in inline <script>.',
        observed: true,
      });
    }
  });

  // 5. Inline onclick pop-up attributes
  const onclickPopupCount = $('[onclick]').filter((_, el) => /window\.open|location\.href|location\.replace/i.test($(el).attr('onclick') ?? '')).length;
  if (onclickPopupCount > 0 && !popupFound) {
    push({
      kind: 'popup-trigger',
      title: `${onclickPopupCount} button${onclickPopupCount === 1 ? '' : 's'} with click-triggered pop-up or jump code`,
      severity: 'caution',
      what: `We spotted ${onclickPopupCount} clickable element(s) with inline code that opens another tab or navigates elsewhere.`,
      why: 'Inline click handlers can hide a different destination than the normal link address.',
      impact: 'Clicking that button could open an extra ad tab or surprise website.',
      nextStep: 'Preview the button with the Safe Interaction Simulator before clicking.',
      technical: `Detected onclick attribute containing window.open or location navigation (${onclickPopupCount} elements).`,
      observed: true,
    });
  }

  return warnings;
}
