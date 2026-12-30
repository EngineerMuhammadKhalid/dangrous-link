export type PreCheckLevel = 'none' | 'caution' | 'danger';

export interface UrlPreCheckResult {
  level: PreCheckLevel;
  headline: string;
  reassurance: string;
  reasons: string[];
  /** True when the input is not a safe web link (e.g. javascript:, data:, file:) */
  nonWebScheme: boolean;
  /** True when the address points to a local or private network address */
  isLocalAddress: boolean;
}

const NON_WEB_SCHEMES = new Set([
  'javascript:',
  'vbscript:',
  'data:',
  'file:',
  'blob:',
  'ftp:',
  'chrome:',
  'about:',
  'ms-msdt:',
  'search-ms:',
]);

const KNOWN_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'ow.ly',
  'is.gd',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  'buff.ly',
  'goo.gl',
  't.ly',
  'v.gd',
  's.id',
  'shorte.st',
]);

const KNOWN_AD_HOSTS = new Set([
  'adf.ly',
  'linkvertise.com',
  'ouo.io',
  'ouo.press',
  'shrinkme.io',
  'exe.io',
  'bc.vc',
  'sh.st',
  'clk.sh',
  'fc.lc',
  'gplinks.in',
  'shrinkearn.com',
]);

const RISKY_TLDS = new Set([
  'zip',
  'mov',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'xyz',
  'rest',
  'quest',
  'buzz',
  'monster',
  'loan',
  'work',
  'support',
]);

const EXECUTABLE_EXTENSIONS = new Set([
  'exe',
  'msi',
  'bat',
  'cmd',
  'scr',
  'pif',
  'ps1',
  'vbs',
  'vbe',
  'js',
  'jse',
  'hta',
  'jar',
  'apk',
  'dmg',
  'pkg',
  'sh',
  'reg',
]);

const DECOY_EXTENSIONS = new Set([
  'pdf',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'jpg',
  'jpeg',
  'png',
  'gif',
  'mp4',
  'mkv',
  'avi',
  'mp3',
  'txt',
  'zip',
  'rar',
]);

const REDIRECT_PARAM_NAMES = new Set([
  'url',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'goto',
  'dest',
  'destination',
  'target',
  'out',
  'link',
  'return',
  'return_to',
  'r',
  'u',
]);

function isRawIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isPrivateOrLocalHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  if (h === '::1' || h === '0:0:0:0:0:0:0:1' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) {
    return true;
  }
  if (isRawIpv4(h)) {
    const [a, b] = h.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function matchesHostList(host: string, set: Set<string>): boolean {
  const clean = host.toLowerCase().replace(/^www\./, '');
  if (set.has(clean)) return true;
  for (const entry of set) {
    if (clean.endsWith(`.${entry}`)) return true;
  }
  return false;
}

function hasNonAsciiOrPunycode(host: string): boolean {
  if (host.toLowerCase().includes('xn--')) return true;
  return /[^\x00-\x7F]/.test(host);
}

export function preCheckPastedUrl(rawInput: string): UrlPreCheckResult {
  const trimmed = rawInput.trim();
  const empty: UrlPreCheckResult = {
    level: 'none',
    headline: '',
    reassurance: '',
    reasons: [],
    nonWebScheme: false,
    isLocalAddress: false,
  };

  if (trimmed.length < 4) return empty;

  const dangerReasons: string[] = [];
  const cautionReasons: string[] = [];
  let nonWebScheme = false;
  let isLocalAddress = false;

  // Check explicit non-web / executable schemes first (before URL auto-prefixing)
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (NON_WEB_SCHEMES.has(scheme)) {
      nonWebScheme = true;
      if (scheme === 'javascript:' || scheme === 'vbscript:') {
        dangerReasons.push('This link tries to run code directly instead of opening a normal webpage.');
      } else if (scheme === 'data:') {
        dangerReasons.push('This link embeds hidden content directly inside the address, a common phishing trick.');
      } else if (scheme === 'file:') {
        dangerReasons.push('This link tries to open a file directly from your device.');
      } else {
        dangerReasons.push(`Uses a non-standard address type (${scheme.replace(':', '')}) instead of a normal web link.`);
      }
      return {
        level: 'danger',
        headline: 'Dangerous link detected — do not open',
        reassurance: 'Pasting here is safe. Nothing was opened or run.',
        reasons: dangerReasons,
        nonWebScheme: true,
        isLocalAddress: false,
      };
    }
  }

  // Only inspect strings that look plausibly like URLs or domains (avoid nagging on random words)
  const hasExplicitHttp = /^https?:\/\//i.test(trimmed);
  const looksLikeDomain = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:[/:?#]|$)/.test(trimmed) || /^localhost(?:[:/]|$)/i.test(trimmed) || /^\d{1,3}(?:\.\d{1,3}){3}(?:[:/]|$)/.test(trimmed);
  if (!hasExplicitHttp && !looksLikeDomain) return empty;

  let parsed: URL;
  try {
    parsed = new URL(hasExplicitHttp ? trimmed : `https://${trimmed}`);
  } catch {
    return empty;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return empty;

  const host = parsed.hostname.toLowerCase();
  const baseHost = host.replace(/^www\./, '');
  const tld = baseHost.includes('.') ? baseHost.split('.').pop() ?? '' : '';

  // Danger signals
  if (parsed.username || parsed.password || trimmed.slice(hasExplicitHttp ? 8 : 0).split('/')[0].includes('@')) {
    dangerReasons.push(
      `Uses an "@" sign to disguise the real destination. It actually points to ${host}, not the text before "@".`
    );
  }

  if (isPrivateOrLocalHost(host)) {
    isLocalAddress = true;
    dangerReasons.push('Points to a private, local, or internal device address instead of a public website.');
  }

  if (hasNonAsciiOrPunycode(host)) {
    dangerReasons.push('Contains lookalike or international characters that scammers use to imitate trusted websites.');
  }

  // Inspect file extension in pathname
  const lastSegment = parsed.pathname.split('/').filter(Boolean).pop() ?? '';
  const decodedSegment = (() => {
    try {
      return decodeURIComponent(lastSegment).toLowerCase();
    } catch {
      return lastSegment.toLowerCase();
    }
  })();

  const dotParts = decodedSegment.split('.').filter(Boolean);
  if (dotParts.length >= 2) {
    const finalExt = dotParts[dotParts.length - 1];
    const prevExt = dotParts.length >= 3 ? dotParts[dotParts.length - 2] : '';

    if (EXECUTABLE_EXTENSIONS.has(finalExt)) {
      if (prevExt && DECOY_EXTENSIONS.has(prevExt)) {
        dangerReasons.push(
          `Disguised file name: ends in ".${finalExt}" (a program) hidden after ".${prevExt}" to trick you into opening it.`
        );
      } else {
        dangerReasons.push(
          `Links directly to a program or installer file (.${finalExt}). Running unknown files can infect your device.`
        );
      }
    }
  }

  const rawIp = isRawIpv4(host);
  if (rawIp && !isLocalAddress) {
    const pathLower = parsed.pathname.toLowerCase();
    if (/login|signin|verify|bank|account|password|update|wallet/.test(pathLower)) {
      dangerReasons.push('Uses a raw network number with a sign-in or account path—a strong phishing warning sign.');
    } else {
      cautionReasons.push('Uses a raw network number instead of a normal website name.');
    }
  }

  // Check for deceptive HTTP downgrade on explicit http:// links
  if (hasExplicitHttp && parsed.protocol === 'http:' && !isLocalAddress) {
    cautionReasons.push('Uses an unencrypted connection (http://). Avoid entering passwords or personal details.');
  }

  // Known ad interstitials / fake download gateways
  if (matchesHostList(host, KNOWN_AD_HOSTS)) {
    dangerReasons.push(`Routes through a known ad-redirect site (${baseHost}) that often displays pop-ups or fake download buttons.`);
  } else if (matchesHostList(host, KNOWN_SHORTENERS)) {
    cautionReasons.push(`Uses a link shortener (${baseHost}) that hides where you will actually land.`);
  }

  // Embedded redirect parameters
  for (const [key, value] of parsed.searchParams.entries()) {
    const lk = key.toLowerCase();
    const lv = value.trim();
    if (REDIRECT_PARAM_NAMES.has(lk) && (/^https?:\/\//i.test(lv) || /^%68%74%74%70/i.test(lv))) {
      cautionReasons.push('Contains a hidden second web address inside the link that may bounce you somewhere else.');
      break;
    }
    if (REDIRECT_PARAM_NAMES.has(lk) && /^aHR0c/i.test(lv)) {
      dangerReasons.push('Contains a disguised (encoded) forwarding web address inside the link.');
      break;
    }
  }

  if (RISKY_TLDS.has(tld)) {
    cautionReasons.push(`Uses a domain ending (.${tld}) commonly seen on spam, scam, or pop-up websites.`);
  }

  const labels = baseHost.split('.');
  if (!rawIp && labels.length >= 4) {
    cautionReasons.push('Uses many stacked subdomains, which can obscure the real website owner.');
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    cautionReasons.push(`Connects through an unusual port (:${parsed.port}) instead of standard web traffic.`);
  }

  if (trimmed.length > 220) {
    cautionReasons.push('This address is unusually long, which is sometimes used to hide tracking or forwarding details.');
  }

  if (dangerReasons.length > 0) {
    return {
      level: 'danger',
      headline: 'Danger alert — inspect with caution before opening',
      reassurance: 'Pasting here is safe. Nothing was opened or downloaded.',
      reasons: [...dangerReasons, ...cautionReasons],
      nonWebScheme,
      isLocalAddress,
    };
  }

  if (cautionReasons.length > 0) {
    return {
      level: 'caution',
      headline: 'Caution — review this link before clicking',
      reassurance: 'Click Analyze Link to check where it actually leads without visiting it yourself.',
      reasons: cautionReasons,
      nonWebScheme,
      isLocalAddress,
    };
  }

  return empty;
}
