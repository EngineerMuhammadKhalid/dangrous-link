import { preCheckPastedUrl, type UrlPreCheckResult } from './urlPreCheck';

interface KnownBrand {
  name: string;
  token: string;
  domains: string[];
}

const KNOWN_BRANDS: KnownBrand[] = [
  { name: 'PayPal', token: 'paypal', domains: ['paypal.com', 'paypal.me'] },
  { name: 'Google', token: 'google', domains: ['google.com', 'gmail.com', 'youtube.com', 'accounts.google.com'] },
  { name: 'Apple', token: 'apple', domains: ['apple.com', 'icloud.com'] },
  { name: 'iCloud', token: 'icloud', domains: ['icloud.com', 'apple.com'] },
  { name: 'Microsoft', token: 'microsoft', domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
  { name: 'Amazon', token: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amzn.to'] },
  { name: 'Netflix', token: 'netflix', domains: ['netflix.com'] },
  { name: 'Facebook', token: 'facebook', domains: ['facebook.com', 'fb.com', 'meta.com'] },
  { name: 'Instagram', token: 'instagram', domains: ['instagram.com'] },
  { name: 'WhatsApp', token: 'whatsapp', domains: ['whatsapp.com', 'wa.me'] },
  { name: 'DHL', token: 'dhl', domains: ['dhl.com'] },
  { name: 'FedEx', token: 'fedex', domains: ['fedex.com'] },
  { name: 'UPS', token: 'ups', domains: ['ups.com'] },
  { name: 'USPS', token: 'usps', domains: ['usps.com'] },
  { name: 'Chase Bank', token: 'chase', domains: ['chase.com'] },
  { name: 'Bank of America', token: 'bankofamerica', domains: ['bankofamerica.com', 'bofa.com'] },
  { name: 'Wells Fargo', token: 'wellsfargo', domains: ['wellsfargo.com'] },
  { name: 'Coinbase', token: 'coinbase', domains: ['coinbase.com'] },
  { name: 'Binance', token: 'binance', domains: ['binance.com'] },
  { name: 'Dropbox', token: 'dropbox', domains: ['dropbox.com'] },
  { name: 'Steam', token: 'steam', domains: ['steampowered.com', 'steamcommunity.com'] },
  { name: 'Telegram', token: 'telegram', domains: ['telegram.org', 't.me'] },
];

const LOGIN_WORDS = [
  'login',
  'log-in',
  'signin',
  'sign-in',
  'verify',
  'verification',
  'secure',
  'account',
  'update',
  'password',
  'reset',
  'unlock',
  'confirm',
  'billing',
  'payment',
  'suspended',
];

function normalizeLookalikes(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/!/g, 'i')
    .replace(/\$/g, 's')
    .replace(/5/g, 's')
    .replace(/3/g, 'e')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function isOfficialDomain(host: string, brand: KnownBrand): boolean {
  const clean = host.toLowerCase().replace(/^www\./, '');
  return brand.domains.some((d) => clean === d || clean.endsWith(`.${d}`));
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  const row: number[] = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = i - 1;
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const temp = row[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return row[b.length];
}

export interface BrandCheckResult {
  level: 'clear' | 'caution' | 'danger';
  hostname: string;
  headline: string;
  explanation: string;
  suspectedBrand: string | null;
  officialDomain: string | null;
  hasLoginPromptWord: boolean;
  reasons: string[];
  advice: string;
}

export function checkBrandImpersonation(rawUrl: string): BrandCheckResult | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  const hasScheme = /^https?:\/\//i.test(trimmed);
  let parsed: URL;
  try {
    parsed = new URL(hasScheme ? trimmed : `https://${trimmed}`);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

  const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return null;

  const mainLabel = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
  const fullNormalized = normalizeLookalikes(host.replace(/\./g, ''));
  const labelNormalized = normalizeLookalikes(mainLabel);
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedLoginWords = LOGIN_WORDS.filter((w) => pathAndQuery.includes(w) || host.includes(w));
  const hasLoginPromptWord = matchedLoginWords.length > 0;
  const hasPunycode = host.includes('xn--') || /[^\x00-\x7F]/.test(host);

  const reasons: string[] = [];
  let suspectedBrand: string | null = null;
  let officialDomain: string | null = null;
  let level: BrandCheckResult['level'] = 'clear';

  for (const brand of KNOWN_BRANDS) {
    if (isOfficialDomain(host, brand)) {
      return {
        level: 'clear',
        hostname: host,
        headline: `Matches the official ${brand.name} website`,
        explanation: `The domain "${host}" belongs to the real ${brand.name} web address (${brand.domains[0]}).`,
        suspectedBrand: brand.name,
        officialDomain: brand.domains[0],
        hasLoginPromptWord,
        reasons: ['The website name itself matches the official company domain.'],
        advice: 'Even on an official site, double-check the address bar before entering your password.',
      };
    }

    // 1. Brand token appears in a subdomain or hyphenated name (e.g. paypal-verify.example.com)
    if (host.includes(brand.token)) {
      suspectedBrand = brand.name;
      officialDomain = brand.domains[0];
      level = 'danger';
      reasons.push(
        `Includes "${brand.name}" inside an unrelated website name (${host}). Official ${brand.name} links end in ${brand.domains[0]}.`
      );
      break;
    }

    // 2. Character-swap trick (e.g. paypa1, amaz0n, rnicrosoft)
    if (brand.token.length >= 5 && (labelNormalized.includes(brand.token) || fullNormalized.includes(brand.token))) {
      suspectedBrand = brand.name;
      officialDomain = brand.domains[0];
      level = 'danger';
      reasons.push(
        `Uses number or letter swaps (like 0 instead of o, or 1 instead of l) to look like ${brand.name}.`
      );
      break;
    }

    // 3. Single-character typo lookalike (e.g. paypol, netflx)
    if (brand.token.length >= 5) {
      const dist = levenshtein(labelNormalized, brand.token);
      if (dist > 0 && dist <= 1 && Math.abs(labelNormalized.length - brand.token.length) <= 1) {
        suspectedBrand = brand.name;
        officialDomain = brand.domains[0];
        level = 'danger';
        reasons.push(
          `Spelled almost identically to "${brand.name}" (${mainLabel} vs ${brand.token})—a common fake website trick.`
        );
        break;
      }
    }
  }

  if (hasPunycode) {
    level = 'danger';
    reasons.push(
      'Contains international lookalike letters that can make a fake website look like a real brand.'
    );
  }

  if (hasLoginPromptWord && suspectedBrand) {
    reasons.push(
      `Also includes account/sign-in words (${matchedLoginWords.slice(0, 3).join(', ')}) — strong fake login page sign.`
    );
  } else if (hasLoginPromptWord && level === 'clear' && (parts.length >= 4 || parsed.protocol === 'http:')) {
    level = 'caution';
    reasons.push(
      `Contains account or sign-in wording (${matchedLoginWords.slice(0, 3).join(', ')}) on an unusual or unencrypted address.`
    );
  }

  if (level === 'danger') {
    return {
      level,
      hostname: host,
      headline: suspectedBrand
        ? `Possible fake ${suspectedBrand} website`
        : 'Possible lookalike or fake login link',
      explanation: suspectedBrand
        ? `This link looks like it wants to be ${suspectedBrand} (${officialDomain}), but it actually takes you to ${host}.`
        : `This address contains visual tricks often used to imitate trusted websites.`,
      suspectedBrand,
      officialDomain,
      hasLoginPromptWord,
      reasons,
      advice: suspectedBrand
        ? `Do not sign in here. Type ${officialDomain} yourself into your browser instead.`
        : 'Do not enter passwords, one-time codes, or card details on this site.',
    };
  }

  if (level === 'caution') {
    return {
      level,
      hostname: host,
      headline: 'Check carefully before signing in',
      explanation: `No well-known brand imitation was found, but the address has sign-in words on an unusual link.`,
      suspectedBrand: null,
      officialDomain: null,
      hasLoginPromptWord,
      reasons,
      advice: 'Only sign in if you were expecting this exact link from someone you trust.',
    };
  }

  return {
    level: 'clear',
    hostname: host,
    headline: 'No obvious brand imitation found',
    explanation: `The website name "${host}" does not appear to mimic any common bank, delivery service, or major brand we check.`,
    suspectedBrand: null,
    officialDomain: null,
    hasLoginPromptWord,
    reasons: [
      'This does not guarantee the website is safe—always run a full Link Scan before opening unfamiliar links.',
    ],
    advice: 'Take a quick moment to confirm you recognize the sender before clicking.',
  };
}

export interface MessageFlag {
  title: string;
  explanation: string;
  severity: 'caution' | 'danger';
  matchedPhrase: string;
}

export interface ExtractedMessageLink {
  url: string;
  preCheck: UrlPreCheckResult;
  brandCheck: BrandCheckResult | null;
}

export interface MessageAnalysisResult {
  verdict: 'looks-okay' | 'be-careful' | 'likely-scam';
  headline: string;
  summary: string;
  advice: string[];
  links: ExtractedMessageLink[];
  flags: MessageFlag[];
}

const SCAM_PATTERNS: {
  title: string;
  explanation: string;
  severity: 'caution' | 'danger';
  regex: RegExp;
}[] = [
  {
    title: 'Urgent pressure or threat',
    explanation: 'Scammers rush you so you click before thinking calmly.',
    severity: 'danger',
    regex: /\b(urgent|immediately|act now|within 24 hours|account (?:will be |has been )?suspended|locked|terminated|final notice|last warning|expire today)\b/i,
  },
  {
    title: 'Asks for code, PIN, or password',
    explanation: 'Real banks and companies will never ask you to send a secret sign-in code through a text message.',
    severity: 'danger',
    regex: /\b(one[- ]time password|otp|verification code|security code|share your (?:code|pin|password)|enter your password|confirm your (?:pin|ssn|social security))\b/i,
  },
  {
    title: 'Fake delivery or small fee request',
    explanation: 'Common scam claiming a package is held until you pay a tiny fee on a fake site.',
    severity: 'danger',
    regex: /\b(package (?:held|on hold|paused)|delivery (?:failed|attempt)|customs fee|redelivery fee|incomplete address|claim your parcel)\b/i,
  },
  {
    title: 'Money, prize, or refund lure',
    explanation: 'Unexpected prizes, tax refunds, or gift cards are almost always traps to steal info or money.',
    severity: 'danger',
    regex: /\b(you(?:'ve| have)? won|congratulations.*(?:prize|winner|iphone|gift)|unclaimed refund|tax refund|claim (?:your )?(?:reward|bonus|cash)|gift card)\b/i,
  },
  {
    title: 'Asks for bank, card, or crypto payment',
    explanation: 'Be very cautious whenever an unexpected message asks for payment details.',
    severity: 'danger',
    regex: /\b(update (?:your )?(?:payment|billing|card)|verify (?:your )?bank|wire transfer|bitcoin|crypto wallet|unpaid invoice)\b/i,
  },
  {
    title: 'Generic greeting or secrecy request',
    explanation: 'Scammers often send mass messages without your real name or tell you not to tell anyone.',
    severity: 'caution',
    regex: /\b(dear (?:customer|user|valued member|account holder)|do not tell anyone|keep this confidential|reply yes to confirm)\b/i,
  },
];

export function extractUrlsFromText(text: string): string[] {
  const regex = /(?:https?:\/\/[^\s<>"{}|\\^`\[\]]+|www\.[^\s<>"{}|\\^`\[\]]+\.[a-zA-Z]{2,}(?:\/[^\s<>"{}|\\^`\[\]]*)?)/gi;
  const matches = text.match(regex) ?? [];
  const cleaned = matches.map((raw) => raw.replace(/[.,;:!?)'"]+$/, ''));
  return Array.from(new Set(cleaned)).slice(0, 12);
}

export function analyzeMessageText(message: string): MessageAnalysisResult {
  const trimmed = message.trim();
  const urls = extractUrlsFromText(trimmed);

  const links: ExtractedMessageLink[] = urls.map((url) => ({
    url,
    preCheck: preCheckPastedUrl(url),
    brandCheck: checkBrandImpersonation(url),
  }));

  const flags: MessageFlag[] = [];
  for (const pattern of SCAM_PATTERNS) {
    const match = trimmed.match(pattern.regex);
    if (match) {
      flags.push({
        title: pattern.title,
        explanation: pattern.explanation,
        severity: pattern.severity,
        matchedPhrase: match[0],
      });
    }
  }

  const hasDangerLink = links.some(
    (l) => l.preCheck.level === 'danger' || l.brandCheck?.level === 'danger'
  );
  const hasCautionLink = links.some(
    (l) => l.preCheck.level === 'caution' || l.brandCheck?.level === 'caution'
  );
  const dangerFlagCount = flags.filter((f) => f.severity === 'danger').length;

  let verdict: MessageAnalysisResult['verdict'] = 'looks-okay';
  if (hasDangerLink || dangerFlagCount >= 2 || (dangerFlagCount >= 1 && links.length > 0)) {
    verdict = 'likely-scam';
  } else if (dangerFlagCount >= 1 || flags.length > 0 || hasCautionLink) {
    verdict = 'be-careful';
  }

  const headline =
    verdict === 'likely-scam'
      ? 'Strong scam warning signs found'
      : verdict === 'be-careful'
        ? 'Pause and check before replying or clicking'
        : 'No obvious scam phrases or dangerous links found';

  const summary =
    verdict === 'likely-scam'
      ? 'This message mixes risky wording or suspicious links commonly used in scams.'
      : verdict === 'be-careful'
        ? 'A few details deserve a quick double-check before you trust this message.'
        : 'We did not spot classic scam wording here—still verify the sender if you do not know them.';

  const advice =
    verdict === 'likely-scam'
      ? [
          'Do not tap any links inside this message.',
          'Do not reply with personal details, codes, or payments.',
          'If it claims to be from a bank or company, open their official app or call the number on your card.',
        ]
      : verdict === 'be-careful'
        ? [
            'Check the sender phone number or email address carefully.',
            'Use the Check button below to inspect each link safely without visiting it.',
          ]
        : [
            'If anything still feels unusual, ask a trusted friend or family member for a second opinion.',
          ];

  return {
    verdict,
    headline,
    summary,
    advice,
    links,
    flags,
  };
}
