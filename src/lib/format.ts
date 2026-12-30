import type { HopType, LinkCategory, RiskLevel, VerificationStatus } from '../types/inspector';

export function formatRelativeTime(isoDate: string): string {
  const ts = new Date(isoDate).getTime();
  if (Number.isNaN(ts)) return '';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 604800) return `${Math.floor(diffSec / 86400)}d ago`;
  return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function formatLatency(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)} sec`;
  return `${Math.max(1, Math.round(ms))} ms`;
}

export function formatFileSize(bytes: number | null): string {
  if (bytes === null || bytes < 0) return 'Unknown size';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatRiskLabel(level: RiskLevel): string {
  switch (level) {
    case 'high':
      return 'Potentially dangerous';
    case 'caution':
      return 'Be careful';
    default:
      return 'No obvious issues';
  }
}

export function shortRiskLabel(level: RiskLevel): string {
  switch (level) {
    case 'high':
      return 'Dangerous';
    case 'caution':
      return 'Be careful';
    default:
      return 'Safe';
  }
}

export function riskExplanation(level: RiskLevel): string {
  switch (level) {
    case 'high':
      return 'This destination may be unsafe. Avoid downloading files until you verify it.';
    case 'caution':
      return 'Some redirects, hidden links, or unusual signals were found. Take a closer look before clicking.';
    default:
      return 'No obvious issues were detected, though a clean result does not guarantee a website is safe.';
  }
}

export function riskTextClass(level: RiskLevel): string {
  switch (level) {
    case 'high':
      return 'text-risk-high';
    case 'caution':
      return 'text-risk-caution';
    default:
      return 'text-risk-low';
  }
}

export function riskSurfaceClass(level: RiskLevel): string {
  switch (level) {
    case 'high':
      return 'bg-risk-high-bg text-risk-high';
    case 'caution':
      return 'bg-risk-caution-bg text-risk-caution';
    default:
      return 'bg-risk-low-bg text-risk-low';
  }
}

export function verificationLabel(status: VerificationStatus): string {
  switch (status) {
    case 'verified':
      return 'Verified';
    case 'observed':
      return 'Observed on page';
    case 'inferred':
      return 'Inferred from link/code';
    default:
      return 'Blocked';
  }
}

export function formatCategoryLabel(category: LinkCategory): string {
  switch (category) {
    case 'hidden':
      return 'Hidden link';
    case 'redirect-hint':
      return 'Possible redirect';
    case 'iframe':
      return 'Embedded frame';
    case 'script':
      return 'Script link';
    case 'form':
      return 'Form target';
    case 'download':
      return 'Download link';
    case 'external':
      return 'Outside website';
    default:
      return 'Same website';
  }
}

export function plainHopHeadline(type: HopType, index: number, total: number): string {
  if (type === 'blocked') return 'Blocked before visiting';
  if (total === 1) return 'Went straight to this website';
  if (index === 1 && type !== 'final') return 'This website automatically sent you to another website';
  if (type === 'meta-refresh') return 'This page automatically jumped you to another website';
  if (type === 'http-3xx') return 'This website forwarded you onward';
  return 'Final destination where you land';
}

export function plainDetectionLabel(method: string): string {
  const m = method.toLowerCase();
  if (m.includes('image link')) return 'Image link';
  if (m.includes('display:none') || m.includes('visibility:hidden') || m.includes('hidden attr') || m.includes('d-none')) {
    return 'Hidden from view';
  }
  if (m.includes('opacity:0') || m.includes('font-size:0') || m.includes('width:0') || m.includes('height:0') || m.includes('off-screen') || m.includes('clip:rect') || m.includes('text-indent')) {
    return 'Invisible or moved off screen';
  }
  if (m.includes('empty link')) return 'Blank clickable link';
  if (m.includes('area href')) return 'Invisible image overlay';
  if (m.includes('meta refresh')) return 'Automatic page jump';
  if (m.includes('base64') && m.includes('param')) return 'Encoded forwarding parameter';
  if (m.includes('query')) return 'Forwarding link in web address';
  if (m.includes('atob')) return 'Encoded text inside page code';
  if (m.includes('window.location') || m.includes('window.open')) return 'Automatic jump in page code';
  if (m.includes('inline <script>')) return 'Address found in page code';
  if (m.includes('iframe') || m.includes('frame')) return 'Embedded frame';
  if (m.includes('tiny frame')) return 'Tiny hidden embedded frame';
  if (m.includes('form action')) return 'Form submission target';
  if (m.includes('input type="hidden"')) return 'Hidden form field';
  if (m.includes('data-')) return 'Hidden button attribute';
  if (m.includes('<a href>')) return 'Regular clickable link';
  return method;
}

export function plainRiskSummary(reason: string): string {
  const r = reason.toLowerCase();
  if (r.includes('standard navigable link')) {
    return 'No obvious issues detected on this link.';
  }
  if (r.includes('executable/non-web scheme')) {
    return 'Tries to run code instead of opening a normal website.';
  }
  if (r.includes('different domain than its real destination')) {
    return 'This link points to a different website than its displayed text.';
  }
  if (r.includes('button label suggests a download')) {
    return 'Button promises a download or stream, but leads to a shortener or detour site.';
  }
  if (r.includes('punycode') || r.includes('unicode')) {
    return 'Uses lookalike or international characters that can imitate a trusted website.';
  }
  if (r.includes('executable or installer')) {
    return 'This destination may download a program or installer to your device.';
  }
  if (r.includes('compressed archive')) {
    return 'Points to a compressed archive file (.zip, .rar, .7z).';
  }
  if (r.includes('raw ip address')) {
    return 'Uses a raw network number instead of a normal website name.';
  }
  if (r.includes('visually hidden or cloaked')) {
    return 'Hidden on the page so visitors cannot see it before clicking.';
  }
  if (r.includes('base64-encoded redirect')) {
    return 'Hides a forwarding website inside encoded text.';
  }
  if (r.includes('embedded redirect parameter')) {
    return 'Carries a second website address inside the link to bounce you onward.';
  }
  if (r.includes('url shortener')) {
    return 'Uses a shortener that hides the final destination until opened.';
  }
  if (r.includes('meta-refresh or script redirect')) {
    return 'Can automatically send you to another website.';
  }
  if (r.includes('downgrades from https')) {
    return 'Switches from an encrypted connection to an unencrypted one.';
  }
  if (r.includes('third-party domain inside an iframe')) {
    return 'This embedded frame loads content from outside the original website.';
  }
  if (r.includes('submits form data')) {
    return 'This form sends information outside the original website.';
  }
  if (r.includes('frequently abused domain extension')) {
    return 'Uses a website ending frequently seen on spam or pop-up sites.';
  }
  if (r.includes('non-standard port')) {
    return 'Connects through an unusual port instead of standard web traffic.';
  }
  if (r.includes('deeply nested subdomain')) {
    return 'Uses many layered website names that can confuse visitors.';
  }
  if (r.includes('unusually long url')) {
    return 'Very long address that can hide tracking or forwarding parameters.';
  }
  return reason;
}

export function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function truncateMiddle(str: string, maxLen = 68): string {
  if (str.length <= maxLen) return str;
  const keepStart = Math.floor(maxLen * 0.62);
  const keepEnd = Math.max(8, maxLen - keepStart - 1);
  return `${str.slice(0, keepStart)}…${str.slice(str.length - keepEnd)}`;
}
