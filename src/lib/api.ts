const RAW_BASE = (import.meta.env.VITE_API_BASE_URL ?? '').trim().replace(/\/+$/, '');

export function getApiBaseUrl(): string {
  return RAW_BASE;
}

export function apiUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return RAW_BASE ? `${RAW_BASE}${normalizedPath}` : normalizedPath;
}

export function isMixedContentBlocked(): boolean {
  if (typeof window === 'undefined' || !RAW_BASE) return false;
  return window.location.protocol === 'https:' && /^http:\/\//i.test(RAW_BASE);
}

export function getApiErrorMessage(fallback: string): string {
  if (isMixedContentBlocked()) {
    return 'Your browser blocked a request from this HTTPS site to an HTTP backend (mixed content). Enable HTTPS on your EC2 backend (or proxy /api/*) and try again.';
  }
  return fallback;
}
