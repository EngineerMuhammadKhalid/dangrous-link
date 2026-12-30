import { AlertTriangle, ShieldAlert, X } from 'lucide-react';
import type { UrlPreCheckResult } from '../lib/urlPreCheck';

interface DangerAlertSignProps {
  check: UrlPreCheckResult;
  onClear?: () => void;
  compact?: boolean;
}

export function DangerAlertSign({ check, onClear, compact = false }: DangerAlertSignProps) {
  if (check.level === 'none' || check.reasons.length === 0) return null;

  const isDanger = check.level === 'danger';
  const Icon = isDanger ? ShieldAlert : AlertTriangle;

  return (
    <div
      role="alert"
      aria-live="assertive"
      className={`rounded-xl border-l-4 ${
        isDanger
          ? 'bg-risk-high-bg border-risk-high text-risk-high'
          : 'bg-risk-caution-bg border-risk-caution text-risk-caution'
      } ${compact ? 'px-3.5 py-3' : 'px-4 py-3.5 sm:px-5 sm:py-4'}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0">
          <span
            aria-hidden="true"
            className={`shrink-0 mt-0.5 flex h-8 w-8 items-center justify-center rounded-lg ${
              isDanger ? 'bg-risk-high text-surface' : 'bg-risk-caution text-surface'
            }`}
          >
            <Icon className="h-4 w-4" />
          </span>

          <div className="min-w-0 space-y-1.5">
            <div className="space-y-0.5">
              <p className="text-sm font-semibold leading-snug text-ink">
                {check.headline}
              </p>
              <p className="text-xs text-ink-secondary">
                {check.reassurance}
              </p>
            </div>

            <ul className="space-y-1 pt-0.5 text-sm text-ink leading-relaxed list-disc pl-4">
              {check.reasons.map((reason, idx) => (
                <li key={idx}>{reason}</li>
              ))}
            </ul>
          </div>
        </div>

        {onClear && (
          <button
            type="button"
            onClick={onClear}
            className={`shrink-0 inline-flex items-center gap-1 rounded-md px-2.5 py-1.5 text-xs font-semibold transition-colors duration-150 cursor-pointer whitespace-nowrap ${
              isDanger
                ? 'bg-risk-high text-surface hover:opacity-90'
                : 'bg-surface text-ink hover:bg-surface-hover'
            }`}
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
            {isDanger ? 'Clear link' : 'Dismiss'}
          </button>
        )}
      </div>
    </div>
  );
}
