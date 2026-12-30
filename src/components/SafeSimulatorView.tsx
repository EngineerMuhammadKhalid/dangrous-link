import { AlertTriangle, Loader2, PlayCircle } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { apiUrl, getApiErrorMessage } from '../lib/api';
import type { PageButtonInfo, SimulationResult } from '../types/inspector';

interface SafeSimulatorViewProps {
  sourceDomain?: string;
  buttons: PageButtonInfo[];
}

export function SafeSimulatorView({ sourceDomain, buttons }: SafeSimulatorViewProps) {
  const [buttonLabel, setButtonLabel] = useState('Download Now');
  const [targetUrl, setTargetUrl] = useState('');
  const [isBlank, setIsBlank] = useState(false);
  const [hasPopupHint, setHasPopupHint] = useState(false);

  const [isRunning, setIsRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SimulationResult | null>(null);

  const runSimulation = async (payload: {
    buttonLabel: string;
    targetUrl: string;
    targetAttr?: string;
    hasOnclickPopup?: boolean;
  }) => {
    if (!payload.targetUrl.trim()) {
      setError('Choose a button below or paste a destination URL to simulate.');
      return;
    }
    setError(null);
    setIsRunning(true);
    try {
      const res = await fetch(apiUrl('/api/simulate-button'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...payload,
          sourceDomain,
        }),
      });
      const data = (await res.json()) as SimulationResult | { error?: string };
      if (!res.ok || 'error' in data) {
        setError('error' in data && data.error ? data.error : 'Simulation failed.');
        return;
      }
      setResult(data as SimulationResult);
    } catch {
      setError(getApiErrorMessage('Could not reach the simulator service.'));
    } finally {
      setIsRunning(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runSimulation({
      buttonLabel,
      targetUrl,
      targetAttr: isBlank ? '_blank' : undefined,
      hasOnclickPopup: hasPopupHint,
    });
  };

  const clickableButtons = buttons.filter((b) => Boolean(b.targetUrl)).slice(0, 12);

  return (
    <div className="space-y-8">
      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold text-ink">
            Safe Interaction Simulator
          </h1>
          <p className="mt-1.5 text-sm text-ink-secondary max-w-[64ch] leading-relaxed">
            Preview what happens if you click a button—without running scripts, submitting forms, downloading files, accepting permissions, or bypassing logins or CAPTCHAs.
          </p>
        </div>

        {clickableButtons.length > 0 && (
          <div className="space-y-2.5">
            <h2 className="text-xs font-semibold text-ink-muted">
              Buttons discovered on {sourceDomain || 'this page'}
            </h2>
            <div className="flex flex-wrap gap-2">
              {clickableButtons.map((btn, idx) => (
                <button
                  key={`${btn.text}-${idx}`}
                  type="button"
                  onClick={() => {
                    setButtonLabel(btn.text);
                    setTargetUrl(btn.targetUrl!);
                    void runSimulation({
                      buttonLabel: btn.text,
                      targetUrl: btn.targetUrl!,
                    });
                  }}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors duration-150 cursor-pointer ${
                    btn.isMisleading
                      ? 'bg-risk-high-bg text-risk-high hover:opacity-90'
                      : 'bg-canvas text-ink hover:bg-surface-hover'
                  }`}
                >
                  {btn.text}
                </button>
              ))}
            </div>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4 pt-2 border-t border-rule">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="space-y-1 text-xs">
              <span className="text-ink-muted block">Button label</span>
              <input
                type="text"
                value={buttonLabel}
                onChange={(e) => setButtonLabel(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-canvas rounded-md text-ink"
              />
            </label>
            <label className="space-y-1 text-xs sm:col-span-2">
              <span className="text-ink-muted block">Destination link</span>
              <input
                type="text"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://example.com"
                className="w-full px-3 py-2 text-sm font-mono bg-canvas rounded-md text-ink"
              />
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 text-xs text-ink-secondary">
            <div className="flex flex-wrap gap-5">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={isBlank}
                  onChange={(e) => setIsBlank(e.target.checked)}
                  className="accent-accent"
                />
                Opens in a new tab
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={hasPopupHint}
                  onChange={(e) => setHasPopupHint(e.target.checked)}
                  className="accent-accent"
                />
                Includes pop-up click script
              </label>
            </div>

            <button
              type="submit"
              disabled={isRunning}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-surface bg-accent hover:bg-accent-hover disabled:opacity-60 rounded-lg transition-colors duration-150 cursor-pointer"
            >
              {isRunning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  Simulating…
                </>
              ) : (
                <>
                  <PlayCircle className="h-4 w-4" aria-hidden="true" />
                  Simulate click
                </>
              )}
            </button>
          </div>
        </form>

        {error && (
          <div role="alert" className="flex items-start gap-2.5 px-4 py-3 text-sm text-risk-high bg-risk-high-bg rounded-lg">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
            <p>{error}</p>
          </div>
        )}
      </section>

      {result && (
        <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
          <div
            className={`rounded-xl p-5 ${
              result.verdict === 'danger' || result.verdict === 'blocked'
                ? 'bg-risk-high-bg text-risk-high'
                : result.verdict === 'caution'
                  ? 'bg-risk-caution-bg text-risk-caution'
                  : 'bg-risk-low-bg text-risk-low'
            }`}
          >
            <div className="text-xs font-semibold uppercase tracking-wide opacity-80">
              Simulation for &ldquo;{result.buttonLabel}&rdquo;
            </div>
            <p className="mt-1 text-base font-semibold text-ink">{result.summary}</p>
          </div>

          <ol className="space-y-3">
            {result.events.map((ev) => (
              <li key={ev.step} className="rounded-lg bg-canvas p-4 space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-ink">
                    Step {ev.step}: {ev.title}
                  </span>
                  <span
                    className={`font-medium capitalize ${
                      ev.kind === 'observed' ? 'text-accent' : 'text-risk-caution'
                    }`}
                  >
                    {ev.kind === 'observed' ? 'Observed' : 'Predicted'}
                  </span>
                </div>
                <p className="text-sm text-ink-secondary leading-relaxed">{ev.detail}</p>
                {ev.url && (
                  <p className="text-xs font-mono text-ink-muted break-all">{ev.url}</p>
                )}
              </li>
            ))}
          </ol>

          <p className="pt-3 border-t border-rule text-xs text-ink-muted leading-relaxed">
            {result.limitationsNote}
          </p>
        </section>
      )}
    </div>
  );
}
