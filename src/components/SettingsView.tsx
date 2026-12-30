import { Monitor, Moon, Sun, Trash2, Type } from 'lucide-react';
import type { ReadingSize, UserSettings } from '../types/inspector';

interface SettingsViewProps {
  settings: UserSettings;
  historyCount: number;
  onUpdate: (next: UserSettings) => void;
  onClearHistory: () => void;
}

export function SettingsView({
  settings,
  historyCount,
  onUpdate,
  onClearHistory,
}: SettingsViewProps) {
  const themeChoices: { key: UserSettings['theme']; label: string; icon: typeof Sun }[] = [
    { key: 'light', label: 'Light', icon: Sun },
    { key: 'dark', label: 'Dark', icon: Moon },
    { key: 'system', label: 'System', icon: Monitor },
  ];

  const sizeChoices: { key: ReadingSize; label: string; sample: string }[] = [
    { key: 'standard', label: 'Standard', sample: '16px' },
    { key: 'large', label: 'Large', sample: '18px' },
    { key: 'xlarge', label: 'Extra Large', sample: '20px' },
  ];

  return (
    <div className="max-w-2xl space-y-8">
      <div>
        <h1 className="text-xl sm:text-2xl font-semibold text-ink">Settings</h1>
        <p className="mt-1.5 text-sm text-ink-secondary">
          Customize how Link Detective looks and what gets checked by default. Saved locally in your browser.
        </p>
      </div>

      {/* Theme */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-ink">Appearance</h2>
          <p className="mt-0.5 text-sm text-ink-secondary">Choose light, dark, or match your device.</p>
        </div>

        <div className="flex flex-wrap gap-2">
          {themeChoices.map(({ key, label, icon: Icon }) => {
            const active = settings.theme === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => onUpdate({ ...settings, theme: key })}
                className={`inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg transition-colors duration-150 cursor-pointer ${
                  active
                    ? 'bg-accent text-surface'
                    : 'bg-canvas text-ink-secondary hover:text-ink hover:bg-surface-hover'
                }`}
              >
                <Icon className="h-4 w-4" aria-hidden="true" />
                {label}
              </button>
            );
          })}
        </div>
      </section>

      {/* Easy reading size for every age */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-4">
        <div className="flex items-start gap-2.5">
          <Type className="h-5 w-5 text-accent shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <h2 className="text-base font-semibold text-ink">Reading size</h2>
            <p className="mt-0.5 text-sm text-ink-secondary">
              Make text larger and easier to read on any screen.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          {sizeChoices.map(({ key, label, sample }) => {
            const active = settings.readingSize === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => onUpdate({ ...settings, readingSize: key })}
                className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium rounded-lg transition-colors duration-150 cursor-pointer ${
                  active
                    ? 'bg-accent text-surface'
                    : 'bg-canvas text-ink-secondary hover:text-ink hover:bg-surface-hover'
                }`}
              >
                <span>{label}</span>
                <span className={`text-xs ${active ? 'opacity-80' : 'text-ink-muted'}`}>
                  {sample}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Default inspection behavior */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-ink">Default checks</h2>
          <p className="mt-0.5 text-sm text-ink-secondary">
            These options run automatically each time you analyze a link.
          </p>
        </div>

        <div className="divide-y divide-rule">
          <label className="py-4 first:pt-0 flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-ink">Follow automatic page jumps</div>
              <p className="mt-0.5 text-xs text-ink-secondary leading-relaxed">
                Also traces meta-refresh jumps built into webpage headers.
              </p>
            </div>
            <input
              type="checkbox"
              checked={settings.followMetaRefresh}
              onChange={(e) => onUpdate({ ...settings, followMetaRefresh: e.target.checked })}
              className="mt-1 h-4 w-4 accent-accent shrink-0"
            />
          </label>

          <label className="py-4 flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-ink">Check hidden page scripts</div>
              <p className="mt-0.5 text-xs text-ink-secondary leading-relaxed">
                Scans inline scripts as plain text (never runs them) to spot disguised or redirect URLs.
              </p>
            </div>
            <input
              type="checkbox"
              checked={settings.includeScriptUrls}
              onChange={(e) => onUpdate({ ...settings, includeScriptUrls: e.target.checked })}
              className="mt-1 h-4 w-4 accent-accent shrink-0"
            />
          </label>

          <label className="py-4 last:pb-0 flex items-start justify-between gap-4 cursor-pointer">
            <div>
              <div className="text-sm font-medium text-ink">Verify download links safely</div>
              <p className="mt-0.5 text-xs text-ink-secondary leading-relaxed">
                Sends a lightweight header-only check (no file downloaded) to see real file type and size.
              </p>
            </div>
            <input
              type="checkbox"
              checked={settings.verifyDownloads}
              onChange={(e) => onUpdate({ ...settings, verifyDownloads: e.target.checked })}
              className="mt-1 h-4 w-4 accent-accent shrink-0"
            />
          </label>
        </div>
      </section>

      {/* Privacy & Data */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-ink">Local scan history</h2>
          <p className="mt-0.5 text-sm text-ink-secondary">
            {historyCount === 0
              ? 'No scans are stored in this browser.'
              : `${historyCount} saved scan${historyCount === 1 ? '' : 's'} stored locally in this browser.`}
          </p>
        </div>
        <button
          type="button"
          disabled={historyCount === 0}
          onClick={onClearHistory}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-risk-high bg-risk-high-bg hover:opacity-90 disabled:opacity-40 rounded-lg transition-opacity cursor-pointer whitespace-nowrap"
        >
          <Trash2 className="h-4 w-4" aria-hidden="true" />
          Clear history
        </button>
      </section>
    </div>
  );
}
