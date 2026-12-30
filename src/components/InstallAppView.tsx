import { CheckCircle2, Download, Share2, Smartphone, Wifi, WifiOff } from 'lucide-react';
import { useEffect, useState } from 'react';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
}

export function useOnlineStatus(): boolean {
  const [isOnline, setIsOnline] = useState(
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );

  useEffect(() => {
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  return isOnline;
}

export function usePWAInstall() {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [isInstalled, setIsInstalled] = useState(false);
  const [isIOS, setIsIOS] = useState(false);

  useEffect(() => {
    const isStandalone =
      window.matchMedia('(display-mode: standalone)').matches ||
      (window.navigator as unknown as { standalone?: boolean }).standalone === true;
    setIsInstalled(isStandalone);

    const ua = window.navigator.userAgent.toLowerCase();
    setIsIOS(/iphone|ipad|ipod/.test(ua));

    const handleBeforeInstall = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e as BeforeInstallPromptEvent);
    };
    const handleInstalled = () => {
      setIsInstalled(true);
      setDeferredPrompt(null);
    };

    window.addEventListener('beforeinstallprompt', handleBeforeInstall);
    window.addEventListener('appinstalled', handleInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', handleBeforeInstall);
      window.removeEventListener('appinstalled', handleInstalled);
    };
  }, []);

  const install = async () => {
    if (!deferredPrompt) return false;
    await deferredPrompt.prompt();
    const { outcome } = await deferredPrompt.userChoice;
    if (outcome === 'accepted') {
      setIsInstalled(true);
      setDeferredPrompt(null);
      return true;
    }
    return false;
  };

  return {
    isInstallable: Boolean(deferredPrompt),
    isInstalled,
    isIOS,
    install,
  };
}

export function InstallAppView() {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const isOnline = useOnlineStatus();

  return (
    <div className="max-w-3xl space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-ink leading-tight">
          Install App on Your Phone
        </h1>
        <p className="text-base text-ink-secondary leading-relaxed max-w-[60ch]">
          Add Link Detective to your phone or computer home screen so it is always one tap away when you receive a suspicious link.
        </p>
      </div>

      {/* Connection status */}
      <section className="surface-elevated rounded-xl p-6 flex items-center gap-3.5">
        {isOnline ? (
          <>
            <Wifi className="h-6 w-6 text-risk-low shrink-0" aria-hidden="true" />
            <p className="text-base text-ink">
              <strong className="font-semibold">You are online.</strong> Live link checks and domain checks are ready.
            </p>
          </>
        ) : (
          <>
            <WifiOff className="h-6 w-6 text-risk-caution shrink-0" aria-hidden="true" />
            <p className="text-base text-ink">
              <strong className="font-semibold">You are offline.</strong> Saved scan history and instant paste checks still work.
            </p>
          </>
        )}
      </section>

      {/* Install card */}
      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-5">
        <div className="flex items-start gap-3.5">
          <Smartphone className="h-7 w-7 text-accent shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1">
            <h2 className="text-lg font-semibold text-ink">
              {isInstalled ? 'Already installed on this device' : 'Add to home screen'}
            </h2>
            <p className="text-base text-ink-secondary leading-relaxed">
              {isInstalled
                ? 'Link Detective is open in app mode. You can launch it directly from your home screen anytime.'
                : 'Runs like a simple, clean app without needing an app store download.'}
            </p>
          </div>
        </div>

        {!isInstalled && isInstallable && (
          <button
            type="button"
            onClick={() => void install()}
            className="inline-flex items-center gap-2 px-6 py-3.5 text-base font-semibold text-surface bg-accent hover:bg-accent-hover rounded-lg cursor-pointer"
          >
            <Download className="h-5 w-5" aria-hidden="true" />
            Install Link Detective
          </button>
        )}

        {!isInstalled && (
          <div className="grid sm:grid-cols-2 gap-4 pt-2">
            <div className={`rounded-xl p-5 space-y-2 ${isIOS ? 'bg-accent-soft' : 'bg-canvas'}`}>
              <h3 className="text-base font-semibold text-ink">On iPhone or iPad (Safari)</h3>
              <ol className="space-y-1.5 text-base text-ink-secondary leading-relaxed list-decimal pl-5">
                <li>Tap the <strong>Share</strong> button at the bottom of Safari.</li>
                <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
                <li>Tap <strong>Add</strong> in the top corner.</li>
              </ol>
            </div>

            <div className={`rounded-xl p-5 space-y-2 ${!isIOS ? 'bg-accent-soft' : 'bg-canvas'}`}>
              <h3 className="text-base font-semibold text-ink">On Android (Chrome)</h3>
              <ol className="space-y-1.5 text-base text-ink-secondary leading-relaxed list-decimal pl-5">
                <li>Tap the <strong>three dots menu</strong> in Chrome.</li>
                <li>Tap <strong>Install app</strong> or <strong>Add to Home screen</strong>.</li>
                <li>Once installed, you can share links from texts straight into Link Detective.</li>
              </ol>
            </div>
          </div>
        )}
      </section>

      <section className="surface-elevated rounded-xl p-6 sm:p-8 space-y-3">
        <div className="flex items-center gap-2 text-ink">
          <Share2 className="h-5 w-5 text-accent" aria-hidden="true" />
          <h2 className="text-lg font-semibold">Direct share support</h2>
        </div>
        <p className="text-base text-ink-secondary leading-relaxed">
          Link Detective includes a web app manifest with Share Target support. On supported Android phones, once installed, you can tap <strong>Share → Link Detective</strong> from a message or browser to check a link immediately without copying and pasting.
        </p>
        <p className="text-sm text-ink-muted flex items-start gap-2">
          <CheckCircle2 className="h-4 w-4 text-accent shrink-0 mt-0.5" aria-hidden="true" />
          Your existing root <code>/sw.js</code> file was kept untouched.
        </p>
      </section>
    </div>
  );
}
