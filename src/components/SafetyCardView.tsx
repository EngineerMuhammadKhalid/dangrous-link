import {
  AlertTriangle,
  Copy,
  Download,
  Printer,
  Share2,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { formatRiskLabel, riskExplanation } from '../lib/format';
import type { ScanResult } from '../types/inspector';

interface SafetyCardViewProps {
  result: ScanResult | null;
  onCopy: (text: string, label?: string) => void;
  onGoToScanner: () => void;
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

function wrapText(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number
): string[] {
  const words = text.split(' ');
  const lines: string[] = [];
  let line = '';
  for (const word of words) {
    const test = line ? `${line} ${word}` : word;
    if (ctx.measureText(test).width > maxWidth && line) {
      lines.push(line);
      line = word;
    } else {
      line = test;
    }
  }
  if (line) lines.push(line);
  return lines;
}

export function SafetyCardView({ result, onCopy, onGoToScanner }: SafetyCardViewProps) {
  if (!result) {
    return (
      <div className="max-w-2xl space-y-6">
        <div className="space-y-2">
          <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-ink leading-tight">
            Safety Card
          </h1>
          <p className="text-base text-ink-secondary leading-relaxed">
            Turn any link report into a big, easy-to-read card you can share in a family chat or save as an image so everyone knows before they click.
          </p>
        </div>

        <section className="surface-elevated rounded-xl p-8 text-center space-y-4">
          <Share2 className="h-10 w-10 text-ink-muted mx-auto" aria-hidden="true" />
          <p className="text-lg font-semibold text-ink">No scanned link yet</p>
          <p className="text-base text-ink-secondary max-w-md mx-auto leading-relaxed">
            First check a link in the Link Scanner, then come back here to download or share its easy-reading safety card.
          </p>
          <button
            type="button"
            onClick={onGoToScanner}
            className="px-5 py-3 text-base font-semibold text-surface bg-accent hover:bg-accent-hover rounded-lg cursor-pointer"
          >
            Open Link Scanner
          </button>
        </section>
      </div>
    );
  }

  const verdictLabel =
    result.overallRiskLevel === 'high'
      ? 'DO NOT CLICK'
      : result.overallRiskLevel === 'caution'
        ? 'BE CAREFUL'
        : 'LOOKS OKAY SO FAR';

  const shareText = [
    `Link Safety Card — ${verdictLabel}`,
    `Link checked: ${result.inputUrl}`,
    `Actually goes to: ${result.finalHostname}`,
    `Redirects found: ${result.summary.redirectCount}`,
    `Hidden links found: ${result.summary.hiddenLinks}`,
    `Summary: ${riskExplanation(result.overallRiskLevel)}`,
    result.overallRiskReasons.length > 0
      ? `Main reason: ${result.overallRiskReasons[0]}`
      : '',
  ]
    .filter(Boolean)
    .join('\n');

  const handleDownloadPng = () => {
    const canvas = document.createElement('canvas');
    canvas.width = 1080;
    canvas.height = 720;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const palette =
      result.overallRiskLevel === 'high'
        ? { banner: '#b02020', soft: '#fbeeee', text: '#18181b', accent: '#b02020' }
        : result.overallRiskLevel === 'caution'
          ? { banner: '#9a4a08', soft: '#fcf3e8', text: '#18181b', accent: '#9a4a08' }
          : { banner: '#166534', soft: '#eef7f0', text: '#18181b', accent: '#166534' };

    // Background
    ctx.fillStyle = '#f6f5f1';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // Card surface
    drawRoundedRect(ctx, 48, 48, 984, 624, 28);
    ctx.fillStyle = '#ffffff';
    ctx.fill();

    // Top color bar
    drawRoundedRect(ctx, 48, 48, 984, 150, 28);
    ctx.fillStyle = palette.banner;
    ctx.fill();
    ctx.fillRect(48, 138, 984, 60);

    // Verdict heading
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 46px "Noto Sans", sans-serif';
    ctx.fillText(verdictLabel, 96, 128);
    ctx.font = '24px "Noto Sans", sans-serif';
    ctx.fillText('Link Detective — Easy Safety Summary', 96, 170);

    // Body info
    ctx.fillStyle = '#65656e';
    ctx.font = '600 20px "Noto Sans", sans-serif';
    ctx.fillText('ACTUALLY GOES TO', 96, 260);
    ctx.fillStyle = palette.text;
    ctx.font = 'bold 34px "Noto Sans", sans-serif';
    ctx.fillText(result.finalHostname.slice(0, 44), 96, 304);

    // Explanation
    ctx.fillStyle = '#4a4a52';
    ctx.font = '24px "Noto Sans", sans-serif';
    const lines = wrapText(ctx, riskExplanation(result.overallRiskLevel), 880).slice(0, 3);
    lines.forEach((line, idx) => ctx.fillText(line, 96, 366 + idx * 34));

    // Three plain stats boxes
    const stats = [
      { label: 'Redirects', value: String(result.summary.redirectCount) },
      { label: 'Hidden Links', value: String(result.summary.hiddenLinks) },
      { label: 'Risk Score', value: `${result.overallRiskScore} / 100` },
    ];
    stats.forEach((st, i) => {
      const bx = 96 + i * 304;
      drawRoundedRect(ctx, bx, 492, 276, 120, 18);
      ctx.fillStyle = palette.soft;
      ctx.fill();
      ctx.fillStyle = '#4a4a52';
      ctx.font = '600 20px "Noto Sans", sans-serif';
      ctx.fillText(st.label, bx + 28, 536);
      ctx.fillStyle = palette.accent;
      ctx.font = 'bold 36px "Noto Sans", sans-serif';
      ctx.fillText(st.value, bx + 28, 584);
    });

    // Footer
    ctx.fillStyle = '#65656e';
    ctx.font = '18px "Noto Sans", sans-serif';
    ctx.fillText(
      `Checked on ${new Date(result.scannedAt).toLocaleDateString()} — Share this card before anyone clicks.`,
      96,
      646
    );

    const link = document.createElement('a');
    link.download = `safety-card-${result.finalHostname.replace(/[^a-z0-9.-]/gi, '_')}.png`;
    link.href = canvas.toDataURL('image/png');
    link.click();
  };

  return (
    <div className="max-w-3xl space-y-8">
      <div className="space-y-2">
        <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-ink leading-tight">
          Safety Card
        </h1>
        <p className="text-base text-ink-secondary leading-relaxed max-w-[60ch]">
          A large-print warning card you can send to family, friends, or anyone in a group chat before they open this link.
        </p>
      </div>

      {/* Big readable card preview */}
      <article className="surface-elevated rounded-2xl overflow-hidden">
        <div
          className={`px-6 py-7 sm:px-8 text-surface ${
            result.overallRiskLevel === 'high'
              ? 'bg-risk-high'
              : result.overallRiskLevel === 'caution'
                ? 'bg-risk-caution'
                : 'bg-risk-low'
          }`}
        >
          <div className="flex items-center gap-3.5">
            {result.overallRiskLevel === 'high' ? (
              <ShieldAlert className="h-9 w-9 shrink-0" aria-hidden="true" />
            ) : result.overallRiskLevel === 'caution' ? (
              <AlertTriangle className="h-9 w-9 shrink-0" aria-hidden="true" />
            ) : (
              <ShieldCheck className="h-9 w-9 shrink-0" aria-hidden="true" />
            )}
            <div>
              <p className="text-2xl sm:text-3xl font-bold tracking-tight">{verdictLabel}</p>
              <p className="text-sm opacity-90">{formatRiskLabel(result.overallRiskLevel)}</p>
            </div>
          </div>
        </div>

        <div className="p-6 sm:p-8 space-y-6">
          <div className="space-y-1">
            <p className="text-sm font-medium text-ink-muted">This link really goes to</p>
            <p className="text-2xl font-semibold text-ink break-all">{result.finalHostname}</p>
            <p className="text-sm font-mono text-ink-muted break-all">{result.finalUrl}</p>
          </div>

          <p className="text-lg text-ink leading-relaxed">
            {riskExplanation(result.overallRiskLevel)}
          </p>

          <div className="grid grid-cols-3 gap-4">
            <div className="rounded-xl bg-canvas p-4">
              <p className="text-sm text-ink-muted">Redirects</p>
              <p className="text-2xl font-semibold text-ink tabular-nums">
                {result.summary.redirectCount}
              </p>
            </div>
            <div className="rounded-xl bg-canvas p-4">
              <p className="text-sm text-ink-muted">Hidden links</p>
              <p className="text-2xl font-semibold text-ink tabular-nums">
                {result.summary.hiddenLinks}
              </p>
            </div>
            <div className="rounded-xl bg-canvas p-4">
              <p className="text-sm text-ink-muted">Risk score</p>
              <p className="text-2xl font-semibold text-ink tabular-nums">
                {result.overallRiskScore}
              </p>
            </div>
          </div>

          {result.overallRiskReasons.length > 0 && (
            <div className="pt-4 border-t border-rule space-y-2">
              <p className="text-sm font-semibold text-ink">Why we gave this result:</p>
              <ul className="space-y-1.5 text-base text-ink-secondary leading-relaxed list-disc pl-5">
                {result.overallRiskReasons.slice(0, 3).map((reason, idx) => (
                  <li key={idx}>{reason}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </article>

      <div className="flex flex-wrap gap-3 no-print">
        <button
          type="button"
          onClick={handleDownloadPng}
          className="inline-flex items-center gap-2 px-5 py-3 text-base font-semibold text-surface bg-accent hover:bg-accent-hover rounded-lg cursor-pointer"
        >
          <Download className="h-5 w-5" aria-hidden="true" />
          Save as Image
        </button>
        <button
          type="button"
          onClick={() => onCopy(shareText, 'Safety message copied')}
          className="inline-flex items-center gap-2 px-5 py-3 text-base font-medium text-ink bg-surface hover:bg-surface-hover rounded-lg cursor-pointer"
        >
          <Copy className="h-5 w-5" aria-hidden="true" />
          Copy for Chat
        </button>
        <button
          type="button"
          onClick={() => window.print()}
          className="inline-flex items-center gap-2 px-5 py-3 text-base font-medium text-ink bg-surface hover:bg-surface-hover rounded-lg cursor-pointer"
        >
          <Printer className="h-5 w-5" aria-hidden="true" />
          Print Card
        </button>
      </div>
    </div>
  );
}
