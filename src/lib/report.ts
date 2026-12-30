import type { ScanResult } from '../types/inspector';
import { formatFileSize, formatRiskLabel } from './format';

export function buildTextReport(result: ScanResult): string {
  const lines: string[] = [
    'Link Detective — Scan Report',
    `Scanned: ${new Date(result.scannedAt).toLocaleString()}`,
    `Original URL: ${result.inputUrl}`,
    `Final destination: ${result.finalUrl}`,
    `Safety result: ${formatRiskLabel(result.overallRiskLevel)} (${result.overallRiskScore}/100)`,
    '',
    'Summary:',
    `- Redirects followed: ${result.summary.redirectCount} (${result.summary.totalHops} stops)`,
    `- Links discovered: ${result.summary.totalLinks}`,
    `- Hidden links: ${result.summary.hiddenLinks}`,
    `- External websites: ${result.summary.externalDomains}`,
    `- Download links: ${result.summary.downloadCount} (${result.summary.verifiedDirectDownloads} verified direct files)`,
    `- Blocked requests: ${result.summary.blockedCount}`,
    `- Broken links: ${result.summary.brokenCount}`,
    '',
    'Redirect journey:',
    ...result.hops.map(
      (h) => `  ${h.index}. [${h.verificationStatus.toUpperCase()}] ${h.hostname} (${h.statusCode || 'blocked'}) — ${h.url}`
    ),
  ];

  if (result.overallRiskReasons.length > 0) {
    lines.push('', 'Safety notes:', ...result.overallRiskReasons.map((r) => `- ${r}`));
  }

  if (result.downloads.length > 0) {
    lines.push(
      '',
      'Download links found:',
      ...result.downloads.map(
        (d) =>
          `- ${d.fileName} (${d.extension}${d.fileSizeBytes ? `, ${formatFileSize(d.fileSizeBytes)}` : ''}) [${d.destinationKind}] — ${d.url}`
      )
    );
  }

  lines.push('', 'Note: A clean result does not guarantee a website is safe.');
  return lines.join('\n');
}

export function downloadFile(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function exportScanJson(result: ScanResult): void {
  const slug = result.finalHostname.replace(/[^a-z0-9.-]/gi, '_').slice(0, 40) || 'report';
  downloadFile(JSON.stringify(result, null, 2), `link-detective-${slug}.json`, 'application/json');
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function exportRedirectMapSvg(result: ScanResult): void {
  const nodeWidth = 460;
  const nodeHeight = 76;
  const gap = 36;
  const padX = 40;
  const padY = 48;
  const totalWidth = nodeWidth + padX * 2;
  const totalHeight = padY * 2 + 44 + result.hops.length * nodeHeight + Math.max(0, result.hops.length - 1) * gap;

  const nodesSvg = result.hops
    .map((hop, idx) => {
      const y = padY + 44 + idx * (nodeHeight + gap);
      const isLast = idx === result.hops.length - 1;
      const isBlocked = hop.type === 'blocked' || hop.verificationStatus === 'blocked';
      const fill = isBlocked ? '#fbeeee' : isLast ? '#e9f2f1' : '#ffffff';
      const stroke = isBlocked ? '#b02020' : isLast ? '#0f5c56' : '#c9c4b9';
      const badge = isBlocked
        ? 'BLOCKED'
        : isLast
          ? 'FINAL DESTINATION'
          : idx === 0
            ? 'START'
            : hop.changedDomain
              ? 'EXTERNAL REDIRECT'
              : 'REDIRECT';
      const badgeColor = isBlocked ? '#b02020' : isLast ? '#0f5c56' : hop.changedDomain ? '#9a4a08' : '#4a4a52';
      const shortUrl = hop.url.length > 58 ? `${hop.url.slice(0, 55)}...` : hop.url;

      const arrow = isLast
        ? ''
        : `<line x1="${totalWidth / 2}" y1="${y + nodeHeight}" x2="${totalWidth / 2}" y2="${y + nodeHeight + gap - 6}" stroke="#65656e" stroke-width="1.5" />
           <polygon points="${totalWidth / 2 - 5},${y + nodeHeight + gap - 8} ${totalWidth / 2 + 5},${y + nodeHeight + gap - 8} ${totalWidth / 2},${y + nodeHeight + gap}" fill="#65656e" />`;

      return `
        <rect x="${padX}" y="${y}" width="${nodeWidth}" height="${nodeHeight}" rx="10" fill="${fill}" stroke="${stroke}" stroke-width="1.5" />
        <text x="${padX + 16}" y="${y + 22}" font-family="Noto Sans, sans-serif" font-size="11" font-weight="600" fill="${badgeColor}">${escapeXml(`${hop.index}. ${badge}`)}</text>
        <text x="${padX + nodeWidth - 16}" y="${y + 22}" text-anchor="end" font-family="Noto Sans, sans-serif" font-size="11" fill="#65656e">${escapeXml(hop.statusCode ? `Status ${hop.statusCode}` : 'Blocked')}</text>
        <text x="${padX + 16}" y="${y + 44}" font-family="Noto Sans, sans-serif" font-size="14" font-weight="600" fill="#18181b">${escapeXml(hop.hostname)}</text>
        <text x="${padX + 16}" y="${y + 62}" font-family="Noto Sans, sans-serif" font-size="11" fill="#65656e">${escapeXml(shortUrl)}</text>
        ${arrow}
      `;
    })
    .join('\n');

  const svg = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="${totalHeight}" viewBox="0 0 ${totalWidth} ${totalHeight}">
  <rect width="${totalWidth}" height="${totalHeight}" fill="#f6f5f1" />
  <text x="${padX}" y="${padY}" font-family="Noto Sans, sans-serif" font-size="20" font-weight="600" fill="#18181b">Link Detective — Redirect Map</text>
  <text x="${padX}" y="${padY + 20}" font-family="Noto Sans, sans-serif" font-size="12" fill="#65656e">${escapeXml(result.finalHostname)} · ${result.summary.totalHops} stops · ${formatRiskLabel(result.overallRiskLevel)}</text>
  ${nodesSvg}
</svg>`;

  const slug = result.finalHostname.replace(/[^a-z0-9.-]/gi, '_').slice(0, 40) || 'map';
  downloadFile(svg, `redirect-map-${slug}.svg`, 'image/svg+xml;charset=utf-8');
}
