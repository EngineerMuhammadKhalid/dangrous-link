import crypto from 'node:crypto';
import type { PlainSeverity } from './adDetector.ts';

export type GuardVerdict =
  | 'SAFE_INDICATORS'
  | 'SUSPICIOUS'
  | 'MALICIOUS'
  | 'UNKNOWN'
  | 'BLOCKED';

export interface ArchiveEntryInfo {
  name: string;
  compressedSize: number;
  uncompressedSize: number;
  isDangerous: boolean;
}

export interface FileScanResult {
  fileName: string;
  declaredMimeType: string;
  detectedFormat: string;
  detectedExtension: string;
  extensionMismatch: boolean;
  sizeBytes: number;
  sha256: string;
  scannedAt: string;
  verdict: GuardVerdict;
  verdictHeadline: string;
  verdictExplanation: string;
  digitalSignatureNote: string;
  characteristics: {
    title: string;
    severity: PlainSeverity;
    what: string;
    why: string;
    nextStep: string;
  }[];
  archiveSummary?: {
    totalEntries: number;
    suspiciousEntries: number;
    isApkLike: boolean;
    hasZipBombRatio: boolean;
    sampleEntries: ArchiveEntryInfo[];
  };
  externalChecks: {
    provider: 'VirusTotal' | 'Google Safe Browsing' | 'ClamAV';
    status: 'not-configured' | 'consent-required' | 'clean' | 'flagged' | 'unknown' | 'error';
    summary: string;
    detections?: number;
    totalEngines?: number;
  }[];
}

export interface ThreatCheckResult {
  configured: {
    virusTotal: boolean;
    googleSafeBrowsing: boolean;
    clamAv: boolean;
  };
  verdict: GuardVerdict;
  summary: string;
  providers: {
    provider: 'VirusTotal' | 'Google Safe Browsing' | 'ClamAV';
    status: 'not-configured' | 'clean' | 'flagged' | 'unknown' | 'error';
    summary: string;
  }[];
}

const DANGEROUS_EXTS = ['.exe', '.msi', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse', '.wsf', '.hta', '.apk', '.jar', '.pif', '.com'];

function detectMagicFormat(buf: Buffer): { format: string; ext: string; isExec: boolean } {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return { format: 'Windows Executable (PE / EXE / DLL / MSI)', ext: 'EXE', isExec: true };
  }
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return { format: 'Linux Executable (ELF)', ext: 'ELF', isExec: true };
  }
  if (buf.length >= 4 && buf[0] === 0xfe && buf[1] === 0xed && buf[2] === 0xfa && (buf[3] === 0xce || buf[3] === 0xcf)) {
    return { format: 'macOS Executable (Mach-O)', ext: 'MACHO', isExec: true };
  }
  if (buf.length >= 4 && buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) {
    return { format: 'PDF Document', ext: 'PDF', isExec: false };
  }
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05)) {
    return { format: 'ZIP-based Archive / Package (ZIP, APK, DOCX, XLSX, JAR)', ext: 'ZIP', isExec: false };
  }
  if (buf.length >= 6 && buf[0] === 0x52 && buf[1] === 0x61 && buf[2] === 0x72 && buf[3] === 0x21) {
    return { format: 'RAR Archive', ext: 'RAR', isExec: false };
  }
  if (buf.length >= 6 && buf[0] === 0x37 && buf[1] === 0x7a && buf[2] === 0xbc && buf[3] === 0xaf && buf[4] === 0x27 && buf[5] === 0x1c) {
    return { format: '7-Zip Archive', ext: '7Z', isExec: false };
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return { format: 'GZIP Compressed File', ext: 'GZ', isExec: false };
  }
  if (buf.length >= 4 && buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3) {
    return { format: 'Matroska Video / Audio (MKV / WebM)', ext: 'MKV', isExec: false };
  }
  if (buf.length >= 12 && buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    return { format: 'MP4 / MOV Media Container', ext: 'MP4', isExec: false };
  }
  if (buf.length >= 3 && buf.subarray(0, 3).toString('ascii') === 'ID3') {
    return { format: 'MP3 Audio File', ext: 'MP3', isExec: false };
  }
  if (buf.length >= 32774 && buf.subarray(32769, 32774).toString('ascii') === 'CD001') {
    return { format: 'ISO Disc Image', ext: 'ISO', isExec: false };
  }
  if (buf.length >= 8 && buf[0] === 0xd0 && buf[1] === 0xcf && buf[2] === 0x11 && buf[3] === 0xe0) {
    return { format: 'Legacy Microsoft Office / MSI Compound File', ext: 'MSI/DOC', isExec: false };
  }
  return { format: 'Unrecognized / Generic Data', ext: 'UNKNOWN', isExec: false };
}

// Safe central-directory-only ZIP parser — NEVER decompresses entries (immune to zip bombs)
function inspectZipCentralDirectory(buf: Buffer): {
  totalEntries: number;
  suspiciousEntries: number;
  isApkLike: boolean;
  hasSignatureFile: boolean;
  hasZipBombRatio: boolean;
  sampleEntries: ArchiveEntryInfo[];
} | null {
  if (buf.length < 22) return null;
  const searchStart = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= searchStart; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) return null;

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (cdOffset >= buf.length) return null;

  let ptr = cdOffset;
  let suspiciousEntries = 0;
  let isApkLike = false;
  let hasSignatureFile = false;
  let hasZipBombRatio = false;
  const sampleEntries: ArchiveEntryInfo[] = [];

  const limit = Math.min(totalEntries, 250);
  for (let i = 0; i < limit; i++) {
    if (ptr + 46 > buf.length) break;
    if (buf.readUInt32LE(ptr) !== 0x02014b50) break;

    const compressedSize = buf.readUInt32LE(ptr + 20);
    const uncompressedSize = buf.readUInt32LE(ptr + 24);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);

    if (ptr + 46 + nameLen > buf.length) break;
    const name = buf.subarray(ptr + 46, ptr + 46 + nameLen).toString('utf-8');
    const lowerName = name.toLowerCase();

    if (lowerName === 'androidmanifest.xml') isApkLike = true;
    if (/^meta-inf\/.+\.(rsa|dsa|ec|sf)$/.test(lowerName)) hasSignatureFile = true;

    const isDangerous = DANGEROUS_EXTS.some((ext) => lowerName.endsWith(ext));
    if (isDangerous) suspiciousEntries += 1;

    if (compressedSize > 0 && uncompressedSize / compressedSize > 100 && uncompressedSize > 5 * 1024 * 1024) {
      hasZipBombRatio = true;
    }

    if (sampleEntries.length < 30) {
      sampleEntries.push({
        name: name.slice(0, 120),
        compressedSize,
        uncompressedSize,
        isDangerous,
      });
    }

    ptr += 46 + nameLen + extraLen + commentLen;
  }

  return {
    totalEntries,
    suspiciousEntries,
    isApkLike,
    hasSignatureFile,
    hasZipBombRatio,
    sampleEntries,
  };
}

function checkPeSignaturePresence(buf: Buffer): boolean {
  try {
    if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) return false;
    const peOffset = buf.readUInt32LE(0x3c);
    if (peOffset + 24 > buf.length) return false;
    if (buf.readUInt32LE(peOffset) !== 0x00004550) return false;
    const optHeaderOffset = peOffset + 24;
    if (optHeaderOffset + 2 > buf.length) return false;
    const magic = buf.readUInt16LE(optHeaderOffset);
    // Data directory entry #4 (Security / Certificate Table) offset
    const certDirOffset = magic === 0x20b ? optHeaderOffset + 112 + 32 : optHeaderOffset + 96 + 32;
    if (certDirOffset + 8 > buf.length) return false;
    const certAddr = buf.readUInt32LE(certDirOffset);
    const certSize = buf.readUInt32LE(certDirOffset + 4);
    return certAddr > 0 && certSize > 0;
  } catch {
    return false;
  }
}

export async function lookupVirusTotalHash(sha256: string): Promise<{
  status: 'not-configured' | 'clean' | 'flagged' | 'unknown' | 'error';
  summary: string;
  detections?: number;
  totalEngines?: number;
}> {
  const apiKey = (process.env.VIRUSTOTAL_API_KEY ?? '').trim();
  if (!apiKey) {
    return {
      status: 'not-configured',
      summary: 'VirusTotal API key is not configured on this server. Only local file checks were run.',
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    const res = await fetch(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(sha256)}`, {
      headers: { 'x-apikey': apiKey },
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.status === 404) {
      return {
        status: 'unknown',
        summary: 'VirusTotal has no prior record for this file hash (file was not uploaded).',
      };
    }
    if (!res.ok) {
      return {
        status: 'error',
        summary: `VirusTotal hash lookup returned status ${res.status}.`,
      };
    }
    const json = (await res.json()) as {
      data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number; undetected?: number } } };
    };
    const stats = json.data?.attributes?.last_analysis_stats;
    if (!stats) {
      return { status: 'unknown', summary: 'No engine statistics returned by VirusTotal.' };
    }
    const flagged = (stats.malicious ?? 0) + (stats.suspicious ?? 0);
    const total = flagged + (stats.harmless ?? 0) + (stats.undetected ?? 0);
    if (flagged > 0) {
      return {
        status: 'flagged',
        detections: flagged,
        totalEngines: total,
        summary: `${flagged} of ${total} VirusTotal engines flagged this file hash.`,
      };
    }
    return {
      status: 'clean',
      detections: 0,
      totalEngines: total,
      summary: `0 of ${total} VirusTotal engines flagged this file hash.`,
    };
  } catch {
    return {
      status: 'error',
      summary: 'Could not reach VirusTotal right now.',
    };
  }
}

export async function checkUrlThreatReputation(url: string): Promise<ThreatCheckResult> {
  const gsbKey = (process.env.GOOGLE_SAFE_BROWSING_API_KEY ?? '').trim();
  const vtKey = (process.env.VIRUSTOTAL_API_KEY ?? '').trim();
  const providers: ThreatCheckResult['providers'] = [];

  let anyFlagged = false;
  let anyClean = false;

  if (!gsbKey) {
    providers.push({
      provider: 'Google Safe Browsing',
      status: 'not-configured',
      summary: 'Not configured on this server (add GOOGLE_SAFE_BROWSING_API_KEY to enable live URL reputation checks).',
    });
  } else {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 7000);
      const res = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(gsbKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            client: { clientId: 'link-detective', clientVersion: '1.0' },
            threatInfo: {
              threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url }],
            },
          }),
        }
      );
      clearTimeout(timer);
      if (!res.ok) {
        providers.push({
          provider: 'Google Safe Browsing',
          status: 'error',
          summary: `Reputation check returned status ${res.status}.`,
        });
      } else {
        const data = (await res.json()) as { matches?: { threatType?: string }[] };
        if (data.matches && data.matches.length > 0) {
          anyFlagged = true;
          providers.push({
            provider: 'Google Safe Browsing',
            status: 'flagged',
            summary: `Flagged for ${data.matches.map((m) => m.threatType || 'threat').join(', ')}.`,
          });
        } else {
          anyClean = true;
          providers.push({
            provider: 'Google Safe Browsing',
            status: 'clean',
            summary: 'No current matches in Google Safe Browsing.',
          });
        }
      }
    } catch {
      providers.push({
        provider: 'Google Safe Browsing',
        status: 'error',
        summary: 'Could not reach Google Safe Browsing.',
      });
    }
  }

  providers.push({
    provider: 'VirusTotal',
    status: vtKey ? 'unknown' : 'not-configured',
    summary: vtKey
      ? 'Ready for explicit user-consented SHA-256 hash lookups in Download Guard.'
      : 'Not configured on this server (add VIRUSTOTAL_API_KEY to enable hash lookups).',
  });

  providers.push({
    provider: 'ClamAV',
    status: 'not-configured',
    summary: 'No isolated ClamAV worker daemon is connected in this environment.',
  });

  const verdict: GuardVerdict = anyFlagged
    ? 'MALICIOUS'
    : anyClean
      ? 'SAFE_INDICATORS'
      : 'UNKNOWN';

  return {
    configured: {
      virusTotal: Boolean(vtKey),
      googleSafeBrowsing: Boolean(gsbKey),
      clamAv: false,
    },
    verdict,
    summary: anyFlagged
      ? 'Known threat indicators were returned by external reputation checks.'
      : anyClean
        ? 'No matches in configured reputation services. This is not a guarantee of safety.'
        : 'External reputation services are not configured yet; status is Unknown.',
    providers,
  };
}

export async function scanUploadedFile(input: {
  fileName: string;
  declaredMimeType: string;
  buffer: Buffer;
  consentExternalHashLookup: boolean;
}): Promise<FileScanResult> {
  const sha256 = crypto.createHash('sha256').update(input.buffer).digest('hex');
  const magic = detectMagicFormat(input.buffer);
  const extFromName = (input.fileName.split('.').pop() ?? '').trim().toUpperCase();
  const characteristics: FileScanResult['characteristics'] = [];
  let suspiciousScore = 0;
  let maliciousFlag = false;

  // Check extension mismatch (e.g., invoice.pdf that starts with MZ executable bytes)
  const compatibleZipExts = new Set(['ZIP', 'APK', 'DOCX', 'XLSX', 'PPTX', 'JAR', 'EPUB', 'ODT', 'ODS']);
  const compatibleMp4Exts = new Set(['MP4', 'MOV', 'M4A', 'M4V', '3GP']);
  const compatibleMkvExts = new Set(['MKV', 'WEBM']);
  let extensionMismatch = false;

  if (magic.ext === 'EXE' && !['EXE', 'DLL', 'MSI', 'SYS', 'SCR', 'COM'].includes(extFromName)) {
    extensionMismatch = true;
    suspiciousScore += 60;
    characteristics.push({
      title: 'Disguised program file detected',
      severity: 'danger',
      what: `This file is named ".${extFromName || 'unknown'}", but its actual bytes belong to a Windows program (EXE/DLL).`,
      why: 'Attackers frequently rename malware to look like a PDF, movie, or invoice.',
      nextStep: 'Do not open or run this file. Delete it unless you know for certain why it is disguised.',
    });
  } else if (magic.ext === 'ZIP' && extFromName && !compatibleZipExts.has(extFromName)) {
    extensionMismatch = true;
    suspiciousScore += 25;
    characteristics.push({
      title: 'File name does not match actual archive format',
      severity: 'caution',
      what: `Named ".${extFromName}" but actually contains a ZIP-format archive.`,
      why: 'Mismatched formats can hide unexpected contents.',
      nextStep: 'Double-check who sent this file before opening it.',
    });
  } else if (magic.ext === 'MP4' && extFromName && !compatibleMp4Exts.has(extFromName)) {
    extensionMismatch = true;
  } else if (magic.ext === 'MKV' && extFromName && !compatibleMkvExts.has(extFromName)) {
    extensionMismatch = true;
  }

  // Flag direct executables
  if (magic.isExec) {
    suspiciousScore += 25;
    characteristics.push({
      title: 'Executable program file',
      severity: 'caution',
      what: `This file can run code directly on your device (${magic.format}).`,
      why: 'Unlike videos or PDFs, running an unknown program can install malware or change system settings.',
      nextStep: 'Only run programs downloaded directly from the official software maker.',
    });
  }

  // Digital signature indicator
  let digitalSignatureNote = 'No digital signature information checked for this file type.';
  if (magic.ext === 'EXE') {
    const hasPeSig = checkPeSignaturePresence(input.buffer);
    digitalSignatureNote = hasPeSig
      ? 'Signature data block is present in the executable header (certificate trust chain not verified locally).'
      : 'No embedded digital signature detected in this executable.';
    if (!hasPeSig) {
      suspiciousScore += 20;
      characteristics.push({
        title: 'Unsigned executable',
        severity: 'caution',
        what: 'This program does not contain an embedded publisher signature.',
        why: 'Most reputable software makers digitally sign installers so you can verify who built them.',
        nextStep: 'Avoid installing unsigned programs from unfamiliar download sites.',
      });
    }
  }

  // Archive inspection (central directory ONLY — never decompresses)
  let archiveSummary: FileScanResult['archiveSummary'] | undefined;
  if (magic.ext === 'ZIP') {
    const zipInfo = inspectZipCentralDirectory(input.buffer);
    if (zipInfo) {
      archiveSummary = {
        totalEntries: zipInfo.totalEntries,
        suspiciousEntries: zipInfo.suspiciousEntries,
        isApkLike: zipInfo.isApkLike,
        hasZipBombRatio: zipInfo.hasZipBombRatio,
        sampleEntries: zipInfo.sampleEntries,
      };
      if (zipInfo.isApkLike) {
        digitalSignatureNote = zipInfo.hasSignatureFile
          ? 'Android APK structure detected with signing files present (signature trust chain not verified locally).'
          : 'Android APK structure detected with no signing metadata found.';
        if (!zipInfo.hasSignatureFile) suspiciousScore += 25;
      }
      if (zipInfo.hasZipBombRatio) {
        suspiciousScore += 50;
        characteristics.push({
          title: 'Possible compression bomb archive',
          severity: 'danger',
          what: 'One or more files inside this archive claim to expand more than 100× their compressed size.',
          why: 'Crafted archives can fill up disk space or freeze software when unpacked.',
          nextStep: 'Do not extract this archive.',
        });
      }
      if (zipInfo.suspiciousEntries > 0) {
        suspiciousScore += 30;
        characteristics.push({
          title: `Contains ${zipInfo.suspiciousEntries} runnable file${zipInfo.suspiciousEntries === 1 ? '' : 's'} inside`,
          severity: 'caution',
          what: `This archive includes ${zipInfo.suspiciousEntries} program, script, or installer file(s) without extracting them.`,
          why: 'Video or document downloads should not secretly bundle executables or scripts.',
          nextStep: 'Review the internal file list below and avoid running unexpected scripts or installers.',
        });
      }
    }
  }

  // PDF structural inspection (inert byte scan)
  if (magic.ext === 'PDF') {
    const textSample = input.buffer.subarray(0, Math.min(input.buffer.length, 2 * 1024 * 1024)).toString('latin1');
    const hasJs = /\/(?:JavaScript|JS)\b/.test(textSample);
    const hasAutoAction = /\/(?:OpenAction|AA)\b/.test(textSample);
    const hasLaunch = /\/Launch\b/.test(textSample);
    const hasEmbedded = /\/EmbeddedFile\b/.test(textSample);

    if (hasJs || hasLaunch) {
      suspiciousScore += 35;
      characteristics.push({
        title: 'PDF contains active script or launch instructions',
        severity: 'danger',
        what: `Detected ${[hasJs ? 'embedded JavaScript' : '', hasLaunch ? 'external launch command' : ''].filter(Boolean).join(' and ')} inside this PDF.`,
        why: 'Normal reading PDFs rarely need hidden scripts or commands that launch other programs.',
        nextStep: 'Open this document only in a restricted viewer, or skip it if unexpected.',
      });
    } else if (hasAutoAction || hasEmbedded) {
      suspiciousScore += 18;
      characteristics.push({
        title: 'PDF contains automatic actions or attached files',
        severity: 'caution',
        what: `Detected ${[hasAutoAction ? 'automatic open actions' : '', hasEmbedded ? 'embedded attachments' : ''].filter(Boolean).join(' and ')} inside this PDF.`,
        why: 'Extra attachments or auto-actions can hide secondary payloads.',
        nextStep: 'Do not open embedded attachments from an untrusted sender.',
      });
    }
  }

  // External checks (explicit user consent gate for VirusTotal SHA-256 hash lookup)
  const externalChecks: FileScanResult['externalChecks'] = [];
  const vtConfigured = Boolean((process.env.VIRUSTOTAL_API_KEY ?? '').trim());

  if (!vtConfigured) {
    externalChecks.push({
      provider: 'VirusTotal',
      status: 'not-configured',
      summary: 'No VirusTotal API key configured on this server. File stayed strictly local.',
    });
  } else if (!input.consentExternalHashLookup) {
    externalChecks.push({
      provider: 'VirusTotal',
      status: 'consent-required',
      summary: 'Enable consent to check this file’s SHA-256 hash against VirusTotal (file contents are never uploaded).',
    });
  } else {
    const vt = await lookupVirusTotalHash(sha256);
    externalChecks.push({ provider: 'VirusTotal', ...vt });
    if (vt.status === 'flagged') {
      maliciousFlag = true;
      suspiciousScore = 100;
    }
  }

  externalChecks.push({
    provider: 'ClamAV',
    status: 'not-configured',
    summary: 'No isolated ClamAV worker daemon is connected in this environment.',
  });

  // Determine honest Download Guard verdict (never equate unknown with safe!)
  let verdict: GuardVerdict;
  let verdictHeadline: string;
  let verdictExplanation: string;

  if (maliciousFlag) {
    verdict = 'MALICIOUS';
    verdictHeadline = 'Known malware indicators have been detected.';
    verdictExplanation = 'At least one threat-intelligence engine flagged this file hash. Do not open or run it.';
  } else if (suspiciousScore >= 25) {
    verdict = 'SUSPICIOUS';
    verdictHeadline = 'Some security indicators require attention.';
    verdictExplanation = 'Local file inspection found traits commonly associated with disguised, risky, or unwanted files.';
  } else if (!vtConfigured && characteristics.length === 0) {
    verdict = 'UNKNOWN';
    verdictHeadline = 'Insufficient information to determine safety.';
    verdictExplanation = 'No obvious local red flags were spotted, but live antivirus reputation engines are not connected here.';
  } else {
    verdict = 'SAFE_INDICATORS';
    verdictHeadline = 'No known threats detected by the available checks.';
    verdictExplanation = 'This is not a guarantee of safety—always verify the source before opening downloaded files.';
  }

  return {
    fileName: input.fileName.slice(0, 140),
    declaredMimeType: input.declaredMimeType || 'application/octet-stream',
    detectedFormat: magic.format,
    detectedExtension: magic.ext,
    extensionMismatch,
    sizeBytes: input.buffer.length,
    sha256,
    scannedAt: new Date().toISOString(),
    verdict,
    verdictHeadline,
    verdictExplanation,
    digitalSignatureNote,
    characteristics,
    archiveSummary,
    externalChecks,
  };
}
