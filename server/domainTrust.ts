import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { DomainTrustResult } from '../src/types/inspector.ts';
import { isBlockedIp, normalizeInputUrl, SafetyError, validateTargetUrl } from './safety.ts';

function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  if (net.isIP(clean) !== 0) return clean;
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;

  // Handle common multi-part public suffixes
  const lastTwo = parts.slice(-2).join('.');
  const multiSuffixes = new Set([
    'co.uk',
    'org.uk',
    'ac.uk',
    'gov.uk',
    'com.au',
    'net.au',
    'org.au',
    'co.in',
    'net.in',
    'org.in',
    'co.jp',
    'or.jp',
    'co.nz',
    'com.br',
    'com.mx',
    'co.za',
    'com.sg',
  ]);
  if (multiSuffixes.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function formatAgeLabel(days: number | null): string {
  if (days === null || days < 0) return 'Unknown age';
  if (days === 0) return 'Created today';
  if (days === 1) return '1 day old';
  if (days < 30) return `${days} days old`;
  if (days < 365) {
    const months = Math.floor(days / 30);
    return months === 1 ? 'About 1 month old' : `About ${months} months old`;
  }
  const years = Math.floor(days / 365);
  return years === 1 ? 'Over 1 year old' : `Over ${years} years old`;
}

async function inspectSslCertificate(
  pinnedAddress: string,
  pinnedFamily: number,
  hostname: string,
  port: number
): Promise<Omit<DomainTrustResult['ssl'], 'usesHttps'>> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: Omit<DomainTrustResult['ssl'], 'usesHttps'>) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect(
      {
        host: pinnedAddress,
        port,
        servername: net.isIP(hostname) === 0 ? hostname : undefined,
        rejectUnauthorized: false,
        lookup: (_h, opts, cb) => {
          if (opts && typeof opts === 'object' && 'all' in opts && opts.all) {
            cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
          } else {
            cb(null, pinnedAddress, pinnedFamily);
          }
        },
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const authError = socket.authorizationError;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            finish({
              available: false,
              valid: false,
              issuer: null,
              subject: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              hostnameMatches: false,
              note: 'No security certificate was sent by this website.',
            });
            return;
          }

          const issuerOrg =
            (Array.isArray(cert.issuer?.O) ? cert.issuer.O[0] : cert.issuer?.O) ||
            (Array.isArray(cert.issuer?.CN) ? cert.issuer.CN[0] : cert.issuer?.CN) ||
            'Unknown issuer';
          const subjectName =
            (Array.isArray(cert.subject?.CN) ? cert.subject.CN[0] : cert.subject?.CN) || hostname;

          const validFromDate = cert.valid_from ? new Date(cert.valid_from) : null;
          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const now = Date.now();

          const daysRemaining =
            validToDate && !Number.isNaN(validToDate.getTime())
              ? Math.floor((validToDate.getTime() - now) / (1000 * 60 * 60 * 24))
              : null;

          const hostCheckError = tls.checkServerIdentity(hostname, cert);
          const hostnameMatches = !hostCheckError;
          const isValid = authorized && hostnameMatches && (daysRemaining === null || daysRemaining >= 0);

          let note = 'Valid HTTPS security certificate verified.';
          if (!hostnameMatches) {
            note = 'The certificate name does not match this website address.';
          } else if (daysRemaining !== null && daysRemaining < 0) {
            note = 'This website certificate has expired.';
          } else if (!authorized) {
            note = `Certificate could not be fully verified (${String(authError || 'untrusted issuer')}).`;
          } else if (daysRemaining !== null && daysRemaining < 14) {
            note = `Certificate is valid but expires soon (${daysRemaining} day${daysRemaining === 1 ? '' : 's'} left).`;
          }

          finish({
            available: true,
            valid: isValid,
            issuer: issuerOrg,
            subject: subjectName,
            validFrom: validFromDate && !Number.isNaN(validFromDate.getTime()) ? validFromDate.toISOString() : null,
            validTo: validToDate && !Number.isNaN(validToDate.getTime()) ? validToDate.toISOString() : null,
            daysRemaining,
            hostnameMatches,
            note,
          });
        } catch {
          socket.destroy();
          finish({
            available: false,
            valid: null,
            issuer: null,
            subject: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            hostnameMatches: null,
            note: 'Could not read the HTTPS certificate details.',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      finish({
        available: false,
        valid: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        hostnameMatches: null,
        note: 'Timed out while checking the HTTPS certificate.',
      });
    });

    socket.on('error', () => {
      socket.destroy();
      finish({
        available: false,
        valid: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        hostnameMatches: null,
        note: 'Could not establish a secure HTTPS connection to read its certificate.',
      });
    });
  });
}

async function fetchRdapRegistration(domain: string): Promise<DomainTrustResult['registration']> {
  const unavailable = (note: string): DomainTrustResult['registration'] => ({
    available: false,
    registrar: null,
    createdDate: null,
    updatedDate: null,
    expiresDate: null,
    ageDays: null,
    ageLabel: 'Unknown age',
    isVeryNew: false,
    source: 'unavailable',
    note,
  });

  if (net.isIP(domain) !== 0) {
    return unavailable('This link uses a raw IP number instead of a registered website name.');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5500);

  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json, application/json' },
    });

    if (!res.ok) {
      return unavailable('Public registration records were not available for this website ending.');
    }

    const data = (await res.json()) as {
      events?: { eventAction?: string; eventDate?: string }[];
      entities?: {
        roles?: string[];
        vcardArray?: unknown[];
      }[];
    };

    const events = Array.isArray(data.events) ? data.events : [];
    const createdEvent = events.find((e) => e.eventAction === 'registration');
    const updatedEvent = events.find((e) => e.eventAction === 'last changed' || e.eventAction === 'last update of RDAP database');
    const expiresEvent = events.find((e) => e.eventAction === 'expiration');

    let registrar: string | null = null;
    if (Array.isArray(data.entities)) {
      const regEntity = data.entities.find((en) => Array.isArray(en.roles) && en.roles.includes('registrar'));
      if (regEntity && Array.isArray(regEntity.vcardArray) && Array.isArray(regEntity.vcardArray[1])) {
        const rows = regEntity.vcardArray[1] as unknown[];
        const fnRow = rows.find((r) => Array.isArray(r) && r[0] === 'fn');
        if (Array.isArray(fnRow) && typeof fnRow[3] === 'string') {
          registrar = fnRow[3].trim();
        }
      }
    }

    const createdDate = createdEvent?.eventDate ? new Date(createdEvent.eventDate) : null;
    const updatedDate = updatedEvent?.eventDate ? new Date(updatedEvent.eventDate) : null;
    const expiresDate = expiresEvent?.eventDate ? new Date(expiresEvent.eventDate) : null;

    const validCreated = createdDate && !Number.isNaN(createdDate.getTime()) ? createdDate : null;
    const ageDays = validCreated
      ? Math.max(0, Math.floor((Date.now() - validCreated.getTime()) / (1000 * 60 * 60 * 24)))
      : null;

    const isVeryNew = ageDays !== null && ageDays < 30;
    let note = 'Public registration details retrieved via ICANN RDAP.';
    if (isVeryNew) {
      note = 'This website was registered less than 30 days ago. Be extra cautious with brand-new sites.';
    } else if (ageDays !== null && ageDays < 180) {
      note = 'This website is fairly new (under 6 months old).';
    } else if (ageDays !== null && ageDays >= 365) {
      note = 'This domain has been registered for over a year. (Age alone does not guarantee safety.)';
    }

    return {
      available: Boolean(validCreated || registrar),
      registrar,
      createdDate: validCreated ? validCreated.toISOString() : null,
      updatedDate: updatedDate && !Number.isNaN(updatedDate.getTime()) ? updatedDate.toISOString() : null,
      expiresDate: expiresDate && !Number.isNaN(expiresDate.getTime()) ? expiresDate.toISOString() : null,
      ageDays,
      ageLabel: formatAgeLabel(ageDays),
      isVeryNew,
      source: validCreated || registrar ? 'RDAP' : 'unavailable',
      note,
    };
  } catch {
    return unavailable('Could not reach public domain registration records right now.');
  } finally {
    clearTimeout(timer);
  }
}

export async function checkDomainTrust(rawUrl: string): Promise<DomainTrustResult> {
  const normalized = normalizeInputUrl(rawUrl);
  const validated = await validateTargetUrl(normalized);
  if (isBlockedIp(validated.pinnedIp)) {
    throw new SafetyError('Blocked private or internal address.', 'BLOCKED_ADDRESS');
  }

  const hostname = normalized.hostname.toLowerCase();
  const registrableDomain = getRegistrableDomain(hostname);
  const usesHttps = normalized.protocol === 'https:';
  const tlsPort = normalized.port ? Number.parseInt(normalized.port, 10) : 443;

  const [sslRaw, registration, v4, v6, mx] = await Promise.all([
    inspectSslCertificate(validated.pinnedIp, validated.family, hostname, tlsPort),
    fetchRdapRegistration(registrableDomain),
    dns.resolve4(hostname).catch(() => [] as string[]),
    dns.resolve6(hostname).catch(() => [] as string[]),
    dns.resolveMx(registrableDomain).catch(() => [] as { exchange: string }[]),
  ]);

  const plainTips: string[] = [];
  let trustLevel: DomainTrustResult['trustLevel'] = 'good';

  if (!usesHttps) {
    trustLevel = 'caution';
    plainTips.push('This link started with unencrypted http:// instead of secure https://.');
  }

  if (sslRaw.available && sslRaw.valid === false) {
    trustLevel = 'warning';
    plainTips.push('The security certificate has a problem—do not enter passwords or payment info here.');
  } else if (!sslRaw.available) {
    if (trustLevel === 'good') trustLevel = 'caution';
    plainTips.push('We could not verify a live HTTPS certificate for this website.');
  } else if (sslRaw.daysRemaining !== null && sslRaw.daysRemaining < 14) {
    if (trustLevel === 'good') trustLevel = 'caution';
    plainTips.push('The HTTPS certificate expires very soon.');
  } else {
    plainTips.push('The HTTPS lock certificate is currently valid for this address.');
  }

  if (registration.isVeryNew) {
    trustLevel = 'warning';
    plainTips.push('Brand-new website alert: created less than 30 days ago. Scammers often use newly registered names.');
  } else if (registration.ageDays !== null && registration.ageDays < 180) {
    if (trustLevel === 'good') trustLevel = 'caution';
    plainTips.push('This website is relatively young (under 6 months old). Double-check it if someone sent you an urgent message.');
  } else if (registration.ageDays !== null && registration.ageDays >= 365) {
    plainTips.push(`This domain has been around for ${registration.ageLabel.toLowerCase()}.`);
  } else {
    plainTips.push('Domain age could not be confirmed from public records—check carefully before trusting.');
  }

  if (mx.length === 0) {
    plainTips.push('No email server records were found for this domain (unusual for major companies or banks).');
  }

  if (sslRaw.valid === null && !registration.available) {
    trustLevel = 'unknown';
  }

  const headline =
    trustLevel === 'warning'
      ? 'Important warning signs found'
      : trustLevel === 'caution'
        ? 'Some details need a closer look'
        : trustLevel === 'unknown'
          ? 'Not enough public info to confirm trust'
          : registration.available
            ? 'Established domain with valid HTTPS'
            : 'Valid HTTPS (domain age not publicly listed)';

  const summary =
    trustLevel === 'warning'
      ? 'Either the security certificate failed verification or this domain is brand new.'
      : trustLevel === 'caution'
        ? 'Review the age and certificate notes below before entering personal information.'
        : trustLevel === 'unknown'
          ? 'Public records were unavailable, so treat this website as unknown until verified.'
          : 'A valid certificate and public registration record were found. Still be careful about what you download or share.';

  return {
    inputUrl: normalized.toString(),
    hostname,
    registrableDomain,
    checkedAt: new Date().toISOString(),
    trustLevel,
    headline,
    summary,
    ssl: {
      usesHttps,
      ...sslRaw,
    },
    registration,
    dns: {
      hasIpv4: v4.length > 0,
      hasIpv6: v6.length > 0,
      hasMailServer: mx.length > 0,
      ipCount: v4.length + v6.length,
      mxCount: mx.length,
      note:
        mx.length > 0
          ? `Website responds online and lists ${mx.length} mail server record${mx.length === 1 ? '' : 's'}.`
          : 'Website responds online, with no public email server records found.',
    },
    plainTips,
  };
}
