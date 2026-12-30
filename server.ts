import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { discoverRecursiveGraph, simulateButtonClick } from './server/discovery.ts';
import { checkDomainTrust } from './server/domainTrust.ts';
import { inspectUrl } from './server/inspector.ts';
import { RISK_RULES } from './server/risk.ts';
import { checkRateLimit, SafetyError } from './server/safety.ts';
import { checkUrlThreatReputation, scanUploadedFile } from './server/scanner.ts';
import type { InspectApiError, InspectOptions } from './src/types/inspector.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number.parseInt(process.env.PORT ?? '3000', 10);
const isProd = process.env.NODE_ENV === 'production';

function getClientIp(req: express.Request): string {
  return (
    (typeof req.headers['x-forwarded-for'] === 'string'
      ? req.headers['x-forwarded-for'].split(',')[0].trim()
      : req.socket.remoteAddress) || 'unknown'
  );
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  const allowedOrigins = new Set<string>([
    'https://dangrous-link.amplify.app',
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:5173',
    ...(process.env.ALLOWED_ORIGINS ?? process.env.ALLOWED_ORIGIN ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  ]);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');

    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    if (origin && allowedOrigins.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      res.setHeader('Access-Control-Max-Age', '600');
    }

    if (req.method === 'OPTIONS') {
      res.sendStatus(204);
      return;
    }
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.get('/api/risk-rules', (_req, res) => {
    res.json({ rules: RISK_RULES });
  });

  app.post('/api/inspect', express.json({ limit: '16kb' }), async (req, res) => {
    if (!checkRateLimit(getClientIp(req))) {
      const errBody: InspectApiError = {
        error: 'Too many scan requests in a short period. Please wait a minute and try again.',
        code: 'RATE_LIMIT',
      };
      res.status(429).json(errBody);
      return;
    }

    const body = req.body as {
      url?: unknown;
      includeScriptUrls?: unknown;
      followMetaRefresh?: unknown;
      verifyDownloads?: unknown;
    } | undefined;

    const rawUrl = typeof body?.url === 'string' ? body.url : '';
    if (!rawUrl.trim()) {
      const errBody: InspectApiError = {
        error: 'Please enter a valid http:// or https:// URL.',
        code: 'INVALID_URL',
      };
      res.status(400).json(errBody);
      return;
    }

    const options: InspectOptions = {
      includeScriptUrls: body?.includeScriptUrls !== false,
      followMetaRefresh: body?.followMetaRefresh !== false,
      verifyDownloads: body?.verifyDownloads !== false,
    };

    try {
      const result = await inspectUrl(rawUrl, options);
      res.json(result);
    } catch (err) {
      if (err instanceof SafetyError) {
        const status =
          err.code === 'INVALID_URL'
            ? 400
            : err.code === 'BLOCKED_ADDRESS'
              ? 403
              : err.code === 'TIMEOUT'
                ? 504
                : 502;
        res.status(status).json({ error: err.message, code: err.code } satisfies InspectApiError);
        return;
      }
      console.error('Inspect error:', err);
      res.status(500).json({
        error: 'An unexpected error occurred while inspecting that URL.',
        code: 'INTERNAL_ERROR',
      } satisfies InspectApiError);
    }
  });

  // Module 1: Bounded recursive multi-layer link discovery
  app.post('/api/discover-graph', express.json({ limit: '16kb' }), async (req, res) => {
    if (!checkRateLimit(getClientIp(req))) {
      res.status(429).json({ error: 'Rate limit reached. Please wait a minute.', code: 'RATE_LIMIT' });
      return;
    }
    const body = req.body as {
      url?: unknown;
      maxDepth?: unknown;
      maxNodes?: unknown;
      maxBranchesPerNode?: unknown;
      maxUniqueDomains?: unknown;
      includeScriptUrls?: unknown;
      followMetaRefresh?: unknown;
      verifyDownloads?: unknown;
    } | undefined;

    const rawUrl = typeof body?.url === 'string' ? body.url : '';
    if (!rawUrl.trim()) {
      res.status(400).json({ error: 'Please provide a starting URL.', code: 'INVALID_URL' });
      return;
    }

    try {
      const graph = await discoverRecursiveGraph(
        rawUrl,
        {
          maxDepth: typeof body?.maxDepth === 'number' ? body.maxDepth : undefined,
          maxNodes: typeof body?.maxNodes === 'number' ? body.maxNodes : undefined,
          maxBranchesPerNode:
            typeof body?.maxBranchesPerNode === 'number' ? body.maxBranchesPerNode : undefined,
          maxUniqueDomains:
            typeof body?.maxUniqueDomains === 'number' ? body.maxUniqueDomains : undefined,
        },
        {
          includeScriptUrls: body?.includeScriptUrls !== false,
          followMetaRefresh: body?.followMetaRefresh !== false,
          verifyDownloads: body?.verifyDownloads !== false,
        }
      );
      res.json(graph);
    } catch (err) {
      if (err instanceof SafetyError) {
        const status = err.code === 'BLOCKED_ADDRESS' ? 403 : err.code === 'INVALID_URL' ? 400 : 502;
        res.status(status).json({ error: err.message, code: err.code });
        return;
      }
      console.error('Graph discovery error:', err);
      res.status(500).json({ error: 'Could not complete recursive link discovery.', code: 'INTERNAL_ERROR' });
    }
  });

  // Module 3 & 4: Local static file scanner (in-memory only, never written to disk or executed)
  app.post('/api/scan-file', express.json({ limit: '15mb' }), async (req, res) => {
    if (!checkRateLimit(getClientIp(req))) {
      res.status(429).json({ error: 'Rate limit reached. Please wait a minute.', code: 'RATE_LIMIT' });
      return;
    }

    const body = req.body as {
      fileName?: unknown;
      mimeType?: unknown;
      contentBase64?: unknown;
      consentExternalHashLookup?: unknown;
    } | undefined;

    const fileName = typeof body?.fileName === 'string' ? body.fileName.trim() : '';
    const contentBase64 = typeof body?.contentBase64 === 'string' ? body.contentBase64 : '';
    const mimeType = typeof body?.mimeType === 'string' ? body.mimeType : 'application/octet-stream';

    if (!fileName || !contentBase64) {
      res.status(400).json({ error: 'Please select a file to scan.' });
      return;
    }

    const buffer = Buffer.from(contentBase64, 'base64');
    if (buffer.length === 0) {
      res.status(400).json({ error: 'The selected file appears empty.' });
      return;
    }
    if (buffer.length > 10 * 1024 * 1024) {
      res.status(413).json({
        error: 'File exceeds the 10 MB in-memory safety scan limit.',
      });
      return;
    }

    try {
      const scan = await scanUploadedFile({
        fileName,
        declaredMimeType: mimeType,
        buffer,
        consentExternalHashLookup: body?.consentExternalHashLookup === true,
      });
      res.json(scan);
    } catch (err) {
      console.error('File scan error:', err);
      res.status(500).json({ error: 'Could not scan that file safely.' });
    }
  });

  // Module 3: URL threat reputation check
  app.post('/api/check-reputation', express.json({ limit: '16kb' }), async (req, res) => {
    if (!checkRateLimit(getClientIp(req))) {
      res.status(429).json({ error: 'Rate limit reached. Please wait a minute.', code: 'RATE_LIMIT' });
      return;
    }
    const rawUrl = typeof (req.body as { url?: unknown })?.url === 'string' ? (req.body as { url: string }).url : '';
    if (!rawUrl.trim()) {
      res.status(400).json({ error: 'Please enter a URL.' });
      return;
    }
    try {
      const result = await checkUrlThreatReputation(rawUrl.trim());
      res.json(result);
    } catch {
      res.status(500).json({ error: 'Reputation check failed.' });
    }
  });

  // Real Domain Age (ICANN RDAP), SSL Certificate (TLS), and DNS check
  app.post('/api/domain-trust', express.json({ limit: '16kb' }), async (req, res) => {
    if (!checkRateLimit(getClientIp(req))) {
      res.status(429).json({ error: 'Rate limit reached. Please wait a minute.', code: 'RATE_LIMIT' });
      return;
    }
    const rawUrl = typeof (req.body as { url?: unknown })?.url === 'string' ? (req.body as { url: string }).url : '';
    if (!rawUrl.trim()) {
      res.status(400).json({ error: 'Please enter a website address to check.', code: 'INVALID_URL' });
      return;
    }
    try {
      const trust = await checkDomainTrust(rawUrl.trim());
      res.json(trust);
    } catch (err) {
      if (err instanceof SafetyError) {
        const status = err.code === 'BLOCKED_ADDRESS' ? 403 : err.code === 'INVALID_URL' ? 400 : 502;
        res.status(status).json({ error: err.message, code: err.code });
        return;
      }
      console.error('Domain trust check error:', err);
      res.status(500).json({ error: 'Could not check domain age and certificate right now.' });
    }
  });

  // Module 5: Safe static interaction simulator
  app.post('/api/simulate-button', express.json({ limit: '16kb' }), async (req, res) => {
    if (!checkRateLimit(getClientIp(req))) {
      res.status(429).json({ error: 'Rate limit reached. Please wait a minute.', code: 'RATE_LIMIT' });
      return;
    }
    const body = req.body as {
      buttonLabel?: unknown;
      targetUrl?: unknown;
      sourceDomain?: unknown;
      targetAttr?: unknown;
      hasOnclickPopup?: unknown;
    } | undefined;

    const targetUrl = typeof body?.targetUrl === 'string' ? body.targetUrl : '';
    if (!targetUrl.trim()) {
      res.status(400).json({ error: 'Please provide a button destination URL.' });
      return;
    }

    try {
      const result = await simulateButtonClick({
        buttonLabel: typeof body?.buttonLabel === 'string' ? body.buttonLabel.slice(0, 120) : 'Selected button',
        targetUrl,
        sourceDomain: typeof body?.sourceDomain === 'string' ? body.sourceDomain : undefined,
        targetAttr: typeof body?.targetAttr === 'string' ? body.targetAttr : undefined,
        hasOnclickPopup: body?.hasOnclickPopup === true,
      });
      res.json(result);
    } catch {
      res.status(500).json({ error: 'Could not simulate that button safely.' });
    }
  });

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Link Detective server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
