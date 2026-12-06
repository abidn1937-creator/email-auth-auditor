import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditDomain, VERSION } from './audit.js';

const publicDir = fileURLToPath(new URL('../public/', import.meta.url));
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '0.0.0.0';
const rateLimit = new Map();

const contentTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8'
};

function securityHeaders() {
  return {
    'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'x-frame-options': 'DENY',
    'cross-origin-resource-policy': 'same-origin'
  };
}

function sendJson(response, status, payload) {
  response.writeHead(status, {
    ...securityHeaders(),
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store'
  });
  response.end(JSON.stringify(payload));
}

function clientKey(request) {
  return request.socket.remoteAddress || 'unknown';
}

function isRateLimited(request) {
  const now = Date.now();
  const windowMs = 10 * 60 * 1000;
  const max = Number(process.env.RATE_LIMIT_MAX || 60);
  const key = clientKey(request);
  const entry = rateLimit.get(key);
  if (!entry || now - entry.startedAt > windowMs) {
    rateLimit.set(key, { startedAt: now, count: 1 });
    return false;
  }
  entry.count += 1;
  return entry.count > max;
}

async function readJsonBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 16384) throw new Error('Request body is too large.');
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

async function handleAudit(request, response, url) {
  if (isRateLimited(request)) {
    sendJson(response, 429, { error: 'Too many audits. Please wait a few minutes and try again.' });
    return;
  }
  let domain;
  let selectors;
  if (request.method === 'POST') {
    const body = await readJsonBody(request);
    domain = body.domain;
    selectors = body.selectors;
  } else {
    domain = url.searchParams.get('domain');
    selectors = url.searchParams.get('selectors') || '';
  }
  const result = await auditDomain(domain, { selectors });
  sendJson(response, 200, result);
}

async function serveStatic(response, pathname) {
  const requested = pathname === '/' ? 'index.html' : pathname.replace(/^\//, '');
  const safePath = normalize(requested).replace(/^(\.\.[/\\])+/, '');
  if (!['index.html', 'styles.css', 'app.js'].includes(safePath)) {
    sendJson(response, 404, { error: 'Not found.' });
    return;
  }
  const file = await readFile(join(publicDir, safePath));
  response.writeHead(200, {
    ...securityHeaders(),
    'content-type': contentTypes[extname(safePath)] || 'application/octet-stream',
    'cache-control': safePath === 'index.html' ? 'no-cache' : 'public, max-age=3600'
  });
  response.end(file);
}

export function createAppServer() {
  return createServer(async (request, response) => {
    try {
      const url = new URL(request.url || '/', `http://${request.headers.host || 'localhost'}`);
      if (url.pathname === '/api/health') {
        sendJson(response, 200, { ok: true, tool: 'MailAuth Auditor', version: VERSION });
        return;
      }
      if (url.pathname === '/api/audit' && ['GET', 'POST'].includes(request.method)) {
        await handleAudit(request, response, url);
        return;
      }
      if (request.method !== 'GET') {
        sendJson(response, 405, { error: 'Method not allowed.' });
        return;
      }
      await serveStatic(response, url.pathname);
    } catch (error) {
      const status = /valid domain|Enter a domain|too large|JSON/i.test(error.message) ? 400 : 500;
      sendJson(response, status, {
        error: status === 400 ? error.message : 'The audit could not be completed. Please try again.'
      });
    }
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`MailAuth Auditor listening on http://${host}:${port}`);
  });
  const shutdown = () => server.close(() => process.exit(0));
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
