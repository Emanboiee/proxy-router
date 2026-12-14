import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { pipeline } from 'node:stream';
import { pathToFileURL } from 'node:url';

const HOP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length',
]);

function cleanHeaders(headers) {
  const excluded = new Set(HOP_HEADERS);
  for (const name of String(headers.connection || '').split(',')) {
    excluded.add(name.trim().toLowerCase());
  }
  return Object.fromEntries(Object.entries(headers).filter(([name]) => !excluded.has(name.toLowerCase())));
}

// Caller Authorization only travels over TLS. A plaintext upstream (explicit
// development opt-in) still receives routing headers, but never the credential.
export function upstreamHeaders(headers, protocol) {
  const forwarded = cleanHeaders(headers);
  if (protocol !== 'https:') delete forwarded.authorization;
  return forwarded;
}

function jsonResponse(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 32 * 1024 * 1024) {
      throw Object.assign(new Error('Request exceeds 32 MiB'), { status: 413 });
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

// Forward bytes as they arrive, including SSE and upstream error/Retry-After headers.
function forward(req, res, target, body, headers, log, model) {
  const started = Date.now();
  const transport = target.protocol === 'https:' ? https : http;
  const upstream = transport.request(target, { method: req.method, headers }, function (response) {
    log({ event: 'upstream_headers', model, status: response.statusCode });
    res.writeHead(response.statusCode, cleanHeaders(response.headers));
    pipeline(response, res, function (error) {
      log({ model, status: response.statusCode, elapsed_ms: Date.now() - started, interrupted: Boolean(error) });
    });
  });
  upstream.setTimeout(120_000, function () {
    upstream.destroy(new Error('Upstream idle timeout'));
  });
  upstream.on('error', function (error) {
    if (res.destroyed) return;
    if (res.headersSent) res.destroy();
    else jsonResponse(res, 502, { error: { message: 'Selected model upstream unavailable', type: 'upstream_error' } });
    log({ model, status: 502, elapsed_ms: Date.now() - started, code: error.code || 'upstream_error' });
  });
  res.on('close', function () {
    if (!res.writableFinished) upstream.destroy();
  });
  upstream.end(body);
}

export function createGateway(config, log = function () {}) {
  const catalog = JSON.parse(readFileSync(config.catalog_path, 'utf8'));
  const base = new URL(config.openai_base_url);
  const insecure = config.allow_insecure_upstream === true;
  if (
    (base.protocol !== 'https:' && !(insecure && base.protocol === 'http:')) ||
    base.username || base.password || base.search || base.hash
  ) {
    throw new Error(
      'Invalid upstream URL: use HTTPS (set allow_insecure_upstream for a plaintext development upstream)',
    );
  }
  const slugs = new Set(
    (catalog.models || [])
      .filter(function (row) { return row && typeof row.slug === 'string'; })
      .map(function (row) { return row.slug; }),
  );

  return http.createServer(async function (req, res) {
    try {
      const url = new URL(req.url, 'http://localhost');
      if (req.headers.origin) {
        return jsonResponse(res, 403, { error: { message: 'Browser requests are not accepted' } });
      }
      if (req.method === 'GET' && url.pathname === '/health') {
        return jsonResponse(res, 200, { ok: true, models: slugs.size });
      }
      if (!/^Bearer \S+$/i.test(req.headers.authorization || '')) {
        return jsonResponse(res, 401, { error: { message: 'Codex authentication is required' } });
      }
      if (req.method === 'GET' && url.pathname === '/v1/models') {
        log({
          event: 'catalog_served',
          models: slugs.size,
          client_version: url.searchParams.get('client_version'),
        });
        return jsonResponse(res, 200, catalog);
      }
      if (req.method !== 'POST' || !['/v1/responses', '/v1/responses/compact'].includes(url.pathname)) {
        return jsonResponse(res, 404, { error: { message: 'Unsupported gateway endpoint' } });
      }
      const body = await readBody(req);
      let payload;
      try { payload = JSON.parse(body); }
      catch { return jsonResponse(res, 400, { error: { message: 'Invalid JSON body', type: 'invalid_request_error' } }); }
      const model = payload?.model;
      if (!slugs.has(model)) {
        return jsonResponse(res, 400, { error: { message: 'Model is absent from the configured catalog' } });
      }
      const headers = upstreamHeaders(req.headers, base.protocol);
      headers['content-length'] = body.length;
      const target = new URL(base.href.replace(/\/$/, '') + url.pathname.slice('/v1'.length));
      log({ event: 'request', model });
      forward(req, res, target, body, headers, log, model);
    } catch (error) {
      if (!res.destroyed && !res.headersSent) {
        jsonResponse(res, error.status || 500, { error: { message: 'Gateway could not process the request' } });
      }
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const config = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  const server = createGateway(config, function (event) { console.log(JSON.stringify(event)); });
  server.listen(config.port || 8091, '127.0.0.1', function () {
    console.log(JSON.stringify({ event: 'listening', port: server.address().port }));
  });
}
