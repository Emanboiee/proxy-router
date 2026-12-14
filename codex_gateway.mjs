import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

// The relay's recovery window (model_relay.py --retry-window, default 180 s)
// bounds how long the model path may spend recovering an upstream. The
// gateway's upstream idle timeout must not be shorter than that window or it
// cuts streams the relay is still recovering, so both derive from one value.
// Override per deployment with config.upstream_idle_timeout_ms.
export const RECOVERY_WINDOW_MS = 180_000;
export const DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS = RECOVERY_WINDOW_MS;

export function upstreamIdleTimeout(config) {
  const value = config.upstream_idle_timeout_ms;
  if (value === undefined) return DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS;
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error('upstream_idle_timeout_ms must be a finite positive number of milliseconds');
  }
  return value;
}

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
// An idle gap ends the client message cleanly instead of aborting it mid-event.
function forward(req, res, target, body, headers, log, model, idleTimeoutMs) {
  const started = Date.now();
  const transport = target.protocol === 'https:' ? https : http;
  let response = null;
  let interrupted = false;
  res.on('error', function () {}); // client aborts are handled through 'close'

  function recordInterruption(status, code) {
    if (interrupted) return;
    interrupted = true;
    log({ model, status, elapsed_ms: Date.now() - started, interrupted: true, code });
  }

  const upstream = transport.request(target, { method: req.method, headers }, function (upstreamResponse) {
    response = upstreamResponse;
    log({ event: 'upstream_headers', model, status: upstreamResponse.statusCode });
    res.writeHead(upstreamResponse.statusCode, cleanHeaders(upstreamResponse.headers));
    upstreamResponse.pipe(res);
    upstreamResponse.on('error', function () {}); // surfaced through the request and timeout paths
    upstreamResponse.on('end', function () {
      if (!interrupted) {
        log({ model, status: upstreamResponse.statusCode, elapsed_ms: Date.now() - started, interrupted: false });
      }
    });
  });

  // A gap shorter than the relay recovery window is still recoverable upstream,
  // so the gateway must not cut it.
  upstream.setTimeout(idleTimeoutMs, function () {
    if (res.writableEnded || res.destroyed) return; // response completed or client left
    if (!response) {
      upstream.destroy(new Error('Upstream idle timeout'));
      return;
    }
    // Stop forwarding, finish the client message with a terminal chunk, then
    // drop the upstream socket: the client sees EOF and can retry, not truncation.
    response.unpipe(res);
    if (!res.writableEnded) res.end();
    response.destroy();
    recordInterruption(response.statusCode, 'upstream_idle_timeout');
  });

  upstream.on('error', function (error) {
    if (res.destroyed) return;
    if (res.headersSent) {
      if (!res.writableEnded) res.end();
    } else {
      jsonResponse(res, 502, { error: { message: 'Selected model upstream unavailable', type: 'upstream_error' } });
    }
    recordInterruption(502, error.code || 'upstream_error');
  });

  res.on('close', function () {
    if (!res.writableFinished) upstream.destroy();
  });

  upstream.end(body);
}

export function createGateway(config, log = function () {}) {
  const catalog = JSON.parse(readFileSync(config.catalog_path, 'utf8'));
  const idleTimeoutMs = upstreamIdleTimeout(config);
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
      forward(req, res, target, body, headers, log, model, idleTimeoutMs);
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
