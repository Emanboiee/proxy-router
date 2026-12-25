import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  createGateway, upstreamHeaders, upstreamIdleTimeout,
  DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS, RECOVERY_WINDOW_MS,
} from '../codex_gateway.mjs';

// Gateway in front of a harness upstream, torn down with the test.
async function startGateway(t, upstreamHandler, config = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'codex-gateway-timeout-'));
  const catalogPath = join(dir, 'models.json');
  writeFileSync(catalogPath, JSON.stringify({ models: [{ slug: 'gpt-codex' }] }));
  const upstream = http.createServer(upstreamHandler);
  await new Promise(function (resolve) { upstream.listen(0, '127.0.0.1', resolve); });
  const gateway = createGateway({
    catalog_path: catalogPath,
    openai_base_url: `http://127.0.0.1:${upstream.address().port}/openai`,
    allow_insecure_upstream: true,
    ...config,
  });
  await new Promise(function (resolve) { gateway.listen(0, '127.0.0.1', resolve); });
  t.after(function () {
    gateway.closeAllConnections(); gateway.close();
    upstream.closeAllConnections(); upstream.close();
    rmSync(dir, { recursive: true });
  });
  return `http://127.0.0.1:${gateway.address().port}`;
}

function postModel(base) {
  return fetch(base + '/v1/responses', {
    method: 'POST',
    headers: { authorization: 'Bearer caller-token', 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'gpt-codex', input: 'ready' }),
  });
}

test('catalog, single upstream routing, credential handling, streaming, and errors', async function (t) {
  const dir = mkdtempSync(join(tmpdir(), 'codex-gateway-test-'));
  const calls = [];
  const upstream = http.createServer(async function (req, res) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    calls.push({ path: req.url, headers: req.headers, body });
    if (body.input === 'limited') {
      res.writeHead(429, { 'retry-after': '30', 'content-type': 'application/json' });
      return res.end('{"error":"rate limited"}');
    }
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.write('data: {"type":"response.created"}\n\n');
    setTimeout(function () { res.end('data: {"type":"response.completed"}\n\n'); }, 50);
  });
  await new Promise(function (resolve) { upstream.listen(0, '127.0.0.1', resolve); });
  const base = `http://127.0.0.1:${upstream.address().port}`;
  const catalogPath = join(dir, 'models.json');
  writeFileSync(catalogPath, JSON.stringify({ models: [{ slug: 'gpt-codex' }, { slug: 'ling-free' }] }));
  const gateway = createGateway({
    catalog_path: catalogPath,
    openai_base_url: base + '/openai',
    allow_insecure_upstream: true,
  });
  await new Promise(function (resolve) { gateway.listen(0, '127.0.0.1', resolve); });
  const gatewayBase = `http://127.0.0.1:${gateway.address().port}`;
  t.after(function () {
    gateway.closeAllConnections(); gateway.close();
    upstream.closeAllConnections(); upstream.close();
    rmSync(dir, { recursive: true });
  });

  const headers = {
    authorization: 'Bearer caller-token',
    'chatgpt-account-id': 'account-private',
    'x-session-id': 'session-private',
    cookie: 'session=cookie-private',
    'content-type': 'application/json',
  };
  async function post(model, input = 'ready', suffix = '') {
    return fetch(gatewayBase + '/v1/responses' + suffix, {
      method: 'POST', headers, body: JSON.stringify({ model, input }),
    });
  }

  assert.equal((await fetch(gatewayBase + '/v1/models')).status, 401);
  assert.equal((await fetch(gatewayBase + '/health')).status, 200);
  const catalog = await (await fetch(gatewayBase + '/v1/models?client_version=0.160.0', { headers })).json();
  assert.deepEqual(catalog.models.map(function (row) { return row.slug; }), ['gpt-codex', 'ling-free']);

  for (const model of ['gpt-codex', 'ling-free']) {
    const response = await post(model);
    assert.equal(response.status, 200);
    const reader = response.body.getReader();
    const first = new TextDecoder().decode((await reader.read()).value);
    assert.match(first, /response.created/);
    assert.doesNotMatch(first, /response.completed/);
    let remaining = '';
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      remaining += new TextDecoder().decode(chunk.value);
    }
    assert.match(remaining, /response.completed/);
    const call = calls.at(-1);
    assert.equal(call.path, '/openai/responses');
    // Plaintext upstream: every caller credential is stripped, not just
    // Authorization.
    for (const name of ['authorization', 'chatgpt-account-id', 'x-session-id', 'cookie']) {
      assert.equal(call.headers[name], undefined, name);
    }
    assert.equal(call.body.model, model);
  }

  const limited = await post('ling-free', 'limited');
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get('retry-after'), '30');
  assert.equal(await limited.text(), '{"error":"rate limited"}');

  const count = calls.length;
  assert.equal((await post('unknown')).status, 400);
  assert.equal((await fetch(gatewayBase + '/v1/responses', {
    method: 'POST', headers, body: '{',
  })).status, 400);
  assert.equal((await fetch(gatewayBase + '/v1/models', {
    headers: { ...headers, origin: 'https://evil.test' },
  })).status, 403);
  assert.equal(calls.length, count);

  const compact = await post('gpt-codex', 'ready', '/compact');
  await compact.text();
  assert.equal(calls.at(-1).path, '/openai/responses/compact');
});

test('upstream URL policy and credential stripping by protocol', function () {
  const dir = mkdtempSync(join(tmpdir(), 'codex-gateway-policy-'));
  const catalogPath = join(dir, 'models.json');
  writeFileSync(catalogPath, JSON.stringify({ models: [] }));
  try {
    assert.throws(
      () => createGateway({ catalog_path: catalogPath, openai_base_url: 'http://example.com/openai' }),
      /HTTPS/,
    );
    for (const upstream of [
      'https://user:pass@example.com/openai',
      'https://example.com/openai?token=1',
      'https://example.com/openai#fragment',
    ]) {
      assert.throws(
        () => createGateway({ catalog_path: catalogPath, openai_base_url: upstream }),
        /Invalid upstream URL/,
      );
    }
    createGateway({ catalog_path: catalogPath, openai_base_url: 'https://api.example.com/openai' }).close();
    createGateway({
      catalog_path: catalogPath,
      openai_base_url: 'http://127.0.0.1:9/openai',
      allow_insecure_upstream: true,
    }).close();

    const caller = {
      authorization: 'Bearer caller-token',
      'chatgpt-account-id': 'account-private',
      'x-session-id': 'session-private',
      cookie: 'session=cookie-private',
    };
    const tls = upstreamHeaders(caller, 'https:');
    for (const name of ['authorization', 'chatgpt-account-id', 'x-session-id', 'cookie']) {
      assert.ok(tls[name], name);
    }
    const plaintext = upstreamHeaders(caller, 'http:');
    for (const name of ['authorization', 'chatgpt-account-id', 'x-session-id', 'cookie']) {
      assert.equal(plaintext[name], undefined, name);
    }
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test('upstream idle timeout defaults to the relay recovery window', function () {
  assert.equal(DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS, RECOVERY_WINDOW_MS);
  assert.equal(upstreamIdleTimeout({}), RECOVERY_WINDOW_MS);
  // The relay window is the source of truth; fail when either side drifts.
  const routerSource = readFileSync(new URL('../router.py', import.meta.url), 'utf8');
  const relayWindow = routerSource.match(/relay\.add_argument\("--retry-window", type=int, default=(\d+)/);
  assert.ok(relayWindow, 'router.py must define the relay retry window default');
  assert.equal(Number(relayWindow[1]) * 1000, RECOVERY_WINDOW_MS);
});

test('upstream idle timeout must be finite and positive', function () {
  for (const value of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, 'soon']) {
    assert.throws(() => upstreamIdleTimeout({ upstream_idle_timeout_ms: value }), /finite positive/);
  }
  assert.equal(upstreamIdleTimeout({ upstream_idle_timeout_ms: 250 }), 250);
});

test('a stream gap shorter than the idle timeout is not cut', async function (t) {
  const base = await startGateway(t, function (req, res) {
    req.resume();
    req.on('end', function () {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: {"type":"response.created"}\n\n');
      setTimeout(function () { res.end('data: {"type":"response.completed"}\n\n'); }, 150);
    });
  }, { upstream_idle_timeout_ms: 1000 });
  const response = await postModel(base);
  assert.equal(response.status, 200);
  const text = await response.text();
  assert.match(text, /response\.created/);
  assert.match(text, /response\.completed/);
});

test('an idle gap ends the client response cleanly instead of truncating it', async function (t) {
  const base = await startGateway(t, function (req, res) {
    req.resume();
    req.on('end', function () {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: {"type":"response.created"}\n\n');
      // Never end: the gateway idle timeout must finish this response.
    });
  }, { upstream_idle_timeout_ms: 150 });
  const response = await postModel(base);
  assert.equal(response.status, 200);
  // A clean EOF resolves text(); an aborted socket would reject here.
  const text = await response.text();
  assert.match(text, /response\.created/);
  assert.doesNotMatch(text, /response\.completed/);
});

test('an upstream that never sends headers times out as a 502', async function (t) {
  const base = await startGateway(t, function (req) { req.resume(); }, { upstream_idle_timeout_ms: 100 });
  const response = await postModel(base);
  assert.equal(response.status, 502);
  assert.deepEqual(await response.json(), {
    error: { message: 'Selected model upstream unavailable', type: 'upstream_error' },
  });
});

test('oversized request gets 413 and the gateway stays usable', async function () {
  const dir = mkdtempSync(join(tmpdir(), 'codex-gateway-413-'));
  const catalogPath = join(dir, 'models.json');
  writeFileSync(catalogPath, JSON.stringify({ models: [{ slug: 'gpt-codex' }] }));
  const gateway = createGateway({
    catalog_path: catalogPath,
    openai_base_url: 'http://127.0.0.1:9/openai',
    allow_insecure_upstream: true,
  });
  await new Promise(function (resolve) { gateway.listen(0, '127.0.0.1', resolve); });
  const base = `http://127.0.0.1:${gateway.address().port}`;
  try {
    const oversized = Buffer.alloc(32 * 1024 * 1024 + 1, 0x20);
    const response = await fetch(base + '/v1/responses', {
      method: 'POST',
      headers: { authorization: 'Bearer caller-token', 'content-type': 'application/json' },
      body: oversized,
    });
    assert.equal(response.status, 413);
    assert.equal(response.headers.get('connection'), 'close');
    await response.arrayBuffer();
    assert.equal((await fetch(base + '/health')).status, 200);
  } finally {
    gateway.closeAllConnections();
    gateway.close();
    rmSync(dir, { recursive: true });
  }
});
