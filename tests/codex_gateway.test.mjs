import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createGateway, upstreamHeaders } from '../codex_gateway.mjs';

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
