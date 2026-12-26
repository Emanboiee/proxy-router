import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { defineConfig } from 'vite';

/**
 * Optional live preview bridge: when started with PROXY_ROUTER_PREVIEW_LIVE=1
 * the Vite dev server exposes the real dashboard state from the installed
 * proxy-router runtime (PROXY_ROUTER_ROOT, default ~/proxy-router) so the
 * browser preview lists the actual installed WireGuard countries instead of
 * the demo fixture. Playwright runs without the flag and keeps the fixture.
 */
const livePreviewBridge = () => ({
  name: 'proxy-router-live-preview',
  configureServer(server: { middlewares: { use: (path: string, handler: (req: { url?: string; method?: string; on: (event: string, cb: (chunk: Buffer) => void) => void }, res: {
    statusCode: number;
    setHeader(name: string, value: string): void;
    end(body?: Buffer | string): void;
  }, next: () => void) => void) => void } }) {
    const enabled = process.env.PROXY_ROUTER_PREVIEW_LIVE === '1';
    const root = process.env.PROXY_ROUTER_ROOT || resolve(homedir(), 'proxy-router');
    const script = resolve(__dirname, '..', 'router.py');
    const run = (args: string[]): Promise<{ code: number; stdout: string; stderr: string }> => new Promise(done => {
      const child = spawn(process.env.PROXY_ROUTER_PYTHON || 'python3', [script, ...args], {
        cwd: root,
        env: { ...process.env, PROXY_ROUTER_ROOT: root },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', chunk => { stdout += String(chunk); });
      child.stderr.on('data', chunk => { stderr += String(chunk); });
      const timer = setTimeout(() => child.kill('SIGKILL'), 20_000);
      child.on('close', code => { clearTimeout(timer); done({ code: code ?? 1, stdout, stderr }); });
      child.on('error', error => { clearTimeout(timer); done({ code: 1, stdout, stderr: String(error) }); });
    });
    server.middlewares.use('/__local/dashboard', (req, res, next) => {
      if (!enabled) { next(); return; }
      const action = (req.url ?? '').replace(/^\//, '').split('?')[0];
      res.setHeader('Content-Type', 'application/json');
      if (action === 'available') { res.end(JSON.stringify({ live: true, root })); return; }
      const args = ['dashboard'];
      if (action === 'state') args.push('state');
      else if (action === 'exit-map') args.push('exit-map');
      else if (action === 'geo-lookup') args.push('geo-lookup');
      else if (action === 'country-preference') {
        let body = '';
        req.on('data', chunk => { body += String(chunk); });
        req.on('end', () => {
          try {
            const payload = JSON.parse(body || '{}');
            const cli = ['dashboard', 'country-preference', '--id', String(payload.providerId || ''), '--country', String(payload.country || '')];
            void run(cli).then(result => {
              if (result.code !== 0) { res.statusCode = 500; res.end(JSON.stringify({ error: result.stderr.trim() || 'country preference failed' })); return; }
              res.end(result.stdout);
            });
          } catch { res.statusCode = 400; res.end(JSON.stringify({ error: 'invalid JSON body' })); }
        });
        return;
      } else { next(); return; }
      void run(args).then(result => {
        if (result.code !== 0) { res.statusCode = 500; res.end(JSON.stringify({ error: result.stderr.trim() || 'dashboard command failed' })); return; }
        res.end(result.stdout);
      });
    });
  },
});

/**
 * Same-origin favicon relay for the console's auto-detect flow. Google's
 * favicon endpoint 301-redirects to gstatic without CORS headers, so fetching
 * it directly from the webview always fails. The relay resolves known demo
 * domains from the bundled assets and follows redirects for any other domain,
 * returning PNG bytes from the dev server's own origin.
 */
const faviconRelay = () => ({
  name: 'console-favicon-relay',
  configureServer(server: { middlewares: { use: (path: string, handler: (req: { url?: string }, res: {
    statusCode: number;
    setHeader(name: string, value: string): void;
    end(body?: Buffer | string): void;
  }, next: () => void) => void) => void } }) {
    server.middlewares.use('/favicon-proxy', async (req, res, next) => {
      const domain = new URL(req.url ?? '', 'http://localhost').searchParams.get('domain');
      if (!domain || !/^[\w.-]+$/.test(domain)) { next(); return; }
      try {
        let bytes: Buffer;
        try {
          bytes = await readFile(resolve(__dirname, 'public', 'sites', `${domain}.png`));
        } catch {
          const upstream = await fetch(`https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`, { redirect: 'follow' });
          if (!upstream.ok) { res.statusCode = upstream.status; res.end(); return; }
          bytes = Buffer.from(await upstream.arrayBuffer());
        }
        res.setHeader('Content-Type', 'image/png');
        res.setHeader('Cache-Control', 'public, max-age=86400');
        res.end(bytes);
      } catch {
        res.statusCode = 502;
        res.end();
      }
    });
  },
});

export default defineConfig({
  server: { port: 1420, strictPort: true },
  plugins: [faviconRelay(), livePreviewBridge()],
  clearScreen: false,
});
