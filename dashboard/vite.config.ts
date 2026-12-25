import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { defineConfig } from 'vite';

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
  plugins: [faviconRelay()],
  clearScreen: false,
});
