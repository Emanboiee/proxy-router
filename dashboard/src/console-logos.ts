/**
 * Console site logos: auto-detect favicons once per domain and keep the result
 * in local storage as a data URL. Tauri's CSP allows `data:` images but blocks
 * remote `connect-src`, so a cached data URL keeps working offline/desktop;
 * the bundled /sites/<domain>.png files remain the first-render fallback.
 */
const CACHE_KEY = 'console.logoCache.v1';
const pending = new Set<string>();
const failed = new Set<string>();

type LogoCache = Record<string, string>;

function readCache(): LogoCache {
  try {
    const raw = localStorage.getItem(CACHE_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as LogoCache : {};
  } catch {
    return {};
  }
}

function store(domain: string, dataUrl: string): void {
  const cache = readCache();
  cache[domain] = dataUrl;
  try { localStorage.setItem(CACHE_KEY, JSON.stringify(cache)); } catch { /* storage unavailable */ }
}

/** Initial src for a domain: a previously detected logo, else the bundled file. */
export function logoSource(domain: string): string {
  return readCache()[domain] ?? `/sites/${domain}.png`;
}

function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(blob);
  });
}

async function detect(domain: string, img: HTMLImageElement): Promise<void> {
  if (pending.has(domain) || failed.has(domain) || readCache()[domain]) return;
  pending.add(domain);
  try {
    // Same-origin proxy (see vite.config.ts): the upstream favicon endpoint
    // sends no CORS headers, so a direct browser fetch always fails.
    const response = await fetch(`/favicon-proxy?domain=${encodeURIComponent(domain)}&sz=64`);
    if (!response.ok) throw new Error(`favicon ${response.status}`);
    const blob = await response.blob();
    if (!blob.type.startsWith('image/')) throw new Error('not an image');
    const dataUrl = await blobToDataUrl(blob);
    store(domain, dataUrl);
    if (img.isConnected && img.dataset.logoDomain === domain) img.src = dataUrl;
  } catch {
    failed.add(domain);
  } finally {
    pending.delete(domain);
  }
}

/** Replace a broken favicon with a letter avatar instead of a broken-image glyph. */
function letterAvatar(img: HTMLImageElement): void {
  const domain = img.dataset.logoDomain ?? '';
  if (!img.isConnected || !domain) return;
  const fallback = document.createElement('span');
  fallback.className = 'fav-letter';
  fallback.setAttribute('aria-hidden', 'true');
  fallback.textContent = domain.charAt(0).toUpperCase();
  img.replaceWith(fallback);
}

/** Kick off one-time favicon detection for uncached logo images. */
export function hydrateConsoleLogos(root: ParentNode, skipRemote = false): void {
  root.querySelectorAll<HTMLImageElement>('img.fav-img[data-logo-domain]').forEach(img => {
    const domain = img.dataset.logoDomain;
    if (!domain) return;
    img.addEventListener('error', () => letterAvatar(img), { once: true });
    if (img.complete && img.naturalWidth === 0) letterAvatar(img);
    if (!skipRemote) void detect(domain, img);
  });
}
