import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/**
 * C7 — Site logos are auto-detected once and stored as data URLs, so the same
 * logo survives reloads and works inside Tauri (CSP allows img-src data: but
 * blocks remote fetches). Bundled PNGs remain the offline fallback.
 */
const PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==',
  'base64',
);

async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console auto-detects a site favicon, caches it, and reuses it on reload', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.addInitScript((png: number[]) => {
    const calls: string[] = [];
    (window as unknown as {__faviconCalls: string[]}).__faviconCalls = calls;
    const realFetch = window.fetch.bind(window);
    window.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('favicon-proxy')) {
        calls.push(url);
        return Promise.resolve(new Response(new Uint8Array(png), {status: 200, headers: {'content-type': 'image/png'}}));
      }
      return realFetch(input, init);
    }) as typeof window.fetch;
  }, Array.from(PNG));

  await page.goto('/');
  await chooseConsole(page);

  const img = page.locator('.card').filter({has: page.getByRole('heading', {name: 'Top routed sites'})})
    .locator('.list .row').filter({hasText: 'discord.com'}).locator('img.fav-img');
  await expect(img).toHaveAttribute('src', /^data:image\/png;base64,/);

  const cached = await page.evaluate(() => localStorage.getItem('console.logoCache.v1'));
  expect(cached).toContain('discord.com');
  const callsBefore = await page.evaluate(() => (window as unknown as {__faviconCalls: string[]}).__faviconCalls.length);
  expect(callsBefore).toBeGreaterThan(0);

  await page.reload();
  await expect(page.locator('.console-title')).toBeVisible();
  const afterReload = page.locator('.card').filter({has: page.getByRole('heading', {name: 'Top routed sites'})})
    .locator('.list .row').filter({hasText: 'discord.com'}).locator('img.fav-img');
  await expect(afterReload).toHaveAttribute('src', /^data:image\/png;base64,/);
  const callsAfter = await page.evaluate(() => (window as unknown as {__faviconCalls: string[]}).__faviconCalls.length);
  expect(callsAfter).toBe(0);
});

// Proves the same-origin path works with the REAL fetch (no window.fetch mock).
// The previous direct cross-origin Google URL was blocked by CORS in Chromium.
test('console favicon auto-detect uses a same-origin request, not a CORS-blocked URL', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  // Observe the REAL relay response — no page.route stub, no window.fetch mock.
  // The Vite faviconRelay serves bundled PNGs before any cross-origin fetch.
  const seen: string[] = [];
  page.on('request', request => { if (request.url().includes('favicon')) seen.push(request.url()); });
  await page.goto('/');
  await chooseConsole(page);

  const img = page.locator('.card').filter({has: page.getByRole('heading', {name: 'Top routed sites'})})
    .locator('.list .row').filter({hasText: 'discord.com'}).locator('img.fav-img');
  await expect(img).toHaveAttribute('src', /^data:image\/png;base64,/);
  expect(seen.length).toBeGreaterThan(0);
  expect(seen[0]).toContain('/favicon-proxy?');
  // No direct cross-origin request may be issued — that is what CORS killed.
  expect(seen.some(url => url.includes('google.com') || url.includes('gstatic.com'))).toBe(false);
});
