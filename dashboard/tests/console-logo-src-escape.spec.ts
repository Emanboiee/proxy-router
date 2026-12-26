import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});

/**
 * Regression: an imported profile domain can contain quotes/HTML. The favicon
 * src must keep that payload literal instead of letting it close the attribute
 * and inject an event handler into the dashboard webview.
 */
const HOSTILE_DOMAIN = 'x" onerror="alert(1)';

test('hostile profile domain stays escaped inside the favicon src', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');

  // Seed the saved dashboard state with the hostile domain on the active profile.
  await page.evaluate(domain => {
    const key = 'proxy-router.dashboard.state.v2';
    const state = JSON.parse(localStorage.getItem(key) ?? '{}');
    const profile = state.profiles.find((item: {id: string}) => item.id === state.activeProfileId);
    profile.domains = [domain, ...profile.domains];
    localStorage.setItem(key, JSON.stringify(state));
  }, HOSTILE_DOMAIN);

  // Answer the favicon request so the img is not swapped for a letter avatar.
  const pixel = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64');
  await page.route(/\/sites\//, route => route.fulfill({status: 200, contentType: 'image/png', body: pixel}));
  await page.reload();

  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();

  const sites = page.locator('.card').filter({has: page.getByRole('heading', {name: 'Top routed sites'})});
  const img = sites.locator('img.fav-img').first();
  await expect(img).toHaveCount(1);
  // The whole payload is the src value; it never becomes an onerror attribute.
  await expect(img).toHaveAttribute('src', `/sites/${HOSTILE_DOMAIN}.png`);
  await expect(img).not.toHaveAttribute('onerror', /.*/);
});
