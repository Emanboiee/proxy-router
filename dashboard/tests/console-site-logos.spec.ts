import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C6 — the Top routed sites list shows real favicons, not letter placeholders. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console Top routed sites shows real site logos', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const sites = page.locator('.card').filter({has: page.getByRole('heading', {name: 'Top routed sites'})});
  const rows = sites.locator('.list .row');
  // Browser preview has no engine: the real active-profile domains are shown.
  await expect(rows).toHaveCount(3);

  const domains = ['discord.com', 'twitch.tv', 'static.twitchcdn.net'];
  for (const domain of domains) {
    const img = rows.filter({hasText: domain}).locator('img.fav-img');
    await expect(img).toHaveCount(1);
    const src = await img.getAttribute('src');
    // C7 auto-detect caches a data URL; the bundled /sites/*.png is the honest fallback.
    expect(src === `/sites/${domain}.png` || /^data:image\/png;base64,/.test(src ?? '')).toBeTruthy();
    expect(await img.evaluate(el => (el as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);
    await expect(img).toHaveAttribute('alt', '');
  }

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);

  // Regression lock: logos must survive the mobile reflow too.
  await page.setViewportSize({width: 390, height: 844});
  for (const domain of domains) {
    const img = rows.filter({hasText: domain}).locator('img.fav-img');
    await expect(img).toBeVisible();
    expect(await img.evaluate(el => (el as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);
  }
});
