import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/**
 * Iteration C12 — the single brand cat lives in the breadcrumb and must show
 * the whole mascot, not a cropped corner, at every viewport width. The power
 * ring is a functional button whose glyph is an inline SVG, not a second cat.
 */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console brand mark shows the whole mascot without cropping', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const mark = page.locator('.crumb-logo');
  await expect(mark).toBeVisible();
  expect(await mark.evaluate(el => getComputedStyle(el).objectFit)).toBe('contain');
  expect(await mark.evaluate(el => (el as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);
  // Exactly one visible cat in the console shell, inside the breadcrumb.
  // The shared rail logo still exists in the DOM but is CSS-hidden in console.
  await expect(page.locator('#app img[src*="gremlin-cat"]:visible')).toHaveCount(1);
  // The ring is a functional button with an SVG glyph, not a second cat image.
  await expect(page.locator('.power .node .power-glyph')).toBeVisible();
  await expect(page.locator('.power .node img')).toHaveCount(0);

  // The brand mark must stay uncropped on mobile too, not just on desktop.
  await page.setViewportSize({width: 390, height: 844});
  expect(await mark.evaluate(el => getComputedStyle(el).objectFit)).toBe('contain');
});
