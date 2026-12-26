import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/**
 * C12 — one brand mark, no duplication: the breadcrumb carries the single cat
 * logo (replacing the decorative PR badge), the rail keeps only the wordmark,
 * and the functional power ring shows a power glyph instead of a second cat.
 */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console has one cat in the breadcrumb, a wordmark rail, and a power-glyph ring', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  // The breadcrumb is a real Home link carrying the single cat logo, not a PR badge.
  const crumb = page.locator('.console-crumb');
  await expect(crumb).toBeVisible();
  await expect(crumb).toHaveAttribute('href', '#home');
  await expect(page.getByRole('link', {name: 'Home', exact: true})).toHaveCount(1);
  await expect(page.locator('.crumb-badge')).toHaveCount(0);
  await expect(page.locator('.crumb-logo')).toHaveCount(1);
  await expect(page.locator('.crumb-logo')).toHaveAttribute('src', /gremlin-cat-goblin-cat\.gif/);
  await expect(crumb).toContainText('Proxy Router');
  await expect(crumb).toContainText('Overview');

  // Exactly one VISIBLE cat gif in console — rail logo is hidden by CSS, ring cat is gone.
  expect(await page.locator('#app img[src*="gremlin-cat"]:visible').count()).toBe(1);
  await expect(page.locator('.rail-logo')).toBeHidden();
  await expect(page.locator('.power .node img')).toHaveCount(0);

  // The ring is still the real connect/disconnect control, now with an UPRIGHT power glyph.
  await expect(page.locator('.power .node .power-glyph')).toBeVisible();
  await expect(page.locator('.power .node .power-glyph')).toHaveCSS('transform', 'none');
  const power = page.locator('button.power');
  await expect(power).toHaveAttribute('aria-label', 'Connect');
  await power.click();
  await expect(page.getByRole('heading', {name: 'Connected', exact: true})).toBeVisible();
  await expect(power).toHaveAttribute('aria-label', 'Disconnect');

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);

  // The mascot is preserved in the OTHER layout presets (non-console leak guard).
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Horizontal/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'horizontal');
  await expect(page.locator('.rail-logo')).toBeVisible();
});
