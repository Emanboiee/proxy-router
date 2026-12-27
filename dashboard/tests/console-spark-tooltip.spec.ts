import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C10 — Throughput values are revealed on hover/focus instead of cluttering the card. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console Throughput reveals values on hover and keyboard focus', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const spark = page.locator('svg.spark');
  const tip = page.locator('.spark-tip');
  await expect(spark).toBeVisible();
  await expect(spark).toHaveAttribute('tabindex', '0');

  // No persistent hint — the full numbers (with 'sample') are hidden until asked for.
  await expect(page.locator('.tput-hint')).toHaveCount(0);
  await expect(tip).toBeHidden();

  // Hover reveals a unit-bearing value plus the derived sample stats.
  await spark.hover({position: {x: 150, y: 90}});
  await expect(tip).toBeVisible();
  await expect(tip.locator('.spark-tip-value')).toHaveText(/\d+\s*Mb\/s/);
  await expect(tip).toContainText('peak 74 Mb/s');
  await expect(tip).toContainText('sample');

  // Leaving the chart hides it again.
  await page.locator('.console-title').hover();
  await expect(tip).toBeHidden();

  // Keyboard: focusing the chart reveals a value and arrow keys move between points.
  await spark.focus();
  await expect(tip).toBeVisible();
  const first = await tip.locator('.spark-tip-value').textContent();
  await spark.press('ArrowLeft');
  const next = await tip.locator('.spark-tip-value').textContent();
  expect(next).not.toBe(first);
  await spark.press('Escape');
  await expect(tip).toBeHidden();

  // The tooltip is the live region, and only while it is visible: aria-live
  // inside a [hidden] subtree is never announced.
  await expect(tip).toHaveAttribute('aria-live', 'polite');

  // Duplicate sample values (58 at i9 and i16) must not break arrow navigation:
  // hovering i16 then ArrowRight advances to i17 (71), not back to i10 (74).
  const box = await spark.boundingBox();
  if (box) {
    await spark.hover({position: {x: Math.round(box.width * (16 / 19)), y: 90}});
    await expect(tip.locator('.spark-tip-value')).toHaveText('58 Mb/s');
    await spark.press('ArrowRight');
    await expect(tip.locator('.spark-tip-value')).toHaveText('71 Mb/s');
  }

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
