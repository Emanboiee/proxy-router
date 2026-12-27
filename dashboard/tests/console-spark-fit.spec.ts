import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C13 P1 fix — tooltip fits and follows at narrow widths. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 390, height: 844});
  await page.goto('/');
  await page.locator('#menu').click();
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await page.locator('#menu').click();
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console Throughput tooltip fits the viewport and tracks the pointer on mobile', async ({page}) => {
  await chooseConsole(page);
  const spark = page.locator('svg.spark');
  const tip = page.locator('.spark-tip');
  const box = await spark.boundingBox();
  expect(box).not.toBeNull();
  const b = box!;

  // Hover near the left and right edges of the chart.
  await page.mouse.move(b.x + b.width * 0.1, b.y + b.height / 2);
  await expect(tip).toBeVisible();
  const leftBox = (await tip.boundingBox())!;
  await page.mouse.move(b.x + b.width * 0.9, b.y + b.height / 2);
  await expect(tip).toBeVisible();
  const rightBox = (await tip.boundingBox())!;

  // Never clipped by the 390px viewport.
  expect(leftBox.x).toBeGreaterThanOrEqual(0);
  expect(leftBox.x + leftBox.width).toBeLessThanOrEqual(390);
  expect(rightBox.x).toBeGreaterThanOrEqual(0);
  expect(rightBox.x + rightBox.width).toBeLessThanOrEqual(390);

  // Still follows the pointer (not pinned to a fixed x).
  expect(rightBox.x - leftBox.x).toBeGreaterThan(20);

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
