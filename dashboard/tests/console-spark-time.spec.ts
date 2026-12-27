import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C13 — the throughput tooltip follows the pointer and names the sampled time. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console Throughput tooltip follows the pointer and shows a sample time', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const spark = page.locator('svg.spark');
  const tip = page.locator('.spark-tip');
  const time = tip.locator('.spark-tip-time');
  await expect(spark).toBeVisible();
  await expect(time).toHaveCount(1);
  await expect(tip).toBeHidden();

  // Hover left third → tooltip carries a HH:MM time and sits near the pointer.
  const box = await spark.boundingBox();
  expect(box).not.toBeNull();
  const b = box!;
  await spark.hover({position: {x: Math.round(b.width / 4), y: Math.round(b.height / 2)}});
  await expect(tip).toBeVisible();
  await expect(time).toHaveText(/^\d{2}:\d{2}/);
  const leftTip = await tip.boundingBox();
  expect(leftTip).not.toBeNull();

  // Hover right third → tooltip moves right with the pointer, time may change.
  await spark.hover({position: {x: Math.round(b.width * 3 / 4), y: Math.round(b.height / 2)}});
  await expect(tip).toBeVisible();
  const rightTip = await tip.boundingBox();
  expect(rightTip).not.toBeNull();
  expect(rightTip!.x).toBeGreaterThan(leftTip!.x + 20);

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
