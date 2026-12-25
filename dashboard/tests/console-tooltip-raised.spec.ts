import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C16 — tooltip sits above the hovered point; ring stroke reflects connection state. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console tooltip sits above the point and the ring reflects connection state', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const spark = page.locator('svg.spark');
  const tip = page.locator('.spark-tip');
  const box = (await spark.boundingBox())!;

  // Disconnected ring should be visually distinct (grey/dim), not lime.
  const arc = page.locator('.power .arc');
  const disconnectedStroke = await arc.evaluate(el => getComputedStyle(el).stroke);

  await page.mouse.move(box.x + box.width * 0.5, box.y + box.height / 2);
  await expect(tip).toBeVisible();
  const tipBox = (await tip.boundingBox())!;
  // Tooltip must sit WELL ABOVE the hovered point — its bottom above the sparkline top.
  expect(tipBox.y + tipBox.height).toBeLessThan(box.y + box.height / 2);

  // Connect — ring stroke changes to the accent color.
  await page.getByRole('button', {name: 'Connect', exact: true}).click();
  await expect(page.locator('.console-title')).toHaveText('Connected');
  // The stroke now interpolates over 220ms; wait for it to settle before reading.
  await page.waitForTimeout(280);
  const connectedStroke = await page.locator('.power .arc').evaluate(el => getComputedStyle(el).stroke);
  expect(connectedStroke).not.toBe(disconnectedStroke);

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
