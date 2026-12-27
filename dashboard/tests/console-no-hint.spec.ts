import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C11 — the idle Throughput card has no instructional hint sub-text. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console Throughput has no idle hint sub-text but keeps an accessible hover tooltip', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  // The instructional "hover the line for values" sub-text is gone.
  await expect(page.locator('.tput-hint')).toHaveCount(0);

  // Values are still reachable on hover, with the honest sample marker.
  const spark = page.locator('svg.spark');
  const tip = page.locator('.spark-tip');
  await expect(tip).toBeHidden();
  await spark.hover({position: {x: 150, y: 90}});
  await expect(tip).toBeVisible();
  await expect(tip).toContainText('sample');

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
