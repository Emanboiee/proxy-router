import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/**
 * C8/C10 — the Throughput card carries cheap, derived sample details (peak,
 * latest, average) with an honesty marker. C10 moved them into a hover/focus
 * tooltip, so reveal the tip before reading. Everything is computed from the
 * existing fixed sample series: no polling, no new state, no network.
 */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console Throughput shows derived sample details without polling', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const detail = page.locator('.card').filter({has: page.getByRole('heading', {name: 'Throughput'})}).locator('.spark-tip .tput-detail');
  await page.locator('svg.spark').hover();
  await expect(detail).toBeVisible();
  // Exact derived string from the fixed series, with a unit and more numbers:
  // peak 74, avg 55, latest 60, min 36 Mb/s across 20 points.
  await expect(detail).toHaveText('peak 74 Mb/s · avg 55 Mb/s · latest 60 Mb/s · min 36 Mb/s · 20 pts · sample');

  // Cheap by construction: the numbers are a pure derivation of a fixed sample
  // series, so a real navigation away and back must reproduce them exactly,
  // and waiting must never refresh them (no polling timer updates the value).
  await page.locator('#nav a[href="#profiles"]').click();
  await expect(page.locator('.console-title')).toHaveText('Routes');
  await page.locator('#nav a[href="#home"]').click();
  await page.locator('svg.spark').hover();
  await expect(detail).toHaveText('peak 74 Mb/s · avg 55 Mb/s · latest 60 Mb/s · min 36 Mb/s · 20 pts · sample');
  await page.waitForTimeout(400);
  await expect(detail).toHaveText('peak 74 Mb/s · avg 55 Mb/s · latest 60 Mb/s · min 36 Mb/s · 20 pts · sample');
});
