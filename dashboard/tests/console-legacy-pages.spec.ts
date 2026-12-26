import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C15 — legacy pages get the console identity when the console layout is active. */
async function chooseConsole(page: import('@playwright/test').Page, width = 1440): Promise<void> {
  await page.setViewportSize({width, height: 900});
  await page.goto('/');
  if (width < 651) await page.locator('#menu').click();
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  if (width < 651) await page.locator('#menu').click();
}

const PAGES: Array<[string, string]> = [
  ['providers', 'Providers'],
  ['connectivity', 'Network'],
  ['settings', 'Settings'],
  ['appearance', 'Appearance'],
];

test('legacy pages carry the console title and identity in console layout', async ({page}) => {
  await chooseConsole(page);
  for (const [hash, label] of PAGES) {
    await page.locator(`#nav a[href="#${hash}"]`).click();
    const title = page.locator('.console-page .console-title');
    await expect(title).toBeVisible();
    await expect(title).toHaveText(label);
    expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
  }
});

test('legacy pages keep their controls usable in console layout', async ({page}) => {
  await chooseConsole(page);
  await page.locator('#nav a[href="#settings"]').click();
  await expect(page.locator('.console-page')).toBeVisible();
  await page.locator('#nav a[href="#appearance"]').click();
  await expect(page.getByRole('button', {name: /Console/}).first()).toBeVisible();
  // Native selects are enhanced into custom comboboxes; require a visible trigger.
  expect(await page.locator('.console-page .select-trigger:visible').count()).toBeGreaterThan(0);
});
