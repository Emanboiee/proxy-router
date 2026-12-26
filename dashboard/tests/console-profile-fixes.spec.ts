import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C14 fixes: profile dropdown stays inside viewport; Overview offers a routes entry point. */
async function chooseConsole(page: import('@playwright/test').Page, width: number): Promise<void> {
  if (width < 651) await page.locator('#menu').click();
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  if (width < 651) await page.locator('#menu').click();
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

for (const width of [1440, 390]) {
  test(`profile dropdown stays inside the viewport at ${width}`, async ({page}) => {
    await page.setViewportSize({width, height: 900});
    await page.goto('/');
    await chooseConsole(page, width);
    await page.locator('.console-profile-picker [data-profile-trigger]').click();
    const menu = page.locator('.console-profile-picker .select-menu');
    await expect(menu).toBeVisible();
    const box = (await menu.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
    expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
  });
}

test('console Overview offers a routes entry point', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page, 1440);
  const routesLink = page.locator('.console-head a[href="#profiles"]');
  await expect(routesLink).toBeVisible();
  await expect(routesLink).toContainText(/routes/i);
});
