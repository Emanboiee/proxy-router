import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C15 — Appearance/Providers studio cards use the console palette in console layout. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
}

test('legacy studios inherit the console accent token', async ({page}) => {
  await chooseConsole(page);
  await page.locator('#nav a[href="#appearance"]').click();
  await expect(page.locator('.console-page .console-title')).toHaveText('Appearance');
  const studio = page.locator('.console-page .appearance-studio').first();
  await expect(studio).toBeVisible();
  const colors = await page.evaluate(() => {
    const studio = document.querySelector('.console-page .appearance-studio')!;
    return {
      accent: getComputedStyle(studio).getPropertyValue('--accent').trim(),
      consoleAccent: getComputedStyle(document.documentElement).getPropertyValue('--console-accent').trim(),
    };
  });
  expect(colors.accent).toBe(colors.consoleAccent);
});
