import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** Full-design council P1 — routing mode must change state in the browser preview. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
}

test('routing mode switches in the browser preview without an internal error toast', async ({page}) => {
  await chooseConsole(page);
  await page.locator('#nav a[href="#profiles"]').click();
  await expect(page.locator('.console-title')).toHaveText('Routes');

  const modes = page.locator('.seg [data-action="routing-mode"]');
  await expect(modes).toHaveCount(3);

  const initialPressed = await page.locator('.seg [aria-pressed="true"]').first().textContent();
  // Pick a mode that is not currently pressed.
  const target = page.locator('.seg [data-action="routing-mode"]').filter({hasNotText: initialPressed ?? ''}).first();
  const targetLabel = (await target.textContent())?.trim() ?? '';
  await target.click();

  await expect(page.locator('.seg [aria-pressed="true"]')).toHaveCount(1);
  await expect(page.locator('.seg [aria-pressed="true"]')).toContainText(targetLabel);
  const toast = await page.locator('#toast').textContent();
  expect(toast ?? '').not.toContain('invoke');
  expect(toast ?? '').not.toContain('undefined');
});
