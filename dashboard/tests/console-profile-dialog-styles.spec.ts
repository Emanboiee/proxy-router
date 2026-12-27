import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** Council P1 — the profile editor opened from console Routes must use console tokens. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#profiles"]').click();
  await expect(page.locator('.console-title')).toHaveText('Routes');
}

test('profile editor dialog uses console tokens', async ({page}) => {
  await chooseConsole(page);
  await page.locator('.console-page [data-action="new-profile"]').click();
  const editor = page.locator('#profile-dialog .editor').first();
  await expect(editor).toBeVisible();
  const styles = await editor.evaluate(el => {
    const cs = getComputedStyle(el);
    return {accent: cs.getPropertyValue('--accent').trim(), surface: cs.getPropertyValue('--surface').trim()};
  });
  expect(styles.accent).toBe('#d4ff62');
  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
