import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C14 — console Overview exposes the real profile/routes picker. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console Overview has a working profile picker', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const picker = page.locator('.console-page [data-profile-picker]');
  await expect(picker).toBeVisible();
  const trigger = picker.locator('[data-profile-trigger]');
  await expect(trigger).toBeVisible();
  const initialName = (await trigger.textContent())?.trim() ?? '';
  expect(initialName.length).toBeGreaterThan(0);

  // Opening reveals real profile options; selecting one updates the picker.
  await trigger.click();
  const options = picker.locator('[data-profile-option]');
  expect(await options.count()).toBeGreaterThan(1);
  const other = options.filter({hasNotText: initialName}).first();
  const targetName = ((await other.textContent()) ?? '').trim();
  await other.click();
  await expect(trigger).toContainText(targetName);

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
