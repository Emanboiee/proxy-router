import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** User redirect — profile management lives in the Routes tab, mirroring the legacy Profiles page. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
}

test('Routes tab manages profiles like the legacy Profiles page', async ({page}) => {
  await chooseConsole(page);
  await page.locator('#nav a[href="#profiles"]').click();
  await expect(page.locator('.console-title')).toHaveText('Routes');

  // Profile cards are listed in the Routes tab (legacy structure).
  const cards = page.locator('.console-page .profile-card');
  await expect(cards).toHaveCount(3);
  await expect(cards.first()).toContainText('School access');

  // Create profile lives here, not in the Overview header.
  const create = page.locator('.console-page [data-action="new-profile"]');
  await expect(create).toBeVisible();
  await create.click();
  const dialog = page.locator('#profile-dialog');
  await expect(dialog).toBeVisible();
  await dialog.locator('#profile-name').fill('Routes created profile');
  await dialog.locator('#profile-form button[type="submit"]').click();
  await expect(dialog).toBeHidden();
  await expect(page.locator('.console-page .profile-card').filter({hasText: 'Routes created profile'})).toHaveCount(1);
});
