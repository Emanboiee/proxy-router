import {test, expect} from '@playwright/test';

/** C15 — legacy Settings/Appearance panel headings use the console heading scale. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
}

test('console legacy panel headings match the console scale', async ({page}) => {
  await chooseConsole(page);
  await page.locator('#nav a[href="#settings"]').click();
  await expect(page.locator('.console-page .console-title')).toHaveText('Settings');
  const bare = page.locator('.console-page .panel > h2').first();
  await expect(bare).toBeVisible();
  const size = await bare.evaluate(el => parseFloat(getComputedStyle(el).fontSize));
  expect(size).toBeLessThanOrEqual(18);
});
