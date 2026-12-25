import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

/** Default Compact view: just the country selector + Connect button and a
 *  visible Expand control that opens the full Console app (and can collapse
 *  back). All core actions still work in Compact. */
test('compact default shows the country selector and expands to the full app', async ({page}) => {
  await page.setViewportSize({width: 380, height: 760});
  await page.goto('/');
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'compact');
  await expect(page.locator('.nord-hero')).toBeVisible();
  await expect(page.locator('.nord-country-list .nord-row')).toHaveCount(4);
  await expect(page.locator('.nord-map-card')).toBeHidden();
  await expect(page.locator('.right-col')).toBeHidden();
  await expect(page.locator('.console-head')).toBeHidden();
  await expect(page.getByRole('button', {name: 'Expand to full app'})).toBeVisible();

  // Search and pick still work in compact mode.
  await page.locator('#country-search').fill('sing');
  await expect(page.locator('.nord-row[data-country="SG"]')).toBeVisible();
  await expect(page.locator('.nord-row[data-country="CA"]')).toBeHidden();
  await page.locator('.nord-row[data-country="SG"]').click();
  await expect(page.locator('#announcement')).toHaveText('Country set to Singapore');
  await expect(page.locator('.hero-country-name')).toHaveText('Singapore');

  await expect(page.getByRole('button', {name: 'Connect', exact: true})).toBeVisible();
  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);

  // Expand to the full app, then collapse back.
  await page.getByRole('button', {name: 'Expand to full app'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await expect(page.locator('.nord-map-card')).toBeVisible();
  await page.setViewportSize({width: 1440, height: 900});
  await expect(page.getByRole('link', {name: 'Overview', exact: true})).toBeVisible();
  await page.getByRole('button', {name: 'Back to compact view'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'compact');
  await expect(page.locator('.nord-map-card')).toBeHidden();
});
