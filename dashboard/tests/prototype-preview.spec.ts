import {test, expect} from '@playwright/test';


test('browser preview Horizontal Home keeps the searchable country panel', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('button', {name: 'Expand to full app'}).click();
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Horizontal/}).click();
  await page.getByRole('link', {name: 'Home', exact: true}).click();
  const panel = page.locator('.country-panel');
  await expect(panel).toBeVisible();
  const rows = panel.locator('button.country-row');
  await expect(rows).toHaveCount(4);
  expect(await rows.allTextContents()).toEqual([
    'AutomaticANY',
    'NetherlandsNL',
    'SingaporeSG',
    'United StatesUS',
  ]);
  await expect(rows.nth(0).locator('svg.globe-icon')).toBeVisible();
  await expect(rows.nth(1).locator('img.flag-img')).toHaveAttribute('src', '/flags/nl.svg');
  await expect(rows.nth(2).locator('img.flag-img')).toHaveAttribute('src', '/flags/sg.svg');
  await expect(rows.nth(3).locator('img.flag-img')).toHaveAttribute('src', '/flags/us.svg');
  await expect(panel.locator('.country-current-name')).toHaveText('United States');
  await expect(rows.nth(0)).toHaveAttribute('aria-pressed', 'true');

  await panel.locator('#country-search').fill('sing');
  await expect(rows.nth(1)).toBeHidden();
  await expect(rows.nth(2)).toBeVisible();
  await expect(rows.nth(3)).toBeHidden();
  await panel.locator('#country-search').fill('zzz');
  await expect(panel.locator('[data-country-empty]')).toBeVisible();
  await panel.locator('#country-search').fill('');

  await rows.nth(2).click();
  await expect(page.locator('#announcement')).toHaveText('Country set to Singapore');
  await expect(panel.locator('.country-current-name')).toHaveText('Singapore');
  await expect(rows.nth(2)).toHaveAttribute('aria-pressed', 'true');

  await rows.nth(0).click();
  await expect(page.locator('#announcement')).toHaveText('Country set to automatic · any country');
  await expect(panel.locator('.country-current-name')).toHaveText('United States');
  await expect(rows.nth(0)).toHaveAttribute('aria-pressed', 'true');
});

test('browser preview opens in Compact by default and expands to Console Overview', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'compact');
  await expect(page.locator('.hero button.country-row')).toHaveCount(4);
  await page.getByRole('button', {name: 'Expand to full app'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  const hero = page.locator('.hero');
  await expect(hero.locator('button.country-row')).toHaveCount(4);
  await expect(hero.getByRole('heading', {name: 'United States'})).toBeVisible();

  await hero.locator('button.country-row[data-country="SG"]').click();
  await expect(page.locator('#announcement')).toHaveText('Country set to Singapore');
  await expect(hero.getByRole('heading', {name: 'Singapore'})).toBeVisible();

  await hero.locator('button.country-row[data-country=""]').click();
  await expect(page.locator('#announcement')).toHaveText('Country set to automatic · any country');
  await expect(hero.getByRole('heading', {name: 'United States'})).toBeVisible();
});
