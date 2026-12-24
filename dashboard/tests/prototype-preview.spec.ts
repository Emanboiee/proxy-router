import {test, expect} from '@playwright/test';
import {selectWeb} from './select-web';

test('browser preview opens the Console country picker and selects a country locally', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/?layout=console');
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  const hero = page.locator('.hero');
  await expect(hero.locator('#preferred-country option')).toHaveCount(4);
  expect(await hero.locator('#preferred-country option').allTextContents()).toEqual([
    'Automatic',
    '🇳🇱 Netherlands (NL)',
    '🇸🇬 Singapore (SG)',
    '🇺🇸 United States (US)',
  ]);
  await expect(hero.getByRole('heading', {name: 'United States'})).toBeVisible();

  await selectWeb(hero.locator('#preferred-country'), 'SG');
  await expect(page.locator('#announcement')).toHaveText('Country set to Singapore');
  await expect(hero.getByRole('heading', {name: 'Singapore'})).toBeVisible();

  await selectWeb(hero.locator('#preferred-country'), '');
  await expect(page.locator('#announcement')).toHaveText('Country set to automatic · any country');
  await expect(hero.getByRole('heading', {name: 'United States'})).toBeVisible();
});
