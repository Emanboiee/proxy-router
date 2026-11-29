import {test, expect} from '@playwright/test';

/**
 * Iteration C5 — the console logos must display the whole mascot, not a
 * cropped corner or a square stretched into the circular connection ring.
 */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.getByRole('link', {name: 'Overview', exact: true}).click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console logos show the full mascot without cropping or stretching', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await chooseConsole(page);

  const rail = page.locator('.rail-logo');
  const ring = page.locator('.power .node img');

  await expect(rail).toBeVisible();
  await expect(ring).toBeVisible();
  expect(await rail.evaluate(el => getComputedStyle(el).objectFit)).toBe('contain');
  expect(await ring.evaluate(el => getComputedStyle(el).objectFit)).toBe('contain');
  // The ring is circular, so the mascot inside it must be circular too.
  expect(await ring.evaluate(el => getComputedStyle(el).borderRadius)).toBe('50%');
  // The bundled asset actually loaded (not a broken image).
  expect(await ring.evaluate(el => (el as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);

  // The rail mark must stay uncropped on mobile too, not just on desktop.
  await page.setViewportSize({width: 390, height: 844});
  expect(await rail.evaluate(el => getComputedStyle(el).objectFit)).toBe('contain');
});
