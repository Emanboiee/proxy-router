import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** Full design council P2s — console has its own deliberate motion, not disabled/legacy. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('console power ring animates its state colour and respects reduced motion', async ({page}) => {
  await chooseConsole(page);
  const arc = page.locator('.power .arc').first();
  const transition = await arc.evaluate(el => getComputedStyle(el).transitionProperty + ' ' + getComputedStyle(el).transitionDuration);
  expect(transition).toMatch(/stroke/);
  expect(transition).not.toMatch(/0s$/);

  // Reduced motion disables the transition.
  await page.emulateMedia({reducedMotion: 'reduce'});
  const reduced = await arc.evaluate(el => getComputedStyle(el).transitionDuration);
  expect(reduced).toMatch(/0s/);
});
