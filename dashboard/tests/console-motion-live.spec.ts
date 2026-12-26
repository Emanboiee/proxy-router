import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** Full design council R2 — the power ring colour change must actually animate, not snap. */
async function chooseConsole(page: import('@playwright/test').Page): Promise<void> {
  await page.setViewportSize({width: 1440, height: 900});
  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

test('power ring stroke changes through a running animation', async ({page}) => {
  await chooseConsole(page);
  const before = await page.locator('.power .arc').evaluate(el => getComputedStyle(el).stroke);

  // Click without waiting for the post-action render to settle.
  await page.locator('.power').click({noWaitAfter: true});
  const running = await page.locator('.power .arc').evaluate(el => (el as Element).getAnimations().length);
  // A genuine transition starts at the old colour and interpolates to the new one.
  expect(running).toBeGreaterThan(0);
  await expect(page.getByRole('heading', {name: 'Connected'})).toBeVisible();
  // Poll instead of sleeping a fixed 280ms: wait for the animation to finish,
  // then the settled colour must differ from the pre-click one.
  await expect.poll(async () => page.locator('.power .arc').evaluate(el => (el as Element).getAnimations().length)).toBe(0);
  const after = await page.locator('.power .arc').evaluate(el => getComputedStyle(el).stroke);
  expect(before).not.toBe(after);
});
