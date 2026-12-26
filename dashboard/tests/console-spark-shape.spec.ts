import {test, expect} from '@playwright/test';

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});


/** C13 — the hover tooltip keeps a stable shape, stays in the card, and its caret points at the sample. */
async function chooseConsole(page: import('@playwright/test').Page, width: number, height: number): Promise<void> {
  await page.setViewportSize({width, height});
  await page.goto('/');
  if (width < 651) await page.locator('#menu').click();
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  if (width < 651) await page.locator('#menu').click();
  await page.locator('#nav a[href="#home"]').click();
  await expect(page.locator('.console-title')).toBeVisible();
}

for (const [width, height, fraction] of [[1440, 900, 0.9], [390, 844, 0.75]] as const) {
  test(`tooltip keeps a stable width and caret at ${width}px`, async ({page}) => {
    await chooseConsole(page, width, height);
    const spark = page.locator('svg.spark');
    const tip = page.locator('.spark-tip');
    const value = page.locator('.spark-tip-value');
    const box = (await spark.boundingBox())!;
    await page.mouse.move(box.x + box.width * fraction, box.y + box.height / 2);
    await expect(tip).toBeVisible();

    const tipBox = (await tip.boundingBox())!;
    // Stable width: a full stat line, never a 76px sliver with wrapped value.
    expect(tipBox.width).toBeGreaterThanOrEqual(300);
    const valueBox = (await value.boundingBox())!;
    expect(valueBox.height).toBeLessThanOrEqual(34);

    // The card (spark parent) contains the tooltip vertically.
    const cardBox = (await page.locator('.card').filter({has: page.getByRole('heading', {name: 'Throughput'})}).boundingBox())!;
    expect(tipBox.y + tipBox.height).toBeLessThanOrEqual(cardBox.y + cardBox.height + 2);

    // Caret lands near the hovered x, in the tooltip's own coordinate space.
    const caret = await tip.evaluate(el => parseFloat(getComputedStyle(el).getPropertyValue('--caret-x')) || 0);
    const pointerX = box.x + box.width * fraction;
    expect(Math.abs(tipBox.x + caret - pointerX)).toBeLessThan(45);
  });
}
