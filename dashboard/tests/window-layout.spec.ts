import {test, expect, type Page} from '@playwright/test';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {LAYOUT_PRESETS, fitWindowLayout} from '../src/window-layout';

interface MockOptions { currentMonitor?: boolean }

/**
 * Minimal Tauri window bridge. Records the serialized IPC payloads the
 * dashboard sends, so the tests assert the native contract (logical inner
 * size + physical outer position), not CSS.
 */
async function installTauriMock(page: Page, options: MockOptions = {}): Promise<void> {
  await page.addInitScript((opts: MockOptions) => {
    const state = window as unknown as {
      __sizes: unknown[]; __positions: unknown[]; __TAURI_INTERNALS__: unknown;
    };
    state.__sizes = [];
    state.__positions = [];
    Object.defineProperty(window, 'isTauri', {value: true});
    const monitor = {
      name: 'Test display', size: {width: 3200, height: 2000}, position: {x: 0, y: 0},
      workArea: {position: {x: 0, y: 48}, size: {width: 3200, height: 1896}}, scaleFactor: 2,
    };
    state.__TAURI_INTERNALS__ = {
      metadata: {currentWindow: {label: 'main'}},
      invoke: async (command: string, payload: Record<string, unknown>) => {
        if (command === 'plugin:window|current_monitor') return opts.currentMonitor === false ? null : monitor;
        if (command === 'plugin:window|primary_monitor') return monitor;
        if (command === 'plugin:window|is_maximized') return false;
        if (command === 'plugin:window|inner_size') return {width: 2000, height: 1400};
        if (command === 'plugin:window|outer_size') return {width: 2000, height: 1456};
        if (command === 'plugin:window|outer_position') return {x: 100, y: 100};
        if (command === 'plugin:window|set_size') {
          state.__sizes.push(payload.value);
        }
        if (command === 'plugin:window|set_position') state.__positions.push(payload.value);
        if (command === 'get_dashboard_state') return {profiles: [], providers: [], activeProfileId: null};
        if (command === 'get_live_status' || command === 'cached_live_status') return {state: 'disconnected', status: {up: false}, age_ms: 0};
        return null;
      },
    };
  }, options);
}

const recorded = (page: Page, key: '__sizes' | '__positions') =>
  page.evaluate(name => (window as unknown as Record<string, unknown[]>)[name], key);

const lastRecorded = async (page: Page, key: '__sizes' | '__positions') => (await recorded(page, key)).at(-1);

// The dashboard now opens in Compact by default; expand to the full Console
// app for legacy specs that navigate the full chrome.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'compact'); } catch {}
  });
});


test('native presets account for Retina scaling, window frame, and usable display area', () => {
  const area = {x: -2560, y: 48, width: 2560, height: 1392};
  const current = {x: -2500, y: 80, width: 1800, height: 1200};
  const frame = {width: 0, height: 56};
  const horizontal = fitWindowLayout('horizontal', area, 2, frame, current);
  const vertical = fitWindowLayout('vertical', area, 2, frame, current);
  expect(horizontal).toMatchObject({width: 1280, height: 668});
  expect(vertical).toMatchObject({width: 560, height: 668});
  for (const rect of [horizontal, vertical]) {
    expect(rect.x).toBeGreaterThanOrEqual(area.x);
    expect(rect.y).toBeGreaterThanOrEqual(area.y);
    expect(rect.x + rect.width * 2 + frame.width).toBeLessThanOrEqual(area.x + area.width);
    expect(rect.y + rect.height * 2 + frame.height).toBeLessThanOrEqual(area.y + area.height);
  }
});

test('large displays use distinct promised sizes; invalid monitor data fails before resizing', () => {
  const area = {x: 0, y: 0, width: 2560, height: 1440};
  expect(fitWindowLayout('vertical', area, 1, {width: 0, height: 28}, area)).toMatchObject({width: 560, height: 820});
  expect(fitWindowLayout('horizontal', area, 1, {width: 0, height: 28}, area)).toMatchObject({width: 1440, height: 900});
  expect(() => fitWindowLayout('vertical', area, 0, {width: 0, height: 28}, area)).toThrow();
  // No usable area left after the frame, or less than one logical pixel.
  expect(() => fitWindowLayout('vertical', {x: 0, y: 0, width: 100, height: 100}, 1, {width: 100, height: 0}, area)).toThrow();
  expect(() => fitWindowLayout('vertical', {x: 0, y: 0, width: 10, height: 10}, 20, {width: 0, height: 0}, area)).toThrow();
  const small = {x: 0, y: 24, width: 1281, height: 781};
  const fractional = fitWindowLayout('horizontal', small, 1.25, {width: 2, height: 31}, area);
  expect(fractional.x + Math.ceil(fractional.width * 1.25) + 2).toBeLessThanOrEqual(1281);
  expect(fractional.y + Math.ceil(fractional.height * 1.25) + 31).toBeLessThanOrEqual(805);
});

test('native window minimum sizes leave room for compact and full presets', () => {
  for (const file of ['tauri.conf.json', 'tauri.windows.conf.json']) {
    const config = JSON.parse(readFileSync(fileURLToPath(new URL(`../src-tauri/${file}`, import.meta.url)), 'utf8'));
    const windowConfig = config.app.windows[0] as {minWidth: number; minHeight: number};
    expect(windowConfig.minWidth).toBeLessThanOrEqual(LAYOUT_PRESETS.compact.width);
    expect(windowConfig.minHeight).toBeLessThanOrEqual(LAYOUT_PRESETS.compact.height);
    expect(windowConfig.minWidth).toBeLessThanOrEqual(LAYOUT_PRESETS.vertical.width);
    expect(windowConfig.minHeight).toBeLessThanOrEqual(LAYOUT_PRESETS.vertical.height);
  }
});

test('desktop startup and persisted preset changes resize and position the native window once per change', async ({page}) => {
  await installTauriMock(page);
  await page.goto('/#appearance');
  await expect.poll(async () => (await recorded(page, '__sizes')).length).toBe(1);
  expect(await lastRecorded(page, '__sizes')).toMatchObject({size: {type: 'Logical', width: LAYOUT_PRESETS.compact.width, height: LAYOUT_PRESETS.compact.height}});
  await page.locator('button[data-layout="vertical"]').click();
  await expect.poll(async () => (await recorded(page, '__sizes')).length).toBe(2);
  expect(await lastRecorded(page, '__sizes')).toMatchObject({size: {type: 'Logical', width: 560, height: 820}});
  expect(await lastRecorded(page, '__positions')).toMatchObject({position: {type: 'Physical', x: 540, y: 48}});
  await page.reload();
  await expect.poll(async () => (await recorded(page, '__sizes')).length).toBe(1);
  expect(await lastRecorded(page, '__sizes')).toMatchObject({size: {type: 'Logical', width: LAYOUT_PRESETS.compact.width, height: LAYOUT_PRESETS.compact.height}});
  await page.locator('button[data-layout="horizontal"]').click();
  await expect.poll(async () => (await recorded(page, '__sizes')).length).toBe(2);
  expect(await lastRecorded(page, '__sizes')).toMatchObject({size: {type: 'Logical', width: 1440, height: 900}});
  expect(await lastRecorded(page, '__positions')).toMatchObject({position: {type: 'Physical', x: 0, y: 48}});
});

test('falls back to the primary monitor when the current monitor is unknown', async ({page}) => {
  await installTauriMock(page, {currentMonitor: false});
  await page.goto('/#appearance');
  await expect.poll(async () => (await recorded(page, '__sizes')).length).toBe(1);
  expect(await lastRecorded(page, '__sizes')).toMatchObject({size: {type: 'Logical', width: LAYOUT_PRESETS.compact.width, height: LAYOUT_PRESETS.compact.height}});
});

test('rapid preset changes are serialized so the last choice wins', async ({page}) => {
  await installTauriMock(page);
  await page.goto('/#appearance');
  await expect.poll(async () => (await recorded(page, '__sizes')).length).toBe(1);
  await page.evaluate(() => {
    document.querySelector('button[data-layout="vertical"]')!.dispatchEvent(new MouseEvent('click', {bubbles: true}));
    document.querySelector('button[data-layout="horizontal"]')!.dispatchEvent(new MouseEvent('click', {bubbles: true}));
  });
  await expect.poll(async () => (await recorded(page, '__sizes')).length).toBe(3);
  expect(await lastRecorded(page, '__sizes')).toMatchObject({size: {type: 'Logical', width: 1440, height: 900}});
});
