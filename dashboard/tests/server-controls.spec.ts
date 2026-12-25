import {test, expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

// The dashboard now opens in Compact by default; expand for full-app specs.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'console'); } catch {}
  });
});



test('Overview country selector pins a provider to Singapore and back to automatic', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.addInitScript(() => {
    Object.defineProperty(window, 'isTauri', {value: true});
    const providers: any[] = [
      {id: 'proton', name: 'Proton', kind: 'wireguard', status: 'unknown', latency: null,
       server: '15-US-FREE-36', servers: ['15-US-FREE-36', '22-DE-FREE-1', '03-SG-FREE-9'],
       preferredServer: null, preferredCountry: null,
       serverCountries: {'15-US-FREE-36': 'US', '22-DE-FREE-1': 'DE', '03-SG-FREE-9': 'SG'},
       capabilities: {serverSelection: true, countrySelection: true, reconnect: false}},
      {id: 'warp', name: 'Cloudflare WARP', kind: 'custom', status: 'unknown', latency: null,
       server: 'Automatic endpoint', servers: [], preferredServer: null, preferredCountry: null,
       serverCountries: {}, capabilities: {serverSelection: false, reconnect: true}},
    ];
    const state = {profiles: [{id: 'school', name: 'School', providerId: 'proton', routeMode: 'selective',
      domains: ['ai.example'], autoSubdomains: false, fallback: 'direct'}], providers, activeProfileId: 'school'};
    const calls: any[] = [];
    (window as any).__countryCalls = calls;
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {
        invoke: (command: string, args?: any) => {
          calls.push({command, args});
          if (command === 'get_dashboard_state') return Promise.resolve(structuredClone(state));
          if (command === 'get_config') return Promise.resolve({
            preset: 'school',
            providers: {proton: {directory: true}},
            routes: [{id: 'r1', provider: 'proton', domains: ['ai.example'], auto_subdomains: false, fallback: 'direct'}],
            routing: {default_provider: 'proton', mode: 'default'},
          });
          if (command === 'get_exit_map') return Promise.resolve({
            generatedAt: 1,
            countries: [
              {code: 'DE', name: 'Germany', lat: 51, lon: 9, flag: '🇩🇪', serverCount: 1, providers: ['proton'], pinned: false, active: false, healthy: 1, blocked: 0, cooled: 0, bestLatencyMs: 38.2},
              {code: 'SG', name: 'Singapore', lat: 1, lon: 104, flag: '🇸🇬', serverCount: 1, providers: ['proton'], pinned: false, active: false, healthy: 1, blocked: 0, cooled: 0, bestLatencyMs: 19.4},
              {code: 'US', name: 'United States', lat: 38, lon: -97, flag: '🇺🇸', serverCount: 1, providers: ['proton'], pinned: false, active: true, healthy: 1, blocked: 0, cooled: 0, bestLatencyMs: 42.5},
            ],
            providers: [{id: 'proton', name: 'Proton', kind: 'wireguard', pinnedCountry: null, fallback: false, activeServer: '15-US-FREE-36', activeCountry: 'US', serverCount: 3, unknownCountries: 0}],
          });
          if (command === 'set_provider_country') {
            providers[0].preferredCountry = args?.country ?? null;
            return Promise.resolve(structuredClone(state));
          }
          if (['get_live_status', 'cached_live_status'].includes(command)) return Promise.resolve({state: 'connected', status: {up: true}, age_ms: 0});
          return Promise.resolve({});
        },
      },
    });
  });

  await page.goto('/');
  await page.getByRole('link', {name: 'Appearance', exact: true}).click();
  await page.getByRole('button', {name: /^Console/}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');
  await page.getByRole('link', {name: 'Overview', exact: true}).click();

  const hero = page.locator('.hero');
  const rows = hero.locator('button.country-row');
  await expect(rows).toHaveCount(4);
  expect(await rows.allTextContents()).toEqual([
    'AutomaticANY',
    'GermanyDE',
    'SingaporeSG',
    'United StatesUS',
  ]);
  await expect(rows.nth(0).locator('svg.globe-icon')).toBeVisible();
  await expect(rows.nth(1).locator('img.flag-img')).toHaveAttribute('src', '/flags/de.svg');
  await expect(rows.nth(2).locator('img.flag-img')).toHaveAttribute('src', '/flags/sg.svg');
  await expect(rows.nth(3).locator('img.flag-img')).toHaveAttribute('src', '/flags/us.svg');
  await expect(hero.getByRole('heading', {name: 'United States'})).toBeVisible();
  await expect(rows.nth(0)).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.topbar .country-row')).toHaveCount(0);
  await expect(page.locator('.status-page')).toHaveCount(0);

  await hero.locator('#country-search').fill('sing');
  await expect(rows.nth(1)).toBeHidden();
  await expect(rows.nth(2)).toBeVisible();
  await expect(rows.nth(3)).toBeHidden();
  await hero.locator('#country-search').fill('zzz');
  await expect(hero.locator('[data-country-empty]')).toBeVisible();
  await hero.locator('#country-search').fill('');

  await rows.nth(2).click();
  await expect(page.locator('#announcement')).toHaveText('Country set to Singapore');
  await expect(hero.getByRole('heading', {name: 'Singapore'})).toBeVisible();
  await expect(rows.nth(2)).toHaveAttribute('aria-pressed', 'true');
  const calls = await page.evaluate(() => (window as any).__countryCalls as Array<{command: string; args: unknown}>);
  expect(calls).toContainEqual({command: 'set_provider_country', args: {providerId: 'proton', country: 'SG'}});

  await rows.nth(0).click();
  await expect(page.locator('#announcement')).toHaveText('Country set to automatic · any country');
  await expect(rows.nth(0)).toHaveAttribute('aria-pressed', 'true');
  const after = await page.evaluate(() => (window as any).__countryCalls as Array<{command: string; args: unknown}>);
  expect(after).toContainEqual({command: 'set_provider_country', args: {providerId: 'proton', country: null}});

  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
  await page.setViewportSize({width: 390, height: 844});
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBeTruthy();
  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
});
