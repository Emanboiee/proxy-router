import {test, expect} from '@playwright/test';

/** The Overview world map groups nearby country pins into one cluster bubble,
 *  opens a country menu for the cluster, and keeps pins compact (not stretched
 *  by the global 44px button touch target). */
test('world map clusters nearby countries and pins a country from the cluster menu', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 900});
  await page.addInitScript(() => {
    Object.defineProperty(window, 'isTauri', {value: true});
    const countries: Record<string, string> = {
      'US-FREE-1': 'US', 'US-FREE-2': 'US',
      'NL-FREE-1': 'NL', 'NL-FREE-2': 'NL',
      'NO-FREE-1': 'NO', 'NO-FREE-2': 'NO', 'NO-FREE-3': 'NO',
      'CH-FREE-1': 'CH', 'PL-FREE-1': 'PL', 'RO-FREE-1': 'RO',
    };
    const providers: any[] = [
      {id: 'proton', name: 'Proton', kind: 'wireguard', status: 'unknown', latency: null,
       server: 'US-FREE-1', servers: Object.keys(countries), preferredServer: null, preferredCountry: null,
       serverCountries: countries, capabilities: {serverSelection: true, countrySelection: true, reconnect: false}},
    ];
    const state = {profiles: [{id: 'school', name: 'School', providerId: 'proton', routeMode: 'selective',
      domains: ['ai.example'], autoSubdomains: false, fallback: 'direct'}], providers, activeProfileId: 'school'};
    const calls: any[] = [];
    (window as any).__mapCalls = calls;
    const coords: Record<string, [number, number]> = {
      US: [38, -97], NL: [52.13, 5.29], NO: [60.5, 8.5], CH: [46.8, 8.2], PL: [51.9, 19.4], RO: [45.9, 24.9],
    };
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {
        invoke: (command: string, args?: any) => {
          calls.push({command, args});
          if (command === 'get_dashboard_state') return Promise.resolve(structuredClone(state));
          if (command === 'get_config') return Promise.resolve({preset: 'school', providers: {proton: {directory: true}}, routes: [], routing: {default_provider: 'proton', mode: 'default'}});
          if (command === 'get_exit_map') return Promise.resolve({
            generatedAt: 1,
            countries: Object.entries(coords).map(([code, [lat, lon]]) => ({code, name: code, lat, lon, flag: '', serverCount: 1, providers: ['proton'], pinned: false, active: false, healthy: 0, blocked: 0, cooled: 0, bestLatencyMs: null})),
            providers: [],
          });
          if (command === 'set_provider_country') {
            providers[0].preferredCountry = args?.country ?? null;
            return Promise.resolve(structuredClone(state));
          }
          if (['get_live_status', 'cached_live_status'].includes(command)) return Promise.resolve({state: 'disconnected', status: {up: false}, age_ms: 0});
          return Promise.resolve({});
        },
      },
    });
  });

  await page.goto('/');
  await page.getByRole('button', {name: 'Expand to full app'}).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'console');

  // No country polygon may jump across the antimeridian (that drew a streak
  // across the whole map for Russia/Fiji).
  const streaks = await page.evaluate(() => {
    let count = 0;
    for (const el of document.querySelectorAll('.world-country')) {
      const tokens = (el.getAttribute('d') ?? '').match(/[MLZ]|-?\d+(?:\.\d+)?/g) ?? [];
      let i = 0; let lastX: number | null = null;
      while (i < tokens.length) {
        const cmd = tokens[i++];
        if (cmd === 'Z') { lastX = null; continue; }
        const x = Number(tokens[i++]); i++;
        if (cmd === 'L' && lastX !== null && Math.abs(x - lastX) > 180) count++;
        lastX = x;
      }
    }
    return count;
  });
  expect(streaks).toBe(0);

  // Norway, Netherlands, Switzerland and Poland collapse into one cluster
  // bubble; Romania and the US stay as separate single-country pins.
  const pins = page.locator('.map-pin');
  await expect(pins).toHaveCount(3);
  const cluster = page.locator('.map-pin.is-cluster');
  await expect(cluster).toHaveCount(1);
  // No numbers on the map; tooltips carry the country / count details.
  await expect(page.locator('.map-pin')).toHaveText(['', '', '']);
  await expect(cluster).toHaveAttribute('data-tooltip', '4 countries · 7 configs');
  const box = (await cluster.boundingBox())!;
  expect(box.height).toBeLessThanOrEqual(30);
  expect(box.width).toBeLessThanOrEqual(34);

  await cluster.click();
  const menu = page.locator('.map-cluster-menu');
  await expect(menu).toBeVisible();
  await expect(menu.getByRole('menuitem')).toHaveCount(4);
  await menu.locator('[data-country="CH"]').click();
  await expect(page.locator('#announcement')).toHaveText('Country set to Switzerland');
  await expect(page.locator('.hero-country-name')).toHaveText('Switzerland');
  const calls = await page.evaluate(() => (window as any).__mapCalls as Array<{command: string; args: unknown}>);
  expect(calls).toContainEqual({command: 'set_provider_country', args: {providerId: 'proton', country: 'CH'}});
  await expect(page.locator('.map-cluster-menu')).toHaveCount(0);

  // Single-country pin pins directly.
  await page.locator('.map-pin[data-country="US"]').click();
  await expect(page.locator('#announcement')).toHaveText('Country set to United States');
});
