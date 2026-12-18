import { test, expect } from '@playwright/test';

test('world map selects a country, pins a WireGuard provider, and clears to automatic', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, 'isTauri', { value: true });
    const providers = [
      {
        id: 'proton', name: 'Proton', kind: 'wireguard', status: 'unknown', latency: null,
        server: '15-US-FREE-36', servers: ['15-US-FREE-36', '22-DE-FREE-1'],
        preferredServer: null, preferredCountry: null as string | null,
        serverCountries: { '15-US-FREE-36': 'US', '22-DE-FREE-1': 'DE' },
        capabilities: { serverSelection: true, reconnect: false, countrySelection: true },
      },
      {
        id: 'warp', name: 'Cloudflare WARP', kind: 'custom', status: 'unknown', latency: null,
        server: 'Automatic endpoint', servers: [], preferredServer: null, preferredCountry: null,
        serverCountries: {}, capabilities: { serverSelection: false, reconnect: true, countrySelection: false },
      },
    ];
    const state = {
      profiles: [{ id: 'school', name: 'School', providerId: 'proton', routeMode: 'selective', domains: ['ai.example'], autoSubdomains: false, fallback: 'direct' }],
      providers, activeProfileId: 'school',
    };
    const calls: Array<{ command: string; args: unknown }> = [];
    (window as any).__countryCalls = calls;
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {
        invoke: (command: string, args?: any) => {
          calls.push({ command, args });
          if (command === 'get_dashboard_state') return Promise.resolve(structuredClone(state));
          if (command === 'get_config') return Promise.resolve({ preset: 'school', providers: { proton: { directory: true } }, routes: [] });
          if (command === 'get_exit_map') {
            return Promise.resolve({
              generatedAt: 1,
              countries: [
                { code: 'US', name: 'United States', lat: 38, lon: -97, flag: '🇺🇸', serverCount: 2, providers: ['proton'], pinned: providers[0].preferredCountry === 'US', active: true, healthy: 1, blocked: 0, cooled: 1, bestLatencyMs: 42.5 },
                { code: 'DE', name: 'Germany', lat: 51, lon: 9, flag: '🇩🇪', serverCount: 1, providers: ['proton'], pinned: providers[0].preferredCountry === 'DE', active: false, healthy: 0, blocked: 0, cooled: 0, bestLatencyMs: null },
              ],
              providers: [{ id: 'proton', name: 'Proton', kind: 'wireguard', pinnedCountry: providers[0].preferredCountry, fallback: false, activeServer: '15-US-FREE-36', activeCountry: 'US', serverCount: 2, unknownCountries: 0 }],
            });
          }
          if (command === 'set_provider_country') {
            providers[0].preferredCountry = args?.country ?? null;
            return Promise.resolve(structuredClone(state));
          }
          if (['get_live_status', 'cached_live_status'].includes(command)) return Promise.resolve({ state: 'connected', status: { up: true }, age_ms: 0 });
          return Promise.resolve({});
        },
      },
    });
  });

  await page.goto('/');
  await page.getByRole('link', { name: 'World', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'World', exact: true })).toBeVisible();
  await expect(page.locator('svg.world-map path.world-country').first()).toBeVisible();
  await expect(page.locator('svg.world-map path[data-country="US"]')).toHaveClass(/has-exits/);
  await expect(page.locator('path[data-country="US"]')).toHaveAttribute('aria-label', 'United States, 2 installed exits');

  await page.locator('path[data-country="US"]').click({ force: true });
  await expect(page.locator('path[data-country="US"]')).toHaveAttribute('aria-pressed', 'true');
  const detail = page.locator('.world-detail');
  await expect(detail.getByRole('heading', { name: /United States/ })).toBeVisible();
  await expect(detail).toContainText('Installed exits2');
  await expect(detail).toContainText('Healthy1');
  await expect(detail).toContainText('Cooling down1');
  await expect(detail).toContainText('Best latency42.5 ms');

  await detail.getByRole('button', { name: 'Connect via United States', exact: true }).click();
  await expect(page.locator('#announcement')).toHaveText('Country pin set to United States');
  await expect(detail.getByRole('button', { name: 'Connected via United States', exact: true })).toBeDisabled();
  await expect(page.locator('.world-pin-row')).toContainText('United States');
  const calls = await page.evaluate(() => (window as any).__countryCalls as Array<{ command: string; args: unknown }>);
  expect(calls).toContainEqual({ command: 'set_provider_country', args: { providerId: 'proton', country: 'US' } });

  await page.getByRole('button', { name: 'Automatic (any country)', exact: true }).click();
  await expect(page.locator('#announcement')).toHaveText('Country pin cleared · any country');
  await expect(page.getByRole('button', { name: 'Automatic (any country)', exact: true })).toBeDisabled();
  await expect(detail.getByRole('button', { name: 'Connect via United States', exact: true })).toBeEnabled();
  const after = await page.evaluate(() => (window as any).__countryCalls as Array<{ command: string; args: unknown }>);
  expect(after).toContainEqual({ command: 'set_provider_country', args: { providerId: 'proton', country: null } });

  await page.locator('path[data-country="DE"]').click({ force: true });
  await expect(page.locator('.world-detail').getByRole('heading', { name: /Germany/ })).toBeVisible();
  await expect(page.locator('.world-detail')).toContainText('Best latency—');
});
