import { selectWeb } from './select-web';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('top bar country selector pins a provider to Singapore and back to automatic', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, 'isTauri', { value: true });
    const providers = [
      {
        id: 'proton', name: 'Proton', kind: 'wireguard', status: 'unknown', latency: null,
        server: '15-US-FREE-36',
        servers: ['15-US-FREE-36', '22-DE-FREE-1', '03-SG-FREE-9'],
        preferredServer: null, preferredCountry: null as string | null,
        serverCountries: { '15-US-FREE-36': 'US', '22-DE-FREE-1': 'DE', '03-SG-FREE-9': 'SG' },
        capabilities: { serverSelection: true, reconnect: false, countrySelection: true },
      },
      {
        id: 'warp', name: 'Cloudflare WARP', kind: 'custom', status: 'unknown', latency: null,
        server: 'Automatic endpoint', servers: [], preferredServer: null, preferredCountry: null,
        serverCountries: {}, capabilities: { serverSelection: false, reconnect: true },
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
          if (command === 'get_config') return Promise.resolve({ preset: 'school', providers: { proton: { directory: true }, warp: { socks5: true } }, routes: [{ id: 'ai', provider: 'proton', domains: ['ai.example'] }, { id: 'chat', provider: 'warp', domains: ['chat.example'] }] });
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
  const topbar = page.locator('.topbar');
  await expect(topbar.locator('#preferred-country option')).toHaveCount(4);
  await expect(topbar.locator('#preferred-country option').nth(1)).toHaveText('🇩🇪 Germany (DE)');
  await expect(topbar.locator('#preferred-country option').nth(2)).toHaveText('🇸🇬 Singapore (SG)');
  await expect(topbar.locator('#preferred-country option').nth(3)).toHaveText('🇺🇸 United States (US)');
  await expect(page.locator('.server-current')).toBeHidden();
  await page.locator('.home-more-trigger').click();
  await expect(page.locator('.server-current')).toContainText('Proton · Current: 15-US-FREE-36');

  await selectWeb(topbar.locator('#preferred-country'), 'SG');
  await expect(page.locator('#announcement')).toHaveText('Country set to Singapore');
  const calls = await page.evaluate(() => (window as any).__countryCalls as Array<{ command: string; args: unknown }>);
  expect(calls).toContainEqual({ command: 'set_provider_country', args: { providerId: 'proton', country: 'SG' } });
  await expect(topbar.locator('#preferred-country')).toHaveValue('SG');

  await selectWeb(topbar.locator('#preferred-country'), '');
  await expect(page.locator('#announcement')).toHaveText('Country set to automatic · any country');
  const after = await page.evaluate(() => (window as any).__countryCalls as Array<{ command: string; args: unknown }>);
  expect(after).toContainEqual({ command: 'set_provider_country', args: { providerId: 'proton', country: null } });
  await expect(topbar.locator('#preferred-country')).toHaveValue('');

  await page.setViewportSize({ width: 390, height: 844 });
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.setViewportSize({ width: 1280, height: 720 });

  await selectWeb(page.locator('#server-provider'), 'warp');
  await expect(topbar.locator('#preferred-country')).toHaveCount(0);
  await expect(page.locator('#main')).toContainText('chooses its endpoint automatically');
  await expect(page.locator('#main')).not.toContainText('DEMO-');
});
