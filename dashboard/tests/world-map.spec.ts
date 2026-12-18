import { test, expect, type Page } from '@playwright/test';

type MockProvider = Record<string, any>;
type MockCountry = Record<string, any>;

async function boot(page: Page, providers: MockProvider[], countries: MockCountry[]): Promise<void> {
  await page.addInitScript(({ providers, countries }) => {
    Object.defineProperty(window, 'isTauri', { value: true });
    const state = {
      profiles: [{ id: 'school', name: 'School', providerId: providers[0].id, routeMode: 'selective', domains: ['ai.example'], autoSubdomains: false, fallback: 'direct' }],
      providers, activeProfileId: 'school',
    };
    const calls: Array<{ command: string; args: unknown }> = [];
    (window as any).__countryCalls = calls;
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: {
        invoke: (command: string, args?: any) => {
          calls.push({ command, args });
          if (command === 'get_dashboard_state') return Promise.resolve(structuredClone(state));
          if (command === 'get_config') return Promise.resolve({ preset: 'school', providers: { [providers[0].id]: { directory: true } }, routes: [] });
          if (command === 'get_exit_map') {
            return Promise.resolve({
              generatedAt: 1,
              countries: countries.map(country => ({
                ...country,
                pinned: providers.some(provider => provider.preferredCountry === country.code),
                active: providers.some(provider => provider.serverCountries?.[provider.server] === country.code),
              })),
              providers: providers.filter(provider => provider.capabilities.countrySelection).map(provider => ({
                id: provider.id, name: provider.name, kind: provider.kind,
                pinnedCountry: provider.preferredCountry ?? null, fallback: false,
                activeServer: provider.server, activeCountry: provider.serverCountries?.[provider.server] ?? null,
                serverCount: Object.keys(provider.serverCountries ?? {}).length, unknownCountries: 0,
              })),
            });
          }
          if (command === 'set_provider_country') {
            const provider = providers.find(item => item.id === args?.providerId);
            if (provider) provider.preferredCountry = args?.country ?? null;
            return Promise.resolve(structuredClone(state));
          }
          if (['get_live_status', 'cached_live_status'].includes(command)) return Promise.resolve({ state: 'connected', status: { up: true }, age_ms: 0 });
          return Promise.resolve({});
        },
      },
    });
  }, { providers, countries });
}

async function mapPoint(page: Page, lon: number, lat: number): Promise<{ x: number; y: number }> {
  const map = page.locator('svg.world-map');
  await map.scrollIntoViewIfNeeded();
  const box = await map.boundingBox();
  if (!box) throw new Error('world map is not visible');
  return { x: box.x + box.width * ((lon + 180) / 360), y: box.y + box.height * ((83 - lat) / 141) };
}

function proton(): MockProvider {
  return {
    id: 'proton', name: 'Proton', kind: 'wireguard', status: 'unknown', latency: null,
    server: '15-US-FREE-36', servers: ['15-US-FREE-36', '22-DE-FREE-1'],
    preferredServer: null, preferredCountry: null,
    serverCountries: { '15-US-FREE-36': 'US', '22-DE-FREE-1': 'DE' },
    capabilities: { serverSelection: true, reconnect: false, countrySelection: true },
  };
}

const countries: MockCountry[] = [
  { code: 'US', name: 'United States', lat: 38, lon: -97, flag: '🇺🇸', serverCount: 2, providers: ['proton'], healthy: 1, blocked: 0, cooled: 1, bestLatencyMs: 42.5 },
  { code: 'DE', name: 'Germany', lat: 51, lon: 9, flag: '🇩🇪', serverCount: 1, providers: ['proton'], healthy: 0, blocked: 0, cooled: 0, bestLatencyMs: null },
];

test('hovering a country shows its exits and clicking connects the single provider', async ({ page }) => {
  await boot(page, [proton()], countries);
  await page.goto('/');
  await page.getByRole('link', { name: 'World', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'World', exact: true })).toBeVisible();
  await expect(page.locator('path[data-country="US"]')).toHaveAttribute('aria-label', 'United States, 2 installed exits');

  const us = await mapPoint(page, -97, 38);
  await page.mouse.move(us.x, us.y);
  const card = page.locator('.world-card');
  await expect(card).toBeVisible();
  await expect(card).toContainText('United States');
  await expect(card).toContainText('2 exits · 1 healthy · 1 cooling · 42.5 ms');
  await expect(card.getByRole('button', { name: 'Connect via Proton', exact: true })).toBeVisible();

  await page.mouse.click(us.x, us.y);
  await expect(page.locator('#announcement')).toHaveText('Country pin set to United States');
  await expect(page.locator('.world-pin-chip')).toContainText('United States');
  await expect(page.locator('path[data-country="US"]')).toHaveClass(/pinned/);
  const calls = await page.evaluate(() => (window as any).__countryCalls as Array<{ command: string; args: unknown }>);
  expect(calls).toContainEqual({ command: 'set_provider_country', args: { providerId: 'proton', country: 'US' } });

  await page.locator('.world-pin-chip button', { hasText: 'Clear' }).click();
  await expect(page.locator('#announcement')).toHaveText('Country pin cleared · any country');
  await expect(page.locator('.world-pin-chip')).toContainText('Automatic');

  await page.locator('path[data-country="US"]').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#announcement')).toHaveText('Country pin set to United States');

  const fr = await mapPoint(page, 2, 46);
  await page.mouse.click(fr.x, fr.y);
  await expect(page.locator('#announcement')).toHaveText('France: no installed exits');
});

test('a country served by two providers opens a chooser instead of guessing', async ({ page }) => {
  const mullvad: MockProvider = {
    id: 'mullvad', name: 'Mullvad', kind: 'wireguard', status: 'unknown', latency: null,
    server: 'us-nyc-1', servers: ['us-nyc-1'], preferredServer: null, preferredCountry: null,
    serverCountries: { 'us-nyc-1': 'US' },
    capabilities: { serverSelection: true, reconnect: false, countrySelection: true },
  };
  await boot(page, [proton(), mullvad], [
    { code: 'US', name: 'United States', lat: 38, lon: -97, flag: '🇺🇸', serverCount: 3, providers: ['proton', 'mullvad'], healthy: 2, blocked: 0, cooled: 1, bestLatencyMs: 31.2 },
  ]);
  await page.goto('/');
  await page.getByRole('link', { name: 'World', exact: true }).click();

  const us = await mapPoint(page, -97, 38);
  await page.mouse.click(us.x, us.y);
  const card = page.locator('.world-card');
  await expect(card).toBeVisible();
  await expect(card.getByRole('button', { name: 'Connect via Proton', exact: true })).toBeVisible();
  await card.getByRole('button', { name: 'Connect via Mullvad', exact: true }).click();

  await expect(page.locator('#announcement')).toHaveText('Country pin set to United States');
  await expect(page.locator('.world-pin-chip', { hasText: 'Mullvad' })).toContainText('United States');
  await expect(page.locator('.world-pin-chip', { hasText: 'Proton' })).toContainText('Automatic');
  await expect(page.locator('.world-card')).toBeHidden();
  const calls = await page.evaluate(() => (window as any).__countryCalls as Array<{ command: string; args: unknown }>);
  expect(calls).toContainEqual({ command: 'set_provider_country', args: { providerId: 'mullvad', country: 'US' } });
});
