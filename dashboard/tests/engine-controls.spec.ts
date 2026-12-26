import {selectWeb} from './select-web';
import { test, expect } from '@playwright/test';

// These specs cover the legacy Horizontal Home/pages; the dashboard now
// defaults to the Console layout, so pin the explicit legacy layout choice.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'horizontal'); } catch {}
  });
});


test('Home requests a fresh bounded latency measurement and expires it', async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(desktopMock);
  await page.goto('/');
  await page.getByRole('button', {name: 'Connect', exact: true}).click();
  await page.evaluate(() => {
    const state = window as unknown as {__TAURI_INTERNALS__: {invoke: (...args: unknown[]) => Promise<unknown>}};
    const original = state.__TAURI_INTERNALS__.invoke;
    state.__TAURI_INTERNALS__.invoke = (...args) => args[0] === 'measure_proxy_latency'
      ? Promise.resolve({latency_ms: 123}) : original(...args);
  });
  await page.getByRole('button', {name: 'Refresh latency', exact: true}).click();
  await expect(page.locator('.visual-status-strip')).toContainText('123 ms · just now');
  await page.clock.runFor(65000);
  await expect(page.locator('.visual-status-strip')).toContainText('Click Refresh latency');
});

test('slow background reads do not overlap or request fixture status', async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(desktopMock);
  await page.goto('/');
  await expect(page.locator('#active-preset')).toHaveText('opencode');
  await page.evaluate(() => {
    const state = window as unknown as { __TAURI_INTERNALS__: { invoke: (...args: unknown[]) => Promise<unknown> }; __pollReads?: number };
    const invoke = state.__TAURI_INTERNALS__.invoke;
    state.__pollReads = 0;
    state.__TAURI_INTERNALS__.invoke = (...args) => {
      if (args[0] === 'cached_live_status') {
        state.__pollReads!++;
        return new Promise(resolve => setTimeout(() => resolve(invoke(...args)), 12000));
      }
      return invoke(...args);
    };
  });
  await page.clock.runFor(16000);
  expect(await page.evaluate(() => (window as unknown as { __pollReads: number }).__pollReads)).toBe(1);
  expect(await page.evaluate(() => (window as unknown as { __invoke: { command: string }[] }).__invoke.some(call => call.command === 'get_preview_status'))).toBe(false);
  await page.clock.runFor(5000);
  expect(await page.evaluate(() => (window as unknown as { __pollReads: number }).__pollReads)).toBe(2);
});

test('unchanged background status keeps the page DOM and expanded routing intact', async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(desktopMock);
  await page.goto('/');
  await expect(page.locator('#active-preset')).toHaveText('opencode');
  await expect(page.locator('#prototype-badge')).toHaveText('Live controller');
  await expect(page.getByRole('button', { name: 'Preview states', exact: true })).toBeHidden();
  await expect(page.locator('.home-route-details')).toBeHidden();
  await page.locator('.home-more-trigger').focus();
  await page.keyboard.press('Enter');
  await page.clock.runFor(16000);
  await expect(page.locator('.home-more-trigger')).toBeFocused();
  await expect(page.locator('.home-route-details')).toBeVisible();
  const centered = await page.locator('.home-route-details > summary').evaluate(node => {
    const range = document.createRange();
    range.selectNodeContents(node);
    const text = range.getBoundingClientRect();
    const button = node.getBoundingClientRect();
    return Math.abs(text.x + text.width / 2 - button.x - button.width / 2);
  });
  expect(centered).toBeLessThan(20);
  await page.locator('.home-route-details').evaluate(node => { (node as HTMLDetailsElement).open = true; });
  await page.locator('h1').focus();
  await page.locator('#main').evaluate(node => {
    (window as unknown as { __originalHero: Element | null }).__originalHero = node.querySelector('.connection-hero');
  });
  await page.clock.runFor(31000);
  await expect(page.locator('.home-more-details')).toHaveAttribute('open', '');
  await expect(page.locator('.home-route-details')).toHaveAttribute('open', '');
  expect(await page.evaluate(() => document.querySelector('.connection-hero') ===
    (window as unknown as { __originalHero: Element | null }).__originalHero)).toBe(true);
});

test('background polls preserve navigation focus and open profile pickers', async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(desktopMock);
  await page.goto('/');
  await expect(page.locator('#rail-status')).toHaveText('Disconnected');
  const profilesLink = page.getByRole('link', { name: 'Profiles', exact: true });
  await profilesLink.focus();
  await page.clock.runFor(5500);
  await expect(profilesLink).toBeFocused();
  const picker = page.locator('#home-profile');
  await picker.focus();
  await picker.press('ArrowDown');
  await picker.press('End');
  const option = page.locator('#home-profile-options [role="option"]').last();
  await expect(picker).toHaveAttribute('aria-expanded', 'true');
  await page.clock.runFor(16500);
  await expect(picker).toHaveAttribute('aria-expanded', 'true');
  await expect(option).toBeFocused();
  await option.press('Enter');
  await expect(picker).toContainText('OpenCode only');
  await expect(picker).toHaveAttribute('aria-expanded', 'false');
});

/** Desktop app: the window's engine controls must reach the real controller. */
test('desktop connect and disconnect drive the engine, not local state', async ({ page }) => {
  await page.addInitScript(() => {
    const state = window as unknown as { __invoke: { command: string; payload?: unknown }[] };
    state.__invoke = [];
    Object.defineProperty(window, 'isTauri', { value: true });
    let connected = false;
    Object.defineProperty(window, '__TAURI_INTERNALS__', { value: {
      invoke: (command: unknown, payload?: unknown) => {
        state.__invoke.push({ command: String(command), payload });
        if (String(command) === 'get_live_status') {
          return Promise.resolve({
            state: connected ? 'connected' : 'disconnected',
            status: { up: connected, mode: 'proxy', port: 2080, degraded_lanes: [], error: null },
          });
        }
        if (String(command) === 'run_router_action') {
          const action = (payload as { action?: string } | undefined)?.action;
          connected = action === 'connect';
          return Promise.resolve('ok');
        }
        return Promise.resolve();
      },
    }, configurable: true });
  });

  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Connect' }).click();
  await expect(page.getByRole('heading', { name: 'Connected', exact: true })).toBeVisible();
  let actions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action')
    .map(entry => (entry.payload as { action: string }).action));
  expect(actions).toContain('connect');

  await page.getByRole('button', { name: 'Disconnect' }).click();
  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();
  actions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action')
    .map(entry => (entry.payload as { action: string }).action));
  expect(actions).toContain('disconnect');
});

test('desktop Home reflects the engine preset and routes', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/');
  await expect(page.locator('#active-preset')).toHaveText('opencode');
  await expect(page.locator('#home-engine-routes')).toContainText('opencode-zen');
  await expect(page.locator('#home-engine-routes')).toContainText('proton');
  await expect(page.locator('#main')).toContainText('Routes: 2 routes · 6 domains');
  await expect(page.locator('#main')).toContainText('Latency: Unknown');
  await expect(page.locator('#home-profile')).toHaveCount(1);
  await expect(page.locator('#rail-status')).toHaveText('Disconnected');

});

test('outside engine changes refresh the confirmed Home configuration', async ({ page }) => {
  await page.addInitScript(() => {
    const state = window as unknown as {
      __invoke: { command: string; payload?: unknown }[];
      __engineConfig: Record<string, unknown>;
      __rejectPreset: boolean;
    };
    state.__invoke = [];
    state.__rejectPreset = true;
    state.__engineConfig = {
      port: 2080,
      preset: 'opencode',
      providers: { proton: { fallback_providers: ['proton2'] }, cloudflare: {} },
      routes: [{ id: 'opencode-zen', provider: 'proton', domains: ['opencode.ai'] }],
    };
    Object.defineProperty(window, 'isTauri', { value: true });
    Object.defineProperty(window, '__TAURI_INTERNALS__', { value: {
      invoke: (command: unknown, payload?: unknown) => {
        const name = String(command);
        state.__invoke.push({ command: name, payload });
        if (name === 'get_cached_live_status' || name === 'get_live_status') {
          return Promise.resolve({ state: 'connected', status: { up: true, mode: 'proxy', port: 2080, degraded_lanes: [], error: null }, age_ms: 0 });
        }
        if (name === 'get_config') return Promise.resolve(state.__engineConfig);
        if (name === 'get_dashboard_state') return Promise.resolve({ profiles: [], providers: [], activeProfileId: null });
        if (name === 'apply_preset') {
          if (state.__rejectPreset) return Promise.reject(new Error('preset rejected'));
          const preset = (payload as { name: string }).name;
          state.__engineConfig.preset = preset;
          state.__engineConfig.routes = [{
            id: `${preset}-games`, provider: 'cloudflare', domains: [`${preset}.example`],
          }];
          return Promise.resolve('ok');
        }
        if (name === 'get_network') return Promise.resolve({ status: {}, presets: {} });
        if (name === 'get_routing') return Promise.resolve({ mode: 'default' });
        return Promise.resolve('ok');
      },
    }, configurable: true });
  });

  await page.goto('/');
  await expect(page.locator('#active-preset')).toHaveText('opencode');
  await page.evaluate(() => {
    const state = window as unknown as { __engineConfig: Record<string, unknown> };
    state.__engineConfig.preset = 'school-warp';
    state.__engineConfig.routes = [{ id: 'school-lane', provider: 'proton', domains: ['school.example'] }];
    const actualNow = Date.now.bind(Date);
    Date.now = () => actualNow() + 20000;
  });
  await expect(page.locator('#active-preset')).toHaveText('school-warp', { timeout: 8000 });
  await expect(page.locator('#home-engine-routes')).toContainText('school-lane');
  await expect(page.locator('#rail-status')).toHaveText('Connected');
});


/** A Tauri mock that serves live status, engine config and network detection. */
const desktopMock = (seedCurrentSetup = false) => {
  const state = window as unknown as { __invoke: { command: string; payload?: unknown }[]; __failApply?: boolean; __dashboard?: unknown };
  state.__invoke = [];
  Object.defineProperty(window, 'isTauri', { value: true });
  let connected = false;
  let profileSequence = 0;
  type MockProfile = { id: string; name: string; description: string; providerId: string; fallbackProviderId: string; routeMode: string; domains: string[]; autoSubdomains: boolean; fallback: string; updatedAt: number };
  const dashboard: { profiles: MockProfile[]; providers: Record<string, unknown>[]; activeProfileId: string | null } = {
    profiles: [
      { id: 'school', name: 'School access', description: 'Blocked sites', providerId: 'warp', fallbackProviderId: 'proton', routeMode: 'selective', domains: ['twitch.tv', 'discord.com'], autoSubdomains: true, fallback: 'retry', updatedAt: 1 },
      { id: 'opencode', name: 'OpenCode only', description: 'Keep the rest direct', providerId: 'proton', fallbackProviderId: '', routeMode: 'selective', domains: ['opencode.ai'], autoSubdomains: false, fallback: 'direct', updatedAt: 2 },
    ],
    providers: [
      { id: 'warp', name: 'WARP', kind: 'custom', status: 'offline', latency: null, server: 'warp.example.test:51820', servers: ['warp.example.test:51820'], connection: { kind: 'wireguard', fileName: 'warp.conf', endpoint: 'warp.example.test:51820' } },
      { id: 'proton', name: 'Proton custom VPN', kind: 'custom', status: 'offline', latency: null, server: 'proton.example.test:51820', servers: ['proton.example.test:51820'], connection: { kind: 'wireguard', fileName: 'proton.conf', endpoint: 'proton.example.test:51820' } },
    ],
    activeProfileId: 'school',
  };
  if (seedCurrentSetup) {
    dashboard.profiles = [{ ...dashboard.profiles[0], id: 'current-setup', name: 'Current setup' }];
    dashboard.activeProfileId = 'current-setup';
  }
  state.__dashboard = dashboard;
  const copyDashboard = () => JSON.parse(JSON.stringify(dashboard));
  Object.defineProperty(window, '__TAURI_INTERNALS__', { value: {
    invoke: (command: unknown, payload?: unknown) => {
      state.__invoke.push({ command: String(command), payload });
      const name = String(command);
      if (name === 'get_dashboard_state') return Promise.resolve(copyDashboard());
      if (name === 'apply_dashboard_profile') {
        if (state.__failApply) return Promise.reject(new Error('Profile apply rejected'));
        dashboard.activeProfileId = (payload as { profileId: string }).profileId;
        return Promise.resolve(copyDashboard());
      }
      if (name === 'save_dashboard_profile') {
        const request = payload as { profile: Record<string, unknown>; profileId?: string | null };
        if (request.profileId) {
          dashboard.profiles = dashboard.profiles.map(profile => profile.id === request.profileId ? { ...profile, ...request.profile } : profile);
          if (request.profileId === 'current-setup') dashboard.activeProfileId = null;
        } else {
          const profile = { ...request.profile, id: `created-${++profileSequence}`, updatedAt: 3 } as unknown as MockProfile;
          dashboard.profiles.push(profile);
        }
        return Promise.resolve(copyDashboard());
      }
      if (name === 'delete_dashboard_profile') {
        const profileId = (payload as { profileId: string }).profileId;
        dashboard.profiles = dashboard.profiles.filter(profile => profile.id !== profileId);
        if (dashboard.activeProfileId === profileId) dashboard.activeProfileId = dashboard.profiles[0]?.id ?? null;
        return Promise.resolve(copyDashboard());
      }
      if (name === 'plugin:dialog|open') return Promise.resolve('/tmp/proton-home.conf');
      if (name === 'manage_dashboard_server') {
        const request = payload as { providerId: string; server: string; restore: boolean };
        const provider = dashboard.providers.find(item => item.id === request.providerId)!;
        const servers = provider.servers as string[];
        const removed = (provider.removedServers ?? []) as string[];
        provider.servers = request.restore ? [...servers, request.server] : servers.filter(server => server !== request.server);
        provider.removedServers = request.restore ? removed.filter(server => server !== request.server) : [...removed, request.server];
        return Promise.resolve(copyDashboard());
      }
      if (name === 'save_dashboard_provider') {
        const request = payload as { provider: { name: string; kind: string }; providerId?: string | null; sourcePath?: string | null };
        if (request.providerId) {
          dashboard.providers = dashboard.providers.map(provider => provider.id === request.providerId ? { ...provider, name: request.provider.name, kind: request.provider.kind } : provider);
        } else {
          dashboard.providers.push({ id: `provider-${++profileSequence}`, name: request.provider.name, kind: request.provider.kind, status: 'offline', latency: null, server: 'proton.example.test:51820', servers: ['proton.example.test:51820'], connection: { kind: 'wireguard', fileName: 'proton-home.conf', endpoint: 'proton.example.test:51820' } });
        }
        return Promise.resolve(copyDashboard());
      }
      if (name === 'delete_dashboard_provider') {
        const providerId = (payload as { providerId: string }).providerId;
        dashboard.providers = dashboard.providers.filter(provider => provider.id !== providerId);
        return Promise.resolve(copyDashboard());
      }
      if (name === 'get_live_status') {
        return Promise.resolve({
          state: connected ? 'connected' : 'disconnected',
          status: { up: connected, mode: 'proxy', port: 2080, degraded_lanes: [], error: null },
        });
      }
      if (name === 'cached_live_status') return Promise.resolve({ state: connected ? 'connected' : 'disconnected', status: { up: connected, mode: 'proxy', port: 2080, degraded_lanes: [], error: null }, age_ms: 100 });
      if (name === 'run_router_action') { connected = (payload as { action: string }).action === 'connect'; return Promise.resolve('ok'); }
      if (name === 'get_config') {
        return Promise.resolve({
          port: 2080,
          preset: 'opencode',
          providers: {
            proton: { directory: 'providers/proton', fallback_providers: ['proton2'] },
            cloudflare: { socks5: { host: '127.0.0.1', port: 2181 } },
          },
          routes: [
            { id: 'opencode-zen', provider: 'proton', domains: ['opencode.ai'] },
            { id: 'school', provider: 'cloudflare', domains: ['twitch.tv', 'x.com', 'youtube.com', 'discord.com', 'extra.example'] },
          ],
        });
      }
      if (name === 'get_routing') {
        return Promise.resolve({
          mode: 'default', default_provider: null,
          direct_domains: [], vpn_domains: [], health_order: false,
        });
      }
      if (name === 'get_network') {
        return Promise.resolve({
          status: { connected: true, ssid: 'SchoolWiFi' },
          presets: {
            ssid: 'SchoolWiFi', connected: true, auto: true,
            mapped_preset: 'school-warp',
            presets: { SchoolWiFi: 'school-warp' },
            last_applied: { ssid: 'SchoolWiFi', preset: 'school-warp', at: 1789487390 },
          },
        });
      }
      if (name === 'set_network_preset') {
        return Promise.resolve({
          ssid: 'SchoolWiFi', connected: true, auto: true,
          mapped_preset: 'opencode', presets: { SchoolWiFi: 'opencode' }, last_applied: {},
        });
      }
      if (name === 'set_network_auto') {
        return Promise.resolve({
          ssid: 'SchoolWiFi', connected: true, auto: false,
          mapped_preset: 'school-warp', presets: { SchoolWiFi: 'school-warp' }, last_applied: {},
        });
      }
      if (name === 'remove_network_preset') {
        return Promise.resolve({
          ssid: 'SchoolWiFi', connected: true, auto: true,
          mapped_preset: null, presets: {}, last_applied: {},
        });
      }
      return Promise.resolve();
    },
  }, configurable: true });
};

test('desktop stays disconnected on launch and profile selection only saves routing', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#home');

  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();
  let actions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action'));
  expect(actions).toEqual([]);

  await page.locator('#home-profile').click();
  await page.getByRole('option', { name: 'OpenCode only', exact: true }).click();
  const profileSelections = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'apply_dashboard_profile')
    .map(entry => entry.payload));
  expect(profileSelections).toContainEqual({ profileId: 'opencode' });
  actions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action'));
  expect(actions).toEqual([]);
});

test('desktop Connect and Disconnect are explicit engine actions', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#home');
  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Connect' }).click();
  await expect(page.getByRole('heading', { name: 'Connected', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Disconnect' }).click();
  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();

  const actions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action')
    .map(entry => (entry.payload as { action: string }).action));
  expect(actions).toEqual(['connect', 'disconnect']);
});

test('desktop profile GUI creates, edits, duplicates and deletes saved profiles', async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(desktopMock);
  await page.goto('/#profiles');

  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  const dialog = page.locator('#profile-dialog');
  await dialog.locator('[name="name"]').fill('Home setup');
  await selectWeb(dialog.locator('[name="providerId"]'), 'warp');
  await selectWeb(dialog.locator('[name="routeMode"]'), 'selective');
  await dialog.locator('[name="domains"]').fill('example.com\napi.example.com');
  await dialog.locator('[name="autoSubdomains"]').check();
  await dialog.getByRole('button', { name: 'Create profile', exact: true }).click();
  await expect(dialog).not.toBeVisible();
  const createdCard = page.locator('.profile-card').filter({ hasText: 'Home setup' });
  await expect(createdCard).toBeVisible();

  const saveCalls = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'save_dashboard_profile')
    .map(entry => entry.payload as { profile: Record<string, unknown>; profileId: string | null }));
  expect(saveCalls.at(-1)?.profile).toMatchObject({
    name: 'Home setup', routeMode: 'selective', domains: ['example.com', 'api.example.com'], autoSubdomains: true,
  });
  const applyCalls = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'apply_dashboard_profile'));
  expect(applyCalls.length).toBeGreaterThan(0);

  const card = page.locator('.profile-card').filter({ hasText: 'Home setup' });
  await card.getByRole('button', { name: 'Edit', exact: true }).click();
  await dialog.locator('[name="description"]').fill('A profile edited in the GUI');
  await page.clock.runFor(16500);
  await expect(dialog.locator('[name="description"]')).toHaveValue('A profile edited in the GUI');
  await expect(dialog.locator('[name="name"]')).toHaveValue('Home setup');
  await selectWeb(dialog.locator('[name="fallback"]'), 'retry');
  await selectWeb(dialog.locator('[name="fallbackProviderId"]'), 'proton');
  await selectWeb(dialog.locator('[name="providerId"]'), 'proton');
  await expect(dialog.locator('[name="fallbackProviderId"]')).toHaveValue('warp');
  await dialog.getByRole('button', { name: 'Save changes', exact: true }).click();
  await expect(card).toContainText('Retry another provider');

  const edited = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'save_dashboard_profile')
    .map(entry => entry.payload as { profile: Record<string, unknown>; profileId: string | null }));
  expect(edited.at(-1)?.profile).toMatchObject({ description: 'A profile edited in the GUI', providerId: 'proton', fallback: 'retry', fallbackProviderId: 'warp' });
  expect(edited.at(-1)?.profileId).toMatch(/^created-/);

  await card.locator('.profile-more summary').click();
  await card.getByRole('button', { name: 'Duplicate', exact: true }).click();
  await expect(page.locator('.profile-card').filter({ hasText: 'Home setup copy' })).toBeVisible();
  const duplicate = page.locator('.profile-card').filter({ hasText: 'Home setup copy' });
  page.on('dialog', dialogEvent => dialogEvent.accept());
  await duplicate.locator('.profile-more summary').click();
  await duplicate.getByRole('button', { name: 'Delete', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', {name:'Delete', exact:true}).click();
  await expect(page.locator('.profile-card').filter({ hasText: 'Home setup copy' })).toHaveCount(0);
  const deletions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'delete_dashboard_profile'));
  expect(deletions).toHaveLength(1);

  const engineActions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action'));
  expect(engineActions).toEqual([]);
});

test('desktop profile apply failure leaves the previous selection intact', async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(desktopMock);
  await page.goto('/#profiles');
  await page.evaluate(() => { (window as unknown as { __failApply: boolean }).__failApply = true; });

  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  const dialog = page.locator('#profile-dialog');
  await dialog.locator('[name="name"]').fill('Needs review');
  await selectWeb(dialog.locator('[name="providerId"]'), 'warp');
  await dialog.locator('[name="domains"]').fill('example.com');
  await dialog.getByRole('button', { name: 'Create profile', exact: true }).click();

  await expect(page.locator('#toast')).toHaveText('Profile apply rejected');
  await page.clock.runFor(16500);
  await expect(page.locator('#announcement')).toHaveText('Profile apply rejected');
  const previous = page.locator('.profile-card').filter({ hasText: 'School access' });
  const pending = page.locator('.profile-card').filter({ hasText: 'Needs review' });
  await expect(previous.locator('.label')).toHaveText('Active profile');
  await expect(pending.locator('.label')).toHaveText('Profile');
  const dashboard = await page.evaluate(() => (window as unknown as { __dashboard: { activeProfileId: string; profiles: { name: string }[] } }).__dashboard);
  expect(dashboard.activeProfileId).toBe('school');
  expect(dashboard.profiles.some(profile => profile.name === 'Needs review')).toBe(true);
  const engineActions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action'));
  expect(engineActions).toEqual([]);
});
test('desktop editing the imported current setup applies its updated routing', async ({ page }) => {
  await page.addInitScript(desktopMock, true);
  await page.goto('/#profiles');

  const card = page.locator('.profile-card').filter({ hasText: 'Current setup' });
  await card.getByRole('button', { name: 'Edit', exact: true }).click();
  const dialog = page.locator('#profile-dialog');
  await dialog.locator('[name="domains"]').fill('updated.example');
  await dialog.getByRole('button', { name: 'Save changes', exact: true }).click();

  const applied = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'apply_dashboard_profile')
    .map(entry => entry.payload));
  expect(applied).toContainEqual({ profileId: 'current-setup' });
  const dashboard = await page.evaluate(() => (window as unknown as { __dashboard: { activeProfileId: string } }).__dashboard);
  expect(dashboard.activeProfileId).toBe('current-setup');
});


test('desktop provider GUI picks a local config, edits metadata, and deletes a saved connection', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#providers');

  await page.getByRole('button', { name: 'Add provider', exact: true }).click();
  const dialog = page.locator('#provider-dialog');
  await dialog.locator('[name="name"]').fill('Proton home');
  await selectWeb(dialog.locator('[name="kind"]'), 'wireguard');
  await dialog.getByRole('button', { name: 'Choose WireGuard config', exact: true }).click();
  await expect(dialog.locator('#wireguard-file-label')).toHaveText('proton-home.conf');
  await dialog.getByRole('button', { name: 'Add provider', exact: true }).click();
  const providerCard = page.locator('.provider-card').filter({ hasText: 'Proton home' });
  await page.locator('.provider-instances').getByRole('button', {name:/Proton home/}).click();
  await expect(providerCard).toBeVisible();

  const saves = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'save_dashboard_provider')
    .map(entry => entry.payload as { provider: { name: string; kind: string }; providerId: string | null; sourcePath: string | null }));
  expect(saves[0]).toMatchObject({ provider: { name: 'Proton home', kind: 'wireguard' }, providerId: null, sourcePath: '/tmp/proton-home.conf' });
  expect(JSON.stringify(saves)).not.toContain('PRIVATE-KEY');

  page.on('dialog', dialogEvent => dialogEvent.accept());
  await page.locator('.provider-instances').getByRole('button', {name:/Proton home/}).click();
  await providerCard.getByRole('button', { name: 'Edit', exact: true }).click();
  await dialog.locator('[name="name"]').fill('Proton personal');
  await dialog.getByRole('button', { name: 'Save connection', exact: true }).click();
  await expect(page.locator('.provider-card').filter({ hasText: 'Proton personal' })).toBeVisible();
  await page.locator('.provider-card').filter({ hasText: 'Proton personal' }).getByRole('button', { name: 'Delete', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', {name:'Delete', exact:true}).click();
  await expect(page.locator('.provider-card').filter({ hasText: 'Proton personal' })).toHaveCount(0);
  const deletes = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'delete_dashboard_provider'));
  expect(deletes).toHaveLength(1);
});

test('desktop Connectivity shows the detected network and its preset', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#connectivity');

  await expect(page.locator('#network-panel')).toBeVisible();
  await expect(page.locator('#network-panel')).toContainText('Hidden network');
  await expect(page.locator('#network-panel')).not.toContainText('SchoolWiFi');
  await expect(page.locator('#network-panel')).toContainText('school-warp');
  // Real engine routes/providers, not the fixture's demo profiles.
  await expect(page.locator('#engine-routes')).toContainText('opencode-zen');
  await expect(page.locator('#engine-providers')).toContainText('cloudflare');
});

test('desktop Network card saves, toggles and removes the mapping', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#connectivity');

  await page.getByRole('combobox', {name:'Profile for this network', exact:true}).click();
  await page.locator('#network-preset-select-options').getByRole('option', {name:'OpenCode only', exact:true}).click();
  await page.getByRole('button', { name: 'Save mapping', exact: true }).click();
  let saved = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'set_network_preset')
    .map(entry => entry.payload));
  expect(saved).toContainEqual({ ssid: 'SchoolWiFi', preset: 'profile:opencode' });

  await page.getByRole('button', { name: 'Turn auto-switch off', exact: true }).click();
  const toggles = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'set_network_auto')
    .map(entry => entry.payload));
  expect(toggles).toContainEqual({ state: 'off' });

  await page.getByRole('button', { name: 'Check network', exact: true }).click();
  const actions = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'run_router_action')
    .map(entry => (entry.payload as { action: string }).action));
  expect(actions).toContain('network-check');
});


test('desktop Profiles displays saved profiles instead of exposing raw engine routes', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#profiles');

  const schoolCard = page.locator('.profile-card').filter({ hasText: 'School access' });
  await expect(schoolCard).toContainText('Subdomains on');
  await expect(schoolCard).toContainText('Proton custom VPN');
  await expect(page.locator('#engine-route-rows')).toHaveCount(0);
  await expect(page.locator('.setting-note')).toContainText('next explicit Connect');
});

test('desktop Settings shows engine values and switches routing mode', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#settings');

  await expect(page.locator('#main')).toContainText('from router.json');
  await expect(page.locator('#main')).toContainText('Proxy port');
  await expect(page.locator('#main')).toContainText('2080');

  await page.locator('button[data-mode="vpn-list"]').click();
  const modes = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke
    .filter(entry => entry.command === 'set_routing_mode')
    .map(entry => (entry.payload as { mode: string }).mode));
  expect(modes).toContain('vpn-list');
});


test('mixed preset editor edits each route and preserves missing connection choices', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.addInitScript(() => {
    const state = window as unknown as { __dashboard: { profiles: unknown[]; providers: unknown[] } };
    state.__dashboard.profiles = [{
      id: 'preset-school', name: 'School mixed', description: 'Saved preset',
      presetName: 'school', providerId: 'cloudflare', routeMode: 'selective',
      domains: ['discord.com', 'opencode.ai'], autoSubdomains: true, fallback: 'direct', updatedAt: 0,
      presetRoutes: [
        { id: 'school', providerId: 'cloudflare', domains: ['discord.com'], available: false },
        { id: 'opencode', providerId: 'proton', domains: ['opencode.ai'], available: true },
      ],
    }];
  });
  await page.goto('/#profiles');
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  const dialog = page.locator('#profile-dialog');
  await expect(dialog.locator('[data-route-rule]')).toHaveCount(2);
  await expect(dialog.locator('[name="route-provider"]').first()).toHaveValue('cloudflare');
  await expect(dialog.locator('[name="route-provider"]').nth(1)).toHaveValue('proton');
  await expect(dialog.locator('[name="route-domains"]').first()).toHaveValue('discord.com');
  await expect(dialog).toContainText('cloudflare · Not configured');
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.screenshot({ path: `test-results/mixed-preset-${width}.png` });
    expect(await dialog.evaluate(node => node.getBoundingClientRect().right <= window.innerWidth)).toBe(true);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await dialog.locator('[name="description"]').fill('Mixed connections');
  await dialog.getByRole('button', { name: 'Save changes' }).click();
  const calls = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke);
  expect(calls.filter(call => call.command === 'save_dashboard_profile').at(-1)?.payload).toMatchObject({
    profileId: 'preset-school', profile: { providerId: 'cloudflare', description: 'Mixed connections' },
  });
});

test('desktop adds WARP proxy using its configured port without requiring a WireGuard file', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#providers');
  await page.getByRole('button', { name: 'Add provider', exact: true }).click();
  const dialog = page.locator('#provider-dialog');
  await dialog.locator('[name="name"]').fill('Cloudflare WARP');
  await selectWeb(dialog.locator('[name="kind"]'), 'warp');
  await expect(dialog.locator('[data-provider-fields="config"]')).not.toBeVisible();
  await expect(dialog.locator('[name="socksHost"]')).toBeVisible();
  await dialog.locator('[name="socksPort"]').fill('2181');
  await selectWeb(dialog.locator('[name="startupMode"]'), 'warp');
  await dialog.getByRole('button', { name: 'Add provider', exact: true }).click();
  await expect(dialog).not.toBeVisible();
  const calls = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke);
  expect(calls.filter(call => call.command === 'save_dashboard_provider').at(-1)?.payload).toMatchObject({
    provider: { name: 'Cloudflare WARP', kind: 'warp', host: '127.0.0.1', port: 2181, startup: { mode: 'warp' } }, sourcePath: null,
  });
  expect(calls.some(call => call.command === 'run_router_action')).toBe(false);
});


test('generic command provider saves command and port without executing on save', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#providers');
  await page.getByRole('button', { name: 'Add provider', exact: true }).click();
  const dialog = page.locator('#provider-dialog');
  await dialog.locator('[name="name"]').fill('My proxy');
  await selectWeb(dialog.locator('[name="kind"]'), 'socks5');
  await expect(dialog.locator('[name="startupCommand"]')).not.toBeVisible();
  await selectWeb(dialog.locator('[name="startupMode"]'), 'command');
  await expect(dialog.locator('[name="startupCommand"]')).toBeVisible();
  const help = await dialog.locator('#startup-help').boundingBox();
  const endpointHelp = await dialog.locator('#proxy-help').boundingBox();
  expect(help && endpointHelp && help.y + help.height <= endpointHelp.y).toBeTruthy();
  await selectWeb(dialog.locator('[name="startupMode"]'), 'external');
  await expect(dialog.locator('[name="startupCommand"]')).not.toBeVisible();
  await selectWeb(dialog.locator('[name="startupMode"]'), 'command');
  await dialog.locator('[name="startupCommand"]').fill('my-proxy --listen 127.0.0.1:9000');
  await dialog.locator('[name="socksPort"]').fill('9000');
  await dialog.getByRole('button', { name: 'Add provider', exact: true }).click();
  await expect(dialog).not.toBeVisible();
  const calls = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke);
  expect(calls.filter(call => call.command === 'save_dashboard_provider').at(-1)?.payload).toMatchObject({
    provider: { name: 'My proxy', kind: 'socks5', host: '127.0.0.1', port: 9000,
      startup: { mode: 'command', command: 'my-proxy --listen 127.0.0.1:9000' } },
  });
  expect(calls.some(call => call.command === 'run_router_action')).toBe(false);
});


test('existing WireGuard provider accepts another server without creating a provider or connecting', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#providers');
  await page.locator('.provider-instances').getByRole('button', {name:/Proton custom VPN/}).click();
  const card = page.locator('.provider-card').filter({ hasText: 'Proton custom VPN' });
  await card.getByRole('button', { name: 'Add WireGuard config', exact: true }).click();
  const dialog = page.locator('#provider-dialog');
  await expect(dialog.locator('[name="kind"] option[value="custom"]')).toHaveCount(0);
  await expect(dialog.locator('select[name="kind"]')).toHaveValue('wireguard');
  await expect(dialog).toContainText('1 saved server in this provider');
  await dialog.getByRole('button', { name: 'Add WireGuard config', exact: true }).click();
  await expect(dialog.locator('#wireguard-file-label')).toHaveText('proton-home.conf');
  await dialog.getByRole('button', { name: 'Add server', exact: true }).click();
  await expect(dialog).not.toBeVisible();
  const calls = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke);
  expect(calls.filter(call => call.command === 'save_dashboard_provider').at(-1)?.payload).toMatchObject({
    providerId: 'proton', provider: { name: 'Proton custom VPN', kind: 'wireguard' }, sourcePath: '/tmp/proton-home.conf',
  });
  expect(calls.some(call => call.command === 'run_router_action')).toBe(false);
  await expect(page.locator('.provider-card')).toHaveCount(2);
});


test('provider edit removes and restores pool servers without changing the connection', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.addInitScript(() => {
    const state = window as unknown as { __dashboard: { providers: Record<string, unknown>[] } };
    Object.assign(state.__dashboard.providers[1], { server: 'current', servers: ['current', 'unused', 'backup'], removedServers: [] });
  });
  await page.goto('/#providers');
  await page.locator('.provider-instances').getByRole('button', {name:/Proton custom VPN/}).click();
  await page.locator('.provider-card').filter({ hasText: 'Proton custom VPN' }).getByRole('button', { name: 'Edit', exact: true }).click();
  const dialog = page.locator('#provider-dialog');
  await expect(dialog.getByRole('row', { name: 'current Current Remove' }).getByRole('button')).toBeDisabled();
  await dialog.getByRole('row', { name: 'unused Available Remove' }).getByRole('button').click();
  await expect(dialog.getByRole('row', { name: 'unused Removed Restore' })).toBeVisible();
  await dialog.locator('[data-pool-search]').fill('backup');
  await expect(dialog.getByRole('row', { name: 'backup Available Remove' })).toBeVisible();
  await expect(dialog.getByRole('row', { name: 'current Current Remove' })).toBeHidden();
  await dialog.locator('[data-pool-search]').fill('nothing');
  await expect(dialog.locator('[data-pool-empty]')).toBeVisible();
  await dialog.locator('[data-pool-search]').fill('');
  await dialog.getByRole('row', { name: 'unused Removed Restore' }).getByRole('button').click();
  await expect(dialog.getByRole('row', { name: 'unused Available Remove' })).toBeVisible();
  const calls = await page.evaluate(() => (window as unknown as { __invoke: { command: string }[] }).__invoke);
  expect(calls.filter(call => call.command === 'manage_dashboard_server')).toHaveLength(2);
  expect(calls.some(call => call.command === 'run_router_action')).toBe(false);
});

test('profile editor adds changes and removes routing rules before saving', async ({ page }) => {
  await page.addInitScript(desktopMock);
  await page.goto('/#profiles');
  await page.locator('.profile-card').filter({ hasText: 'OpenCode only' }).getByRole('button', { name: 'Edit', exact: true }).click();
  const dialog = page.locator('#profile-dialog');
  await dialog.locator('.editor-advanced summary').click();
  await dialog.getByRole('button', { name: 'Add more routing rules' }).click();
  await dialog.getByRole('button', { name: 'Add routing rule', exact: true }).click();
  const rules = dialog.locator('[data-route-rule]');
  await expect(rules).toHaveCount(2);
  await expect(rules.first().getByText(/Subdomain coverage applies to these domains only/)).toBeVisible();
  await rules.nth(1).locator('[name="route-id"]').fill('discord');
  await selectWeb(rules.nth(1).locator('[name="route-provider"]'), 'warp');
  await rules.nth(1).locator('[name="route-domains"]').fill('discord.com');
  await selectWeb(rules.nth(1).locator('[name="route-fallback"]'), 'block');
  await dialog.getByRole('button', { name: 'Add routing rule', exact: true }).click();
  await rules.nth(2).getByRole('button', { name: 'Remove routing rule' }).click();
  await expect(rules).toHaveCount(2);
  await dialog.getByRole('button', { name: 'Save changes' }).click();
  await expect(dialog).toBeHidden();
  const calls = await page.evaluate(() => (window as unknown as { __invoke: { command: string; payload?: unknown }[] }).__invoke);
  expect(calls.filter(call => call.command === 'save_dashboard_profile').at(-1)?.payload).toMatchObject({
    profileId: 'opencode', profile: { routeRules: [
      { id: 'route-1', providerId: 'proton', domains: ['opencode.ai'] },
      { id: 'discord', providerId: 'warp', domains: ['discord.com'], fallback: 'block' },
    ] },
  });
});
