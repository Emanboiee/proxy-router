import {selectWeb} from './select-web';
import { test, expect } from '@playwright/test';

// These specs cover the legacy Horizontal Home/pages; the dashboard now
// defaults to the Console layout, so pin the explicit legacy layout choice.
test.beforeEach(async ({page}) => {
  await page.addInitScript(() => {
    try { localStorage.setItem('proxy-router.dashboard.layout.v3', 'horizontal'); } catch {}
  });
});


test.beforeEach(async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();
});

test('home profile mode uses an in-app picker', async ({ page }) => {
  const trigger = page.locator('#home-profile');
  await expect(trigger).toHaveAttribute('role', 'combobox');
  await trigger.click();
  await expect(page.getByRole('listbox', { name: 'Mode' })).toBeVisible();
  await page.getByRole('option', { name: 'OpenCode only', exact: true }).click();
  await expect(trigger).toHaveAttribute('aria-expanded', 'false');
  await expect(trigger).toContainText('OpenCode only');
  await expect(page.getByRole('status')).toHaveText('Profile “OpenCode only” selected');
});

test('announcements stay mounted while the page content rerenders', async ({ page }) => {
  const announcement = page.locator('#announcement');
  await expect(announcement).toHaveAttribute('role', 'status');
  await expect(announcement).toHaveAttribute('aria-live', 'polite');

  await page.locator('#home-profile').click();
  await page.getByRole('option', { name: 'OpenCode only', exact: true }).click();
  await expect(announcement).toHaveText('Profile “OpenCode only” selected');

  await page.getByRole('link', { name: 'Profiles', exact: true }).click();
  await expect(announcement).toHaveText('Profile “OpenCode only” selected');
  await page.getByRole('article').filter({ hasText: 'OpenCode only' }).locator('.profile-more summary').click();
  await page.getByRole('article').filter({ hasText: 'OpenCode only' }).getByRole('button', { name: 'Export' }).click();
  await expect(announcement).toHaveText('Profile export ready');
});

test('profiles support create, edit, duplicate, import, export, select, and delete', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.getByRole('link', { name: 'Profiles', exact: true }).click();
  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  await expect(page.locator('#profile-dialog')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Cancel', exact: true })).toBeVisible();
  await page.getByLabel('Name').fill('Launch profile');
  await page.getByLabel('Description').fill('A profile created in the UI');
  await page.getByLabel('Domains one per line').fill('launch.example\ncdn.launch.example');
  await page.locator('#profile-form').getByRole('button', { name: 'Create profile', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Launch profile', exact: true })).toBeVisible();
  const card = page.getByRole('article').filter({ hasText: 'Launch profile' });
  await card.locator('.profile-more summary').click();
  await card.getByRole('button', { name: 'Export' }).click();
  await expect(page.getByRole('status')).toHaveText('Profile export ready');
  await card.getByRole('button', { name: 'Edit' }).click();
  await page.getByLabel('Name').fill('Launch profile edited');
  await page.locator('#profile-form').getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByRole('heading', { name: 'Launch profile edited', exact: true })).toBeVisible();
  const edited = page.getByRole('article').filter({ hasText: 'Launch profile edited' });
  await edited.locator('.profile-more summary').click();
  await edited.getByRole('button', { name: 'Duplicate' }).click();
  await expect(page.getByRole('heading', { name: 'Launch profile edited copy', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await page.getByLabel('Profile JSON').fill(JSON.stringify({ proxyRouterProfile: 1, profile: { name: 'Imported profile', domains: ['imported.example'] } }));
  await page.getByRole('button', { name: 'Import profile', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Imported profile', exact: true })).toBeVisible();
  await page.getByRole('article').filter({ hasText: 'Launch profile edited copy' }).locator('.profile-more summary').click();
  await page.getByRole('article').filter({ hasText: 'Launch profile edited copy' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('dialog').getByRole('button', {name:'Delete', exact:true}).click();
  await expect(page.getByRole('heading', { name: 'Launch profile edited copy', exact: true })).toHaveCount(0);
});

test('profiles can add WireGuard files and SOCKS5 gateways from the GUI', async ({ page }) => {
  await page.getByRole('link', { name: 'Profiles', exact: true }).click();
  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  await page.getByLabel('Name', { exact: true }).fill('WireGuard profile');
  await page.getByRole('button', { name: 'Add connection', exact: true }).click();
  await expect(page.locator('#provider-dialog')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Add a connection to this profile', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(page.locator('#provider-dialog')).toBeHidden();
  await page.getByRole('button', { name: 'Add connection', exact: true }).click();
  const providerForm = page.locator('#provider-form');
  await providerForm.locator('input[name="name"]').fill('Home WireGuard');
  await selectWeb(providerForm.locator('select[name="kind"]'), 'wireguard');
  await providerForm.locator('input[name="wireguardConfig"]').setInputFiles({
    name: 'home.conf',
    mimeType: 'text/plain',
    buffer: Buffer.from('[Interface]\nPrivateKey = private-key\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = public-key\nEndpoint = vpn.example.test:51820\n'),
  });
  await providerForm.getByRole('button', { name: 'Add connection', exact: true }).click();
  await expect(page.locator('#profile-form select[name="providerId"] option:checked')).toHaveText('Home WireGuard');
  await page.locator('#profile-form').getByRole('button', { name: 'Create profile', exact: true }).click();
  await expect(page.getByRole('article').filter({ hasText: 'WireGuard profile' })).toContainText('Home WireGuard');

  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  await page.getByLabel('Name', { exact: true }).fill('Proton custom profile');
  await page.getByRole('button', { name: 'Add connection', exact: true }).click();
  const customForm = page.locator('#provider-form');
  await customForm.locator('input[name="name"]').fill('Proton config (custom)');
  await selectWeb(customForm.locator('select[name="kind"]'), 'proton');
  await customForm.locator('input[name="wireguardConfig"]').setInputFiles({
    name: 'proton-free.conf',
    mimeType: 'text/plain',
    buffer: Buffer.from('[Interface]\nPrivateKey = private-key\nAddress = 10.0.0.3/32\n\n[Peer]\nPublicKey = public-key\nEndpoint = proton.example.test:51820\n'),
  });
  await customForm.getByRole('button', { name: 'Add connection', exact: true }).click();
  await expect(page.locator('#profile-form select[name="providerId"] option:checked')).toHaveText('Proton config (custom)');
  await page.locator('#profile-form').getByRole('button', { name: 'Create profile', exact: true }).click();
  await expect(page.getByRole('article').filter({ hasText: 'Proton custom profile' })).toContainText('Proton config (custom)');

  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  await page.getByLabel('Name', { exact: true }).fill('Windscribe profile');
  await page.getByRole('button', { name: 'Add connection', exact: true }).click();
  const socksForm = page.locator('#provider-form');
  await expect(socksForm).toBeVisible();
  await socksForm.locator('input[name="name"]').fill('Windscribe Gateway');
  await selectWeb(socksForm.locator('select[name="kind"]'), 'socks5');
  await page.waitForTimeout(25);
  await expect(socksForm.locator('input[name="socksHost"]')).toBeVisible();
  await socksForm.locator('input[name="socksHost"]').fill('127.0.0.1');
  await socksForm.locator('input[name="socksPort"]').fill('10473');
  await socksForm.getByRole('button', { name: 'Add connection', exact: true }).click();
  await expect(page.locator('#profile-form select[name="providerId"] option:checked')).toHaveText('Windscribe Gateway');
  await page.locator('#profile-form').getByRole('button', { name: 'Create profile', exact: true }).click();
  await expect(page.getByRole('article').filter({ hasText: 'Windscribe profile' })).toContainText('Windscribe Gateway');

  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  await page.getByLabel('Name', { exact: true }).fill('Linux exit profile');
  await page.getByRole('button', { name: 'Add connection', exact: true }).click();
  const tailscaleForm = page.locator('#provider-form');
  await tailscaleForm.locator('input[name="name"]').fill('Linux box exit node');
  await selectWeb(tailscaleForm.locator('select[name="kind"]'), 'tailscale');
  await expect(tailscaleForm.locator('input[name="tailscaleExitNode"]')).toBeVisible();
  await expect(tailscaleForm.locator('input[name="server"]')).toBeHidden();
  await tailscaleForm.locator('input[name="tailscaleExitNode"]').fill('linux-box');
  expect(await tailscaleForm.evaluate(form => (form as HTMLFormElement).checkValidity())).toBe(true);
  await tailscaleForm.getByRole('button', { name: 'Add connection', exact: true }).click();
  await expect(page.locator('#profile-form select[name="providerId"] option:checked')).toHaveText('Linux box exit node');
  await page.locator('#profile-form').getByRole('button', { name: 'Create profile', exact: true }).click();
  await expect(page.getByRole('article').filter({ hasText: 'Linux exit profile' })).toContainText('Linux box exit node');
});

test('profiles own routing, fallback, and subdomain preference', async ({ page }) => {
  await page.getByRole('link', { name: 'Profiles', exact: true }).click();
  await page.getByRole('button', { name: 'Create profile', exact: true }).click();
  await page.getByLabel('Name').fill('Routing profile');
  await selectWeb(page.getByLabel('Routing mode'), 'selective');
  await selectWeb(page.locator('#profile-form select[name="fallback"]'), 'retry');
  await page.getByLabel('Domains one per line').fill('media.example');
  await expect(page.getByText(/Auto-detected cross-origin dependencies stay as exact hosts/)).toBeVisible();
  await expect(page.getByText('Suggested assets', { exact: true })).toHaveCount(0);
  await page.getByLabel(/Auto-detect subdomains/).check();
  await page.locator('#profile-form').getByRole('button', { name: 'Create profile', exact: true }).click();
  const profileCard = page.getByRole('article').filter({ hasText: 'Routing profile' });
  await expect(profileCard).toContainText('Retry another provider');
  await expect(profileCard).toContainText('Subdomains on');
  await expect(profileCard).toContainText('routed sites');
  await profileCard.getByRole('button', { name: 'Edit', exact: true }).click();
  await expect(page.getByLabel(/Auto-detect subdomains/)).toBeChecked();
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  await page.getByRole('link', { name: 'Providers', exact: true }).click();
  await page.getByRole('button', { name: 'Add provider', exact: true }).click();
  await expect(page.locator('#provider-dialog')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Cancel', exact: true })).toBeVisible();
  await page.getByLabel('Name').fill('Test VPN');
  await selectWeb(page.getByLabel('Type'), 'wireguard');
  await page.locator('[name="wireguardConfig"]').setInputFiles({
    name:'test.conf', mimeType:'text/plain',
    buffer:Buffer.from('[Interface]\nPrivateKey = private-key\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = public-key\nEndpoint = nyc.test-vpn.example:51820'),
  });
  await page.locator('#provider-form').getByRole('button', { name: 'Add provider', exact: true }).click();
  await page.locator('.provider-instances').getByRole('button', {name:/Test VPN/}).click();
  await expect(page.getByRole('heading', { name: 'Test VPN', exact: true })).toBeVisible();
  await expect(page.getByLabel('Simulate Tailscale running')).toHaveCount(0);
  await selectWeb(page.getByLabel('When a VPN connects'), 'keep-running');
  await expect(page.getByText('Current policy: Keep Tailscale running', { exact: true })).toBeVisible();
  await page.getByRole('link', { name: 'Connectivity', exact: true }).click();
  await page.getByRole('button', { name: 'Use provider', exact: true }).first().click();
  await expect(page.getByRole('status')).toHaveText('Proton VPN selected');
  await selectWeb(page.getByLabel('Proton VPN server'), '22-SG-FREE-15');
  await expect(page.getByRole('button', { name: 'Simulate outage' })).toHaveCount(0);
});

test('connection actions, settings, themes, and diagnostics persist', async ({ page }) => {
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Connected', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();
  await expect(page.locator('#app')).toHaveAttribute('data-state', 'disconnected');
  await expect(page.locator('#rail-status')).toHaveText('Disconnected');
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Connected', exact: true })).toBeVisible();
  await page.getByRole('link', { name: 'Settings', exact: true }).click();
  const tray = page.getByLabel(/Close to tray/);
  await tray.setChecked(false);
  await page.getByLabel('Proxy port').fill('2090');
  await page.getByLabel('Proxy port').press('Tab');
  await selectWeb(page.getByLabel('Switch after TLS errors'), '3');
  await page.getByRole('link', { name: 'Appearance', exact: true }).click();
  await expect(page.locator('[data-action="theme-layout"]')).toHaveCount(5);
  await page.getByRole('button', { name: /^Vertical/ }).click();
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'vertical');
  const verticalShell = await page.locator('#app').evaluate(element => {
    const style = getComputedStyle(element);
    return { columns: style.gridTemplateColumns.trim().split(/\s+/).length, rows: style.gridTemplateRows.trim().split(/\s+/).length };
  });
  expect(verticalShell).toEqual({ columns: 2, rows: 1 });
  await page.getByRole('button', { name: /^Horizontal/ }).click();
  const horizontalShell = await page.locator('#app').evaluate(element => {
    const style = getComputedStyle(element);
    return { columns: style.gridTemplateColumns.trim().split(/\s+/).length, rows: style.gridTemplateRows.trim().split(/\s+/).length };
  });
  expect(horizontalShell).toEqual({ columns: 1, rows: 2 });
  await selectWeb(page.getByLabel('Colour scheme'), 'light');
  await selectWeb(page.getByLabel('Accent'), 'ocean');
  await selectWeb(page.getByLabel('Density'), 'comfortable');
  await selectWeb(page.getByLabel('Contrast'), 'high');
  await selectWeb(page.locator('#animation-speed'), 'fast');
  await page.getByLabel(/Reduce motion/).check();
  await expect(page.locator('html')).toHaveAttribute('data-scheme', 'light');
  await expect(page.locator('html')).toHaveAttribute('data-accent', 'ocean');
  await expect(page.locator('html')).toHaveAttribute('data-layout', 'horizontal');
  await expect(page.locator('html')).toHaveAttribute('data-density', 'comfortable');
  await expect(page.locator('html')).toHaveAttribute('data-contrast', 'high');
  await expect(page.locator('html')).toHaveAttribute('data-motion-speed', 'fast');
  await page.getByRole('link', { name: 'Settings', exact: true }).click();
  await expect(page.getByText('Runtime map', { exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Export', exact: true }).click();
  await expect(page.getByRole('status')).toHaveText('Log export ready');
  await page.reload();
  await page.getByRole('link', { name: 'Home', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Disconnected', exact: true })).toBeVisible();
  await page.getByRole('link', { name: 'Settings', exact: true }).click();
  await expect(page.getByLabel('Proxy port')).toHaveValue('2090');
  await page.getByRole('link', { name: 'Appearance', exact: true }).click();
  await expect(page.locator('html')).toHaveAttribute('data-accent', 'ocean');
  await expect(page.locator('#animation-speed')).toHaveValue('fast');
});
