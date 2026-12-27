import {resizeNativeWindow} from './window-layout';
import {installWebSelects, syncWebSelects} from './web-select';
import {applyDashboardPalette, polishDashboard} from './dashboard-polish';
import {connectionControls, countryInventory, countryList, nordLocationsList} from './server-controls';
import {flagImage, globeIcon, expandIcon, collapseIcon} from './icons';
import {WORLD_PATHS} from './world-paths';
import './tokens.css';
import './style.css';
import './console.css';
import './home-redesign.css';
import './nord-overview.css';
import {hydrateConsoleLogos, logoSource} from './console-logos';
import { LocalController, manageDashboardServer, saveServerPreference, switchDashboardServer, applyEngineAction, applyDashboardProfile, deleteDashboardProfile, deleteDashboardProvider, getCachedLiveStatus, getDashboardState, getLiveStatus, getPreviewStatus, getExitMap, hasLivePreview, resolveExitCountries, setProviderCountry, reportNavigationDone, reportPreviewFrame, saveDashboardProfile, saveDashboardProvider, setTrayStatus, states, type Accent, type Connection, type DashboardState, type ExitMap, type Density, type FallbackMode, type LayoutPreset, type MotionSpeed, type PreviewState, type Profile, type Provider, type ProviderKind, type RouteMode, type Scheme, type Snapshot, type Status, type TailscaleMode } from './controller';
import { open as openNativeFile } from '@tauri-apps/plugin-dialog';
import { isTauri } from '@tauri-apps/api/core';
import { parseProfileExport } from './controller';
import { addRoute, applyPreset, getConfig, getNetwork, revealNetwork, selectRuleset, setNetworkDisconnect, getRouting, presetChoices, removeNetworkPreset, removeRoute, runNetworkAction, setNetworkAuto, setNetworkPreset, setRoutingMode, type EngineConfig, type NetworkPresetState, type RoutingState, type VpnRuleset } from './controller';

const pages = ['Home', 'Profiles', 'Providers', 'Connectivity', 'Settings', 'Appearance'] as const;
type Page = typeof pages[number];
const controller = new LocalController();
let snapshot = controller.snapshot();
if (isTauri()) snapshot = { ...snapshot, profiles: [], providers: [], activeProfileId: null, logs: [], lastAction: '' };
let status: Status | null = null;
let previewState: PreviewState = isTauri() ? 'loading' : snapshot.connection;
let page: Page = 'Home';
let editingProfileId: string | undefined;
let editingProviderId: string | undefined;
let importingProviderServer = false;
let addingProvider = false;
let addingProviderFromProfile = false;
let pendingProviderId: string | undefined;
let profileDraft: Omit<Profile, 'id' | 'updatedAt'> | undefined;
let selectedProviderPath: string | undefined;
let profileReturnFocus: { action: 'new-profile' } | { action: 'edit-profile'; id: string } | undefined;
let providerReturnFocusContext: 'providers' | 'profile' | undefined;
let requestGeneration = 0;
let busy = false;
// #241: desktop engine verbs have their own in-flight flag so a click is
// acknowledged immediately and the 5s poll cannot repaint mid-action.
let engineActionLabel = '';
let engineActionError = '';
let selectiveRulesetError = '';
let networkNamesVisible = false;
let networkIdentityNotice = '';
let actionQueue: Promise<void> = Promise.resolve();
let lastTrayState: PreviewState | undefined;
let engineConfig: EngineConfig | null = null;
let dashboardStateReady = !isTauri();
let dashboardStateError: string | null = null;
let engineConfigUnavailable = false;
let engineConfigCheckedAt = 0;
let networkState: NetworkPresetState | null = null;
let livePayload: Record<string, unknown> | null = null;
let routingState: RoutingState | null = null;
let selectedServerProvider='';
let renderedPageMarkup = '';
/** Focus to restore after a re-render (e.g. the country row that was just clicked). */
let pickerFocusSelector = '';
/** Open map cluster key (comma-separated country codes) or empty. */
let mapClusterOpen = '';
let exitMap: ExitMap | null = null;
let exitMapError: string | null = null;
/** Dev-server bridge flag: browser preview reading the real proxy-router runtime. */
let livePreview = false;
const app = document.querySelector<HTMLDivElement>('#app')!;

const copy: Record<PreviewState, [string, string]> = {
  connected: ['Connected', 'Proxied traffic is protected.'],
  connecting: ['Connecting…', 'Waiting for routed connectivity to be verified.'],
  disconnected: ['Disconnected', 'Traffic is using your normal connection.'],
  degraded: ['Needs attention', 'Connected with a route that needs attention.'],
  offline: ['Network unavailable', 'Waiting for a usable network.'],
  stale: ['Status is out of date', 'The last result is no longer current. Refresh before relying on it.'],
  failed: ['Couldn’t read status', 'The local controller did not answer. Retry to check again.'],
  empty: ['Make it yours', 'A profile brings your selected sites and connection settings together.'],
  loading: ['Checking status', 'Waiting for the local controller…'],
};
const accents: { id: Accent; name: string; colour: string }[] = [
  { id: 'signal', name: 'Signal', colour: '#ff9c66' }, { id: 'ocean', name: 'Ocean', colour: '#8bc7ff' },
  { id: 'moss', name: 'Moss', colour: '#a8ddb0' }, { id: 'iris', name: 'Iris', colour: '#c9b7ff' },
];

app.innerHTML = `<aside class="rail"><header><img class="rail-logo" src="/gremlin-cat-goblin-cat.gif" alt="" width="32" height="32" decoding="async"><strong>proxy router</strong><button id="menu" aria-expanded="false" aria-controls="nav">Menu</button></header><nav id="nav" aria-label="Primary">${pages.map(item => `<a href="#${item.toLowerCase()}"><span class="nav-label" data-label="${item}" data-compact-label="${consoleNavLabel(item)}" data-console-label="${consoleNavLabel(item)}">${item}</span></a>`).join('')}</nav><div class="rail-status"><span class="status-dot" aria-hidden="true"></span><span id="rail-status">Local controller</span></div></aside><div class="workspace"><div class="topbar" role="banner"><button type="button" id="expand-app" data-action="expand-app" aria-label="Expand to full app" title="Expand to full app">${expandIcon}</button><button type="button" id="collapse-app" data-action="collapse-app" aria-label="Back to compact view" title="Back to compact view" hidden>${collapseIcon}</button><a class="console-crumb" href="#home" aria-label="Home"><img class="crumb-logo" src="/gremlin-cat-goblin-cat.gif" alt="" width="26" height="26" decoding="async"><span class="crumb-text">Proxy Router <span class="crumb-sep">/</span> <span id="crumb-page">Overview</span></span></a><span class="view-heading" aria-hidden="true"><span id="view-breadcrumb" class="eyebrow">Overview</span><span id="view-title">Home</span></span><span id="page-label">Home</span><span class="topbar-actions"><span class="badge" id="prototype-badge">Local prototype</span><span id="toast" role="status" aria-live="polite"></span></span></div><main id="main" tabindex="-1"></main><footer><span>Local data · router changes stay behind the controller</span><button id="preview" type="button">Preview states</button></footer></div><dialog id="preview-dialog" aria-labelledby="dialog-title"><form method="dialog"><h2 id="dialog-title">Preview a connection state</h2><p>These examples review the interface. They do not change your network or VPN.</p><label for="scenario">Connection state</label><select id="scenario">${states.map(item => `<option value="${item}">${copy[item][0]}</option>`).join('')}</select><div class="dialog-actions"><button value="cancel" autofocus>Cancel</button><button value="apply" class="primary">Show preview</button></div></form></dialog><dialog id="import-dialog" aria-labelledby="import-title"><form id="import-form" method="dialog"><h2 id="import-title">Import a profile</h2><p>Paste a proxy-router profile export. It is saved locally on this computer.</p><label for="profile-json">Profile JSON</label><textarea id="profile-json" rows="8" required placeholder="Profile export JSON"></textarea><div class="dialog-actions"><button value="cancel">Cancel</button><button value="import" class="primary">Import profile</button></div></form></dialog><dialog id="profile-dialog" aria-labelledby="profile-dialog-title"></dialog><dialog id="provider-dialog" aria-labelledby="provider-dialog-title"></dialog>`;
const main = document.querySelector<HTMLElement>('#main')!;
const previewDialog = document.querySelector<HTMLDialogElement>('#preview-dialog')!;
const importDialog = document.querySelector<HTMLDialogElement>('#import-dialog')!;
const profileDialog = document.querySelector<HTMLDialogElement>('#profile-dialog')!;
const providerDialog = document.querySelector<HTMLDialogElement>('#provider-dialog')!;
const scenario = document.querySelector<HTMLSelectElement>('#scenario')!;
installWebSelects(app);
const menu = document.querySelector<HTMLButtonElement>('#menu')!;
app.querySelector('#toast')?.removeAttribute('role');
app.querySelector('#toast')?.removeAttribute('aria-live');

function esc(value: string): string { return value.replace(/[&<>"']/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character] ?? character)); }
function activeProfile(): Profile { return snapshot.profiles.find(item => item.id === snapshot.activeProfileId) ?? snapshot.profiles[0] ?? controller.activeProfile(); }
function activeProvider(): Provider { return snapshot.providers.find(item => item.id === activeProfile().providerId) ?? snapshot.providers[0] ?? controller.snapshot().providers[0]; }
function installDashboardState(next: DashboardState, renderNow=true): void {
  dashboardStateReady = true;
  dashboardStateError = null;
  snapshot = { ...snapshot, profiles: next.profiles, providers: next.providers, activeProfileId: next.activeProfileId };
  if (next.exitMap) {
    exitMap = next.exitMap;
    exitMapError = null;
  }
  if(renderNow) render();
}
async function refreshDashboardState(): Promise<DashboardState> {
  const next = await getDashboardState();
  installDashboardState(next);
  return next;
}
function announce(message: string): void { const toast = document.querySelector('#toast')!; toast.textContent = message; window.setTimeout(() => { if (toast.textContent === message) toast.textContent = ''; }, 2600); const region = document.querySelector('#announcement')!; region.textContent = message; }
let nativeLayout: LayoutPreset | undefined;
// Local-only preview shortcut: open http://127.0.0.1:1420/?layout=console to land
// straight in the Signal Console layout without changing the saved theme.
if (!isTauri() && new URLSearchParams(location.search).get('layout') === 'console') {
  controller.setPreviewLayout('console');
  snapshot = controller.snapshot();
}
function applyTheme(): void {
  const root = document.documentElement;
  root.dataset.scheme = snapshot.theme.scheme; root.dataset.accent = snapshot.theme.accent; root.dataset.density = snapshot.theme.density; root.dataset.layout = snapshot.theme.layout; root.dataset.contrast = snapshot.theme.contrast; root.dataset.motionSpeed = snapshot.theme.motionSpeed; root.dataset.motion = snapshot.theme.reducedMotion ? 'reduced' : 'full';
  root.style.colorScheme = snapshot.theme.scheme === 'system' ? 'light dark' : snapshot.theme.scheme;
  if (isTauri() && nativeLayout !== snapshot.theme.layout) {
    const startup = nativeLayout === undefined;
    nativeLayout = snapshot.theme.layout;
    void resizeNativeWindow(nativeLayout).catch(() => {
      if (!startup) announce('Window size could not be updated. Try the other layout preset.');
    });
  }
  applyDashboardPalette();
}
function sync(next: Snapshot, message = next.lastAction): void {
  snapshot = isTauri()
    ? { ...snapshot, theme: next.theme, settings: next.settings, lastAction: next.lastAction, logs: message ? [message, ...snapshot.logs].slice(0, 30) : snapshot.logs }
    : next;
  if (!isTauri() && previewState !== 'loading') previewState = snapshot.connection;
  applyTheme(); render(); if (message) announce(message);
}
function showActionError(message: string): void {
  if (providerDialog.open) {
    let feedback = providerDialog.querySelector<HTMLElement>('.provider-feedback');
    if (!feedback) {
      feedback = document.createElement('p'); feedback.className = 'field-note provider-feedback'; feedback.setAttribute('role', 'alert');
      const actions = providerDialog.querySelector('.dialog-actions, .form-actions');
      if (actions) actions.before(feedback); else providerDialog.append(feedback);
    }
    feedback.textContent = message;
  }
  announce(message);
}
function perform(action: () => Promise<Snapshot>): Promise<void> { actionQueue = actionQueue.then(async () => { busy = true; try { sync(await action()); } catch (error) { showActionError(error instanceof Error ? error.message : 'Action failed'); } finally { busy = false; render(); } }); return actionQueue; }
async function performDashboard(action: () => Promise<DashboardState>, message: string): Promise<void> {
  busy = true;
  render();
  try {
    installDashboardState(await action());
    announce(message);
  } catch (error) {
    showActionError(error instanceof Error ? error.message : 'Could not save dashboard data');
  } finally {
    busy = false;
    render();
  }
}
function button(label: string, action: string, className = '', extra = ''): string { return `<button type="button" class="${className}" data-action="${action}" ${extra} ${busy ? 'disabled' : ''}>${label}</button>`; }
// #241: show a truthful in-flight state and a persistent error line in the
// hero, not just a transient toast.
// #240: the status payload carries current_mode(); the configured default in
// router.json is a different thing and can diverge after `vpn on` / `vpn off`.
function liveMode(): string {
  const mode = livePayload?.mode;
  return mode === 'tun' ? 'TUN' : mode === 'proxy' ? 'Proxy' : 'Unknown';
}
function modeLabel(): string {
  const mode = liveMode();
  return mode === 'Proxy' ? `Proxy · 127.0.0.1:${esc(String(livePayload?.port ?? 2080))}` : mode;
}
// A real, visible switch for the two engine modes. The live badge above is
// read-only; this is the only place in the window that actually calls the
// `vpn on` / `vpn off` verbs the tray has always used. Unknown mode disables
// the switch rather than guessing which verb to run.
function vpnModeControl(): string {
  const mode = liveMode();
  const isTun = mode === 'TUN';
  const action = isTun ? 'vpn-off' : 'vpn-on';
  const label = isTun ? 'Switch to Proxy' : 'Switch to TUN';
  const note = isTun
    ? 'TUN captures all traffic, including UDP. Switch to Proxy for HTTP/HTTPS only.'
    : 'Proxy handles HTTP/HTTPS only; games that use UDP need TUN.';
  return `<div class="vpn-mode-control"><button type="button" class="quiet" data-action="${action}" ${mode === 'Unknown' || busy ? 'disabled' : ''}>${label}</button><small>${note}</small></div>`;
}
function statusTitle(): [string, string] {
  if (engineActionLabel) return [engineActionLabel, 'Applying the change to the live engine…'];
  if (engineActionError) return [copy[previewState][0], engineActionError];
  const [title, description] = copy[previewState];
  // #240: never tell a TUN user their traffic is "proxied".
  if (previewState === 'connected' && liveMode() === 'TUN') {
    return [title, 'All traffic is captured by the VPN.'];
  }
  return [title, description];
}
function heroActionError(): string {
  return engineActionError
    ? `<p class="field-note" role="alert" id="engine-action-error">${esc(engineActionError)}</p>` : '';
}
function providerOptions(selected: string): string { return snapshot.providers.map(provider => `<option value="${esc(provider.id)}" ${provider.id === selected ? 'selected' : ''}>${esc(provider.name)}</option>`).join('') || '<option value="">No connections yet</option>'; }
function fallbackProviderOptions(selected: string, primary: string): string {
  const choices = snapshot.providers.filter(provider => provider.id !== primary);
  return choices.map(provider => `<option value="${esc(provider.id)}" ${provider.id === selected ? 'selected' : ''}>${esc(provider.name)}</option>`).join('') || '<option value="" disabled selected>Add another connection first</option>';
}
function profileOptions(selected: string | null): string { return snapshot.profiles.map(profile => `<option value="${profile.id}" ${profile.id === selected ? 'selected' : ''}>${esc(profile.name)}</option>`).join(''); }
function routeLabel(mode: RouteMode): string { return mode === 'full' ? 'Full tunnel' : mode === 'direct' ? 'Direct connection' : 'Selective routing'; }
function fallbackLabel(mode: FallbackMode): string { return mode === 'direct' ? 'Direct fallback' : mode === 'retry' ? 'Retry another provider' : 'Block until healthy'; }

function profileMenuOptions(selected: string | null): string {
  return snapshot.profiles.map(profile => `<button type="button" role="option" aria-selected="${profile.id === selected}" data-profile-option="${esc(profile.id)}"><span>${esc(profile.name)}</span>${profile.id === selected ? '<span class="option-check" aria-hidden="true">✓</span>' : ''}</button>`).join('');
}

function profileMenu(trigger: HTMLElement, open: boolean, focusSelected = false): void {
  const menuId = trigger.getAttribute('aria-controls');
  const menu = menuId ? document.getElementById(menuId) : null;
  if (!menu) return;
  trigger.setAttribute('aria-expanded', String(open));
  menu.toggleAttribute('hidden', !open);
  if (open && focusSelected) menu.querySelector<HTMLElement>('[aria-selected="true"]')?.focus();
}

function profileMenuTriggerFor(target: Element): HTMLElement | null {
  return target.closest<HTMLElement>('[data-profile-trigger]');
}

function closeProfileMenus(except?: HTMLElement): void {
  document.querySelectorAll<HTMLElement>('[data-profile-trigger][aria-expanded="true"]').forEach(trigger => {
    if (trigger !== except) profileMenu(trigger, false);
  });
}

function moveProfileOption(trigger: HTMLElement, direction: number): void {
  const menuId = trigger.getAttribute('aria-controls');
  const menu = menuId ? document.getElementById(menuId) : null;
  const options = menu ? [...menu.querySelectorAll<HTMLElement>('[data-profile-option]')] : [];
  if (!options.length) return;
  const current = options.indexOf(document.activeElement as HTMLElement);
  const selected = options.findIndex(option => option.getAttribute('aria-selected') === 'true');
  const index = current >= 0 ? current : selected >= 0 ? selected : 0;
  options[(index + direction + options.length) % options.length].focus();
}

function networkProfilePicker(id: string, label: string, selected: string | null, choices: {value: string; label: string}[]): string {
  const value = selected ?? '';
  const items = [{value: '', label: 'Keep current profile'}, ...choices];
  const selectedLabel = items.find(item => item.value === value)?.label ?? 'Unavailable saved profile';
  return `<span class="custom-select network-profile-picker" data-profile-picker data-network-picker>
    <span id="${id}-label" class="sr-only">${esc(label)}</span>
    <input type="hidden" id="${id}" value="${esc(value)}">
    <button type="button" class="select-trigger" role="combobox" data-profile-trigger aria-labelledby="${id}-label" aria-haspopup="listbox" aria-expanded="false" aria-controls="${id}-options" ${busy ? 'disabled' : ''}><span class="select-value">${esc(selectedLabel)}</span><span class="select-chevron" aria-hidden="true"></span></button>
    <span class="select-menu" id="${id}-options" role="listbox" aria-labelledby="${id}-label" hidden>${items.map(item => `<button type="button" role="option" tabindex="-1" aria-selected="${item.value === value}" data-profile-option="${esc(item.value)}"><span>${esc(item.label)}</span>${item.value === value ? '<span class="option-check" aria-hidden="true">✓</span>' : ''}</button>`).join('')}</span>
  </span>`;
}

function chooseProfileOption(option: HTMLElement): void {
  const picker = option.closest<HTMLElement>('[data-profile-picker]');
  const trigger = picker?.querySelector<HTMLElement>('[data-profile-trigger]');
  if (!trigger) return;
  profileMenu(trigger, false);
  if (picker?.hasAttribute('data-network-picker')) {
    const input = picker.querySelector<HTMLInputElement>('input')!;
    input.value = option.dataset.profileOption ?? '';
    picker.dataset.networkDraft = 'true';
    picker.querySelectorAll('.option-check').forEach(check => check.remove());
    const check = document.createElement('span');
    check.className = 'option-check';
    check.setAttribute('aria-hidden', 'true');
    check.textContent = '✓';
    option.append(check);
    picker.querySelectorAll<HTMLElement>('[role="option"]').forEach(item => item.setAttribute('aria-selected', String(item === option)));
    trigger.querySelector('.select-value')!.textContent = option.querySelector('span')!.textContent;
    trigger.focus();
  } else if (option.dataset.profileOption) void selectProfile(option.dataset.profileOption);
}

const homeShieldSvg = `<svg viewBox="0 0 120 120" aria-hidden="true" focusable="false">
  <circle class="shield-orbit" cx="60" cy="60" r="54" />
  <path class="shield-body" d="M60 22 94 34v25c0 21-14.5 34.5-34 40-19.5-5.5-34-19-34-40V34l34-12Z" />
  <path class="shield-bolt" d="M63 45 50 64h11l-4 13 14-20H60l3-12Z" />
</svg>`;

function homeProfileControl(label = 'Mode'): string {
  const profile = activeProfile();
  return `<div class="mode-selector home-profile-select" data-profile-picker><span id="home-profile-label">${esc(label)}</span><span class="select-wrap custom-select"><button type="button" role="combobox" class="select-trigger" id="home-profile" data-profile-trigger aria-labelledby="home-profile-label" aria-haspopup="listbox" aria-expanded="false" aria-controls="home-profile-options"><span class="select-value">${esc(profile.name)}</span><span class="select-chevron" aria-hidden="true"></span></button><div class="select-menu" id="home-profile-options" role="listbox" aria-labelledby="home-profile-label" hidden>${profileMenuOptions(snapshot.activeProfileId)}</div></span></div>`;
}

function homePage(): string {
  if (isTauri()) return liveHomePage();
  const [title, description] = statusTitle();
  const action = previewState === 'connected' ? button('Disconnect', 'disconnect', 'quiet home-connect-btn') : previewState === 'disconnected' ? button('Connect', 'connect', 'primary home-connect-btn') : previewState === 'failed' || previewState === 'stale' ? button('Refresh preview', 'refresh', 'primary home-connect-btn') : button('Reconnect', 'reconnect', 'primary home-connect-btn');
  const exitCountry = homeCountryExitLabel();
  return `<section class="page-section home-page" data-state="${previewState}">
    <div class="connection-hero home-hero-card">
      <div class="connection-emblem" aria-hidden="true">${homeShieldSvg}</div>
      <div class="hero-status-line"><span class="status-dot" aria-hidden="true"></span><h1 tabindex="-1">${title}</h1></div>
      <p class="lead">${description}</p>
      <div class="hero-actions">${action}</div>
      ${heroActionError()}
      <p class="home-next-exit">${exitCountry ? `Next exit · <strong>${esc(exitCountry)}</strong>` : 'Next exit · Fastest'}</p>
      ${homeProfileControl('Mode')}
    </div>
    <div class="home-country-slot">${homeCountrySelector()}</div>
  </section>`;
}

/**
 * Signal Console Overview. Top routed sites and Activity read real data
 * (engine routes / the controller log); only the throughput sparkline is
 * sample data and carries a visible SAMPLE chip in every host, desktop included.
 */
function consoleHomePage(): string {
  const [title] = statusTitle();
  const profile = activeProfile();
  const connected = previewState === 'connected';
  const action = connected ? 'disconnect' : 'connect';
  const actionLabel = connected ? 'Disconnect' : 'Connect';
  // The desktop app reads the engine's real routes; the browser preview has no
  // engine, so it shows the active profile's real routed domains instead.
  const live = isTauri();
  const engineRoutes = live && Array.isArray(engineConfig?.routes) ? engineConfig!.routes! : [];
  const routes = live
    ? engineRoutes.map(route => {
      const domains = Array.isArray(route.domains) ? route.domains.filter((domain): domain is string => typeof domain === 'string') : [];
      return { domains, id: String(route.id ?? ''), provider: String(route.provider ?? 'direct') };
    })
    : profile.domains.map(domain => ({ domains: [domain], id: domain, provider: activeProvider()?.name ?? 'direct' }));
  const siteRows = routes.slice(0, 5).map(route => {
    const domain = route.domains[0] ?? route.id;
    const label = route.domains.length > 1 ? `${route.domains[0]} +${route.domains.length - 1}` : domain || 'Route';
    const favicon = domain ? `<img class="fav-img" src="${esc(logoSource(domain))}" data-logo-domain="${esc(domain)}" alt="" width="20" height="20">` : '';
    return `<li class="row"><span class="fav">${favicon}</span><div class="grow"><strong>${esc(label)}</strong><span class="console-row-note mono">${esc(route.provider)}</span></div></li>`;
  }).join('');
  const siteRowsMarkup = siteRows || `<li class="row muted"><span>${live ? (engineConfig ? 'No routed sites.' : 'Engine routes unavailable.') : 'No routed sites in this profile.'}</span></li>`;
  // Real dashboard activity: the controller's own log, newest first.
  const eventRows = snapshot.logs.slice(0, 6).map(message => `<li><span>${esc(message)}</span></li>`).join('')
    || '<li class="muted"><span>No dashboard activity yet.</span></li>';
  // A deterministic, hand-authored sample series — never live traffic.
  const points = [48, 44, 39, 43, 41, 36, 38, 40, 47, 58, 74, 69, 61, 67, 72, 63, 58, 71, 66, 60];
  // Deterministic HH:MM sample timestamps (19:00..19:57), one per point — never live traffic.
  const times = points.map((_point, index) => {
    const minutes = 19 * 60 + index * 3;
    return `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
  });
  const max = Math.max(...points);
  const latest = points[points.length - 1];
  const avg = Math.round(points.reduce((sum, value) => sum + value, 0) / points.length);
  const min = Math.min(...points);
  const sparkPoints = points.map((value, index) => `${(index / (points.length - 1)) * 300},${120 - (value / max) * 112 - 4}`).join(' ');
  return `<section class="page-section console-page" data-state="${previewState}">
    <div class="console-head">
      <h1 class="console-title" tabindex="-1">${esc(title)}</h1>
      <div class="console-head-actions"><button type="button" class="console-collapse-btn" data-action="collapse-app" aria-label="Back to compact view" title="Back to compact view">${collapseIcon}</button><a class="console-routes-link" href="#profiles">Routes →</a><div class="console-profile-picker" data-profile-picker><button type="button" role="combobox" class="select-trigger" data-profile-trigger aria-label="Select profile" aria-haspopup="listbox" aria-expanded="false" aria-controls="console-profile-options"><span class="select-value">${esc(profile.name)}</span><span class="select-chevron" aria-hidden="true"></span></button><div class="select-menu" id="console-profile-options" role="listbox" aria-label="Profiles" hidden>${profileMenuOptions(snapshot.activeProfileId)}</div></div></div>
    </div>
    <div class="nord-board">
      <section class="card hero nord-hero" aria-label="Connection">
        ${consoleCountryHero()}
      </section>
      <div class="right-col">
        ${consoleWorldMap()}
        <div class="card nord-throughput">
          <div class="card-h"><h2>Throughput</h2><div class="legend"><span class="sample-chip">Sample</span><span><i class="direct-dot" aria-hidden="true"></i>Direct</span></div></div>
          <div class="spark-wrap">
            <svg class="spark" viewBox="0 0 300 120" preserveAspectRatio="none" role="img" tabindex="0" data-points="${points.join(',')}" data-times="${times.join(',')}" aria-label="Sample throughput chart. Hover or use arrow keys to read values."><polyline points="${sparkPoints}" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg>
            <div class="spark-tip" hidden aria-live="polite"><span class="spark-tip-time"></span><strong class="spark-tip-value"></strong><span class="tput-detail">peak ${max} Mb/s · avg ${avg} Mb/s · latest ${latest} Mb/s · min ${min} Mb/s · ${points.length} pts · sample</span></div>
          </div>
        </div>
      </div>
    </div>
    <div class="grid g-2 nord-lower">
      <section class="card"><div class="card-h"><h2>Top routed sites</h2><a class="btn sm" href="#profiles">Manage →</a></div>
        <ul class="list">${siteRowsMarkup}</ul>
        <div class="console-foot"><span>${live ? 'ENGINE ROUTES · FROM ROUTER.JSON' : 'LOCAL PROFILE · SELECTIVE ROUTING'}</span></div></section>
      <section class="card activity"><div class="card-h"><h2>Activity</h2></div>
        <ul class="event-log">${eventRows}</ul>
        <div class="console-foot"><span>DASHBOARD LOG · NEWEST FIRST</span></div>
      </section>
    </div>
  </section>`;
}

/** The console renames app pages to the redesign's information architecture. */
function consoleNavLabel(item: string): string {
  return item === 'Home' ? 'Overview' : item === 'Profiles' ? 'Routes' : item === 'Connectivity' ? 'Network' : item;
}

/**
 * Signal Console Routes — the desktop app reads and writes real engine routes;
 * the browser preview uses the active profile's domain list. Either way these
 * are destination rules, never per-application routing.
 */
function consoleRoutesPage(): string {
  const live = isTauri();
  const engineRoutes = live && Array.isArray(engineConfig?.routes) ? engineConfig!.routes! : [];
  const domains = live ? [] : activeProfile()?.domains ?? [];
  const mode = String(routingState?.mode ?? engineConfig?.routing?.mode ?? 'default');
  const providerChoices = live
    ? Object.keys(engineConfig?.providers ?? {})
    : snapshot.providers.map(provider => provider.id);
  const providerOptions = providerChoices.map(id => `<option value="${esc(id)}">${esc(id)}</option>`).join('');
  const rows = live
    ? engineRoutes.map(route => {
      const id = String(route.id ?? '');
      const routeDomains = Array.isArray(route.domains) ? route.domains as string[] : [];
      const label = routeDomains.join(', ') || id;
      return `<li class="row"><span class="fav" aria-hidden="true">${esc(label[0] ?? '?')}</span><div class="grow"><strong>${esc(label)}</strong><span class="console-row-note mono">${esc(String(route.provider ?? 'direct'))}</span></div><button type="button" class="btn sm danger" data-action="console-route-remove" data-route-id="${esc(id)}" aria-label="Remove ${esc(label)}">Remove</button></li>`;
    })
    : domains.map(domain => `<li class="row"><span class="fav" aria-hidden="true">${esc(domain[0] ?? '?')}</span><div class="grow"><strong>${esc(domain)}</strong><span class="console-row-note mono">${esc(activeProvider()?.name ?? 'direct')}</span></div><button type="button" class="btn sm danger" data-action="console-domain-remove" data-domain="${esc(domain)}" aria-label="Remove ${esc(domain)}">Remove</button></li>`);
  const count = live ? engineRoutes.length : domains.length;
  const rowsMarkup = rows.length ? rows.join('') : '<li class="row muted">No routed domains. Add one above.</li>';
  return `<section class="page-section console-page" data-state="${previewState}">
    <div class="console-head">
      <h1 class="console-title" tabindex="-1">Routes</h1>
    </div>
    <section class="card"><div class="card-h"><h2 id="routing-mode-label">Routing mode</h2></div>
      <div class="seg" role="group" aria-labelledby="routing-mode-label">
        ${(['safe-list', 'vpn-list', 'default'] as const).map(value => `<button type="button" data-action="routing-mode" data-mode="${value}" aria-pressed="${mode === value}">${value === 'safe-list' ? 'Safe list' : value === 'vpn-list' ? 'VPN list' : 'Default'}</button>`).join('')}
      </div>
    </section>
    <section class="card"><div class="card-h"><h2>Routed domains (${count})</h2></div>
      <form class="console-route-add" data-console-route-form><label class="sr-only" for="route-domain">Domain to route</label><input id="route-domain" type="text" placeholder="example.com" autocomplete="off" spellcheck="false"><label class="sr-only" for="route-provider">Provider</label><select id="route-provider">${providerOptions}</select><button type="submit" class="btn primary">Add route</button></form>
      <ul class="list console-route-rows">${rowsMarkup}</ul>
      <div class="console-foot"><span>${live ? 'ENGINE ROUTES · FROM ROUTER.JSON' : 'LOCAL PROFILE · SELECTIVE ROUTING'}</span></div>
    </section>
    <section class="card"><div class="card-h"><h2>Profiles</h2><button type="button" class="btn primary" data-action="new-profile">Create profile</button></div>
      <div class="console-profile-cards">${snapshot.profiles.map(profile => {
        const active = profile.id === snapshot.activeProfileId;
        return `<article class="profile-card${active ? ' selected' : ''}"><div class="card-h"><h3>${esc(profile.name)}</h3>${active ? '<span class="badge">Active</span>' : ''}</div><p class="console-row-note">${esc(profile.description || 'No description yet.')}</p><div class="profile-meta"><span>${profile.routeMode === 'full' ? 'Full tunnel' : profile.routeMode === 'direct' ? 'Direct' : `${profile.domains.length} routed sites`}</span><span>${esc(profile.presetRoutes?.length ? 'Preset connection' : snapshot.providers.find(p => p.id === profile.providerId)?.name ?? 'Direct connection')}</span></div><div class="profile-actions">${active ? '' : `<button type="button" class="btn sm" data-action="select-profile" data-profile="${esc(profile.id)}">Use</button>`}<button type="button" class="btn sm" data-action="edit-profile" data-profile="${esc(profile.id)}">Edit</button>${profile.presetName ? '' : `<button type="button" class="btn sm danger" data-action="delete-profile" data-profile="${esc(profile.id)}">Delete</button>`}</div></article>`;
      }).join('')}</div>
    </section>
  </section>`;
}

/** One submit path for both modes: the desktop app writes the engine, preview writes the profile. */
async function consoleRouteAdd(): Promise<void> {
  const domain = document.querySelector<HTMLInputElement>('#route-domain')?.value.trim() ?? '';
  const provider = document.querySelector<HTMLSelectElement>('#route-provider')?.value ?? '';
  if (!domain) { announce('Enter a domain to route'); return; }
  if (!provider) { announce('Pick a provider for the route'); return; }
  if (isTauri()) { await routeAddAction(); return; }
  void perform(async () => {
    if (provider !== activeProfile()?.providerId) await controller.setProvider(provider);
    return controller.addDomain(domain);
  });
}

function homeConnectionControls(): string {
 return connectionControls(connectionProviders(),selectedServerProvider,busy,livePayload?.up===true);
}
function connectionProviders(): Provider[] {
 const routes=engineConfig?.routes??[];
 const ids=new Set(routes.flatMap(r=>typeof r.provider==='string'?[r.provider]:[]));
 const defaultProvider=engineConfig?.routing?.default_provider;
 if(typeof defaultProvider==='string') ids.add(defaultProvider);
 const providers=snapshot.providers.filter(p=>ids.has(p.id));
 if(!providers.some(p=>p.id===selectedServerProvider)) selectedServerProvider=providers.find(p=>p.capabilities?.countrySelection)?.id??providers[0]?.id??'';
 return providers;
}
async function refreshExitMap(): Promise<void> {
  if (!isTauri() && !livePreview) return;
  try {
    exitMap = await getExitMap();
    exitMapError = null;
  } catch (error) {
    exitMapError = error instanceof Error ? error.message : 'Could not read installed exit countries';
  }
  if (page === 'Home') render();
}

async function chooseCountry(country: string): Promise<void> {
  if (busy) return;
  busy = true;
  render();
  try {
    if (isTauri() || livePreview) {
      const next = await setProviderCountry(selectedServerProvider, country || null);
      installDashboardState(next, false);
      // set_provider_country already updated DashboardState (including exitMap)
      // and refreshed LiveStatus if it rotated; avoid redundant CLI spawns.
      await Promise.allSettled([
        isTauri()
          ? getLiveStatus({ force: false }).then(live => applyLive(live))
          : Promise.resolve(),
        next.exitMap ? Promise.resolve() : refreshExitMap(),
      ]);
    } else {
      const provider = snapshot.providers.find(item => item.id === selectedServerProvider);
      if (provider) provider.preferredCountry = country || null;
      controller.setPreviewCountry(selectedServerProvider, country || null);
      snapshot = controller.snapshot();
      await refreshStatus({ silent: true });
    }
    announce(country ? `Country set to ${countryName(country)}` : 'Country set to Fastest · any country');
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not select country');
  } finally {
    busy = false;
    render();
  }
}

const mainRegionNames: Intl.DisplayNames | null = (() => {
  try { return new Intl.DisplayNames(['en'], { type: 'region' }); }
  catch { return null; }
})();
const mainRegionCache = new Map<string, string>();

function countryName(code: string): string {
  const cached = mainRegionCache.get(code);
  if (cached !== undefined) return cached;
  let resolved = code;
  try { resolved = mainRegionNames?.of(code) ?? code; }
  catch { resolved = code; }
  mainRegionCache.set(code, resolved);
  return resolved;
}

/**
 * Overview country control: one dominant subject (flag + country) with the
 * connection power ring and a compact country picker beneath, after the
 * Mullvad / Proton VPN desktop pattern. No extra cards.
 */
function consoleCountryHero(): string {
  const selectable = snapshot.providers.filter(provider => provider.capabilities?.countrySelection);
  if (selectable.length && !selectable.some(provider => provider.id === selectedServerProvider)) {
    selectedServerProvider = selectable[0].id;
  }
  const chosen = selectable.find(provider => provider.id === selectedServerProvider) ?? selectable[0];
  const pin = chosen?.preferredCountry ?? null;
  const activeCountry = chosen?.serverCountries?.[chosen.server] ?? null;
  const shownCountry = pin || activeCountry;
  const connected = previewState === 'connected';
  const action = connected ? 'disconnect' : 'connect';
  const actionLabel = connected ? 'Disconnect' : 'Connect';
  const flag = shownCountry ? flagImage(shownCountry) : globeIcon();
  const name = shownCountry ? countryName(shownCountry) : 'Fastest';
  const inventory = countryInventory({providers: snapshot.providers, exitMap});
  const totalCountries = inventory.length;
  const subtitle = !chosen ? 'No WireGuard provider with installed exits'
    : `${esc(chosen.name)} · ${chosen.servers.length} configs · ${totalCountries} countries`;
  const statusText = engineActionLabel || (connected ? 'Connected' : 'Not connected');
  const serverLine = chosen
    ? (pin ? `Pinned · ${countryName(pin)} · ${chosen.server || 'Unknown exit'}` : 'Picks the healthiest exit')
    : 'No installed exits';
  return `<div class="nord-hero-head">
      <div class="nord-place">
        <span class="hero-flag nord-flag-lg" aria-hidden="true">${flag}</span>
        <div class="nord-place-copy">
          <span class="nord-conn-line"><span class="nord-dot ${connected ? 'is-on' : ''}" aria-hidden="true"></span>${esc(statusText)}</span>
          <h1 class="hero-country-name">${esc(name)}</h1>
          <p class="hero-country-sub">${esc(serverLine)}</p>
        </div>
      </div>
      <button type="button" class="power" data-action="${action}" aria-label="${actionLabel}" aria-pressed="${connected}" ${busy ? 'disabled' : ''}>
        <svg viewBox="0 0 156 156" aria-hidden="true"><circle class="track" cx="78" cy="78" r="74"/><circle class="arc" cx="78" cy="78" r="74"/></svg>
        <span class="node"><svg class="power-glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg></span>
      </button>
    </div>
    ${heroActionError()}
    <p class="nord-provider-line">${subtitle}</p>
    ${chosen ? nordLocationsList({providers: snapshot.providers, selectedProviderId: chosen.id, exitMap, busy}) : '<p class="console-row-note">No WireGuard provider with installed exits is configured yet.</p>'}`;
}

/** Vertical stretch so the cropped map (340x211) has NordVPN-like proportions. */
const MAP_Y_SCALE = 1.6;
/** Crop the world map to the inhabited landmass (x 5..345, y 0..132) so
 *  empty ocean does not surround the map. Pin percentages use the same crop. */
const MAP_VIEW_X = 5;
const MAP_VIEW_Y = 0;
const MAP_VIEW_W = 340;
const MAP_VIEW_H = 132 * MAP_Y_SCALE;

/** Nearby pins within this many viewBox units group into one cluster bubble. */
const MAP_CLUSTER_DISTANCE = 15;

interface MapPin { codes: string[]; count: number; x: number; y: number; }

/** Group country pins that would otherwise overlap on the small world map. */
function clusterMapPins(points: Array<{code: string; count: number; x: number; y: number}>): MapPin[] {
  const clusters: Array<{items: typeof points; count: number; x: number; y: number}> = [];
  for (const item of [...points].sort((a, b) => b.count - a.count || a.code.localeCompare(b.code))) {
    let merged = false;
    for (const cluster of clusters) {
      if (Math.hypot(cluster.x - item.x, cluster.y - item.y) <= MAP_CLUSTER_DISTANCE) {
        cluster.items.push(item);
        cluster.count += item.count;
        cluster.x = cluster.items.reduce((sum, entry) => sum + entry.x * entry.count, 0) / cluster.count;
        cluster.y = cluster.items.reduce((sum, entry) => sum + entry.y * entry.count, 0) / cluster.count;
        merged = true;
        break;
      }
    }
    if (!merged) clusters.push({items: [item], count: item.count, x: item.x, y: item.y});
  }
  return clusters.map(cluster => ({codes: cluster.items.map(item => item.code), count: cluster.count, x: cluster.x, y: cluster.y}));
}

/** World map of installed exits: tinted countries, clickable glowing dots, no numbers. */
function consoleWorldMap(): string {
  const inventory = countryInventory({providers: snapshot.providers, exitMap});
  const byCode = new Map(inventory.map(item => [item.code, item]));
  const exitCoords = new Map((exitMap?.countries ?? []).map(item => [item.code, [item.lon, item.lat] as [number, number]]));
  const selectedCode = snapshot.providers.find(p => p.capabilities?.countrySelection)?.preferredCountry ?? '';
  const paths = Object.entries(WORLD_PATHS).map(([code, d]) => {
    const item = byCode.get(code);
    const classes = ['world-country', item ? 'has-exits' : '', code === selectedCode ? 'is-pinned' : ''].filter(Boolean).join(' ');
    const title = item ? `<title>${esc(countryName(code))} · ${item.count} installed config${item.count === 1 ? '' : 's'}</title>` : '';
    return `<path class="${classes}" ${item ? `data-map-country="${code}"` : ''} d="${d}">${title}</path>`;
  }).join('');

  const points: Array<{code: string; count: number; x: number; y: number}> = [];
  for (const item of inventory) {
    let x: number | null = null;
    let y: number | null = null;
    const coords = exitCoords.get(item.code);
    if (coords) { x = coords[0] + 180; y = 83 - coords[1]; }
    else if (WORLD_PATHS[item.code]) {
      const nums = (WORLD_PATHS[item.code].match(/-?\d+(?:\.\d+)?/g) ?? []).map(Number);
      let sx = 0, sy = 0, n = 0;
      for (let i = 0; i + 1 < nums.length; i += 2) { sx += nums[i]; sy += nums[i + 1]; n++; }
      if (n) { x = sx / n; y = sy / n; }
    } else if (item.code === 'SG') { x = 103.8 + 180; y = 83 - 1.35; }
    if (x !== null && y !== null) points.push({code: item.code, count: item.count, x, y});
  }

  const pins = clusterMapPins(points).map(pin => {
    const left = ((pin.x - MAP_VIEW_X) / MAP_VIEW_W) * 100;
    const top = ((pin.y * MAP_Y_SCALE - MAP_VIEW_Y) / MAP_VIEW_H) * 100;
    const selected = pin.codes.includes(selectedCode);
    if (pin.codes.length === 1) {
      const code = pin.codes[0];
      const label = `${countryName(code)}, ${pin.count} installed config${pin.count === 1 ? '' : 's'}`;
      return `<button type="button" class="map-pin ${selected ? 'is-selected' : ''}" style="left:${left.toFixed(2)}%;top:${top.toFixed(2)}%" data-action="pick-country" data-country="${esc(code)}" aria-label="${esc(label)}" data-tooltip="${esc(countryName(code))}"><span class="map-pin-dot" aria-hidden="true"></span></button>`;
    }
    const key = pin.codes.join(',');
    const open = mapClusterOpen === key;
    const names = pin.codes.map(code => `${countryName(code)} (${byCode.get(code)?.count ?? 0})`).join(', ');
    const label = `${pin.codes.length} nearby countries, ${pin.count} installed configs: ${names}`;
    return `<button type="button" class="map-pin is-cluster ${selected ? 'is-selected' : ''}" style="left:${left.toFixed(2)}%;top:${top.toFixed(2)}%" data-action="toggle-map-cluster" data-cluster="${esc(key)}" aria-expanded="${open}" aria-label="${esc(label)}" data-tooltip="${pin.codes.length} countries · ${pin.count} configs"><span class="map-pin-dot" aria-hidden="true"></span></button>`;
  }).join('');

  const openPin = mapClusterOpen ? clusterMapPins(points).find(pin => pin.codes.length > 1 && pin.codes.join(',') === mapClusterOpen) : undefined;
  const clusterMenu = openPin ? `<div class="map-cluster-menu" role="menu" aria-label="Countries in this cluster" style="left:${Math.min(84, Math.max(16, ((openPin.x - MAP_VIEW_X) / MAP_VIEW_W) * 100)).toFixed(2)}%;top:${((openPin.y * MAP_Y_SCALE - MAP_VIEW_Y) / MAP_VIEW_H * 100).toFixed(2)}%">
    ${openPin.codes.map(code => {
      const item = byCode.get(code);
      return `<button type="button" class="map-cluster-item" role="menuitem" data-action="pick-country" data-country="${esc(code)}" aria-pressed="${code === selectedCode}">${flagImage(code)}<span class="map-cluster-name">${esc(countryName(code))}</span><span class="map-cluster-count">${item?.count ?? 0}</span></button>`;
    }).join('')}
  </div>` : '';

  const summary = inventory.length
    ? `${inventory.length} countries · ${inventory.reduce((sum, item) => sum + item.count, 0)} installed configs`
    : 'No installed exits yet';
  return `<section class="card nord-map-card" aria-label="World map">
    <div class="card-h"><h2>World map</h2><span class="nord-map-summary">${esc(summary)}</span></div>
    <div class="nord-map-wrap">
      <svg class="world-map" viewBox="${MAP_VIEW_X} ${MAP_VIEW_Y} ${MAP_VIEW_W} ${MAP_VIEW_H.toFixed(1)}" aria-hidden="true" focusable="false" preserveAspectRatio="xMidYMid meet">
        <g class="world-land" transform="scale(1 ${MAP_Y_SCALE})">${paths}</g>
      </svg>
      <div class="map-pins" role="group" aria-label="Installed exit locations">${pins}</div>
      ${clusterMenu}
    </div>
  </section>`;
}

/**
 * Default Home country selector: a single locations pane scoped to a WireGuard
 * provider, with a dominant current-country summary and an always-visible list.
 */
function homeCountryProviderId(): string {
  const selectable = snapshot.providers.filter(provider => provider.capabilities?.countrySelection);
  if (!selectable.length) return '';
  if (selectable.some(provider => provider.id === selectedServerProvider)) return selectedServerProvider;
  const activeProviderId = snapshot.profiles.find(profile => profile.id === snapshot.activeProfileId)?.providerId;
  const preferred = selectable.find(provider => provider.id === activeProviderId) ?? selectable[0];
  selectedServerProvider = preferred.id;
  return preferred.id;
}

function homeCountryExitLabel(): string | null {
  const providerId = homeCountryProviderId();
  const chosen = snapshot.providers.find(provider => provider.id === providerId);
  if (!chosen) return null;
  const pin = chosen.preferredCountry ?? '';
  if (pin) return countryName(pin);
  return null;
}

function homeCountrySelector(): string {
  const providerId = homeCountryProviderId();
  const selectable = snapshot.providers.filter(provider => provider.capabilities?.countrySelection);
  const chosen = selectable.find(provider => provider.id === providerId);
  if (!chosen) return '';
  const pin = chosen.preferredCountry ?? '';
  const activeCountry = chosen.serverCountries?.[chosen.server] ?? '';
  const shown = pin || activeCountry;
  const flag = shown ? flagImage(shown) : globeIcon();
  const name = shown ? countryName(shown) : 'Fastest';
  const summary = pin ? `Pinned to ${name}` : previewState === 'connected' ? `Active exit: ${name}` : 'Fastest · any installed country';
  const providerPicker = selectable.length > 1
    ? `<label class="country-provider-label" for="home-country-provider">Provider</label><select id="home-country-provider" class="country-provider-select" ${busy ? 'disabled' : ''}>${selectable.map(provider => `<option value="${esc(provider.id)}" ${provider.id === chosen.id ? 'selected' : ''}>${esc(provider.name)}</option>`).join('')}</select>`
    : `<span class="country-provider-static">${esc(chosen.name)}</span>`;
  return `<section class="country-panel" aria-label="Choose an exit country">
    <div class="country-current">
      <span class="country-current-flag" aria-hidden="true">${flag}</span>
      <div class="country-current-copy"><h2 class="country-current-name">${esc(name)}</h2><p class="country-current-sub">${summary} · ${pin ? esc(chosen.server || 'Unknown') : 'use any installed country'}</p></div>
    </div>
    <div class="country-pane-head"><h3 class="country-locations-title">Locations</h3>${providerPicker}</div>
    ${countryList(chosen, busy)}
  </section>`;
}

/** Desktop Home reports only values read from the engine configuration. */
function liveHomePage(): string {
  const [title, description] = statusTitle();
  const hasCurrentConfig = engineConfig !== null && !engineConfigUnavailable;
  const preset = hasCurrentConfig && typeof engineConfig?.preset === 'string'
    ? engineConfig.preset : 'Unknown';
  const routes = hasCurrentConfig && Array.isArray(engineConfig?.routes)
    ? engineConfig.routes : [];
  const routeProviders = [...new Set(routes.flatMap(route =>
    typeof route.provider === 'string' ? [route.provider] : []
  ))];
  const providerSummary = hasCurrentConfig
    ? routeProviders.length ? routeProviders.map(esc).join(', ') : 'No route providers'
    : 'Unknown';
  const domainCount = routes.reduce((total, route) =>
    total + (Array.isArray(route.domains) ? route.domains.filter(domain => typeof domain === 'string').length : 0), 0
  );
  const routeSummary = hasCurrentConfig
    ? `${routes.length} ${routes.length === 1 ? 'route' : 'routes'} · ${domainCount} ${domainCount === 1 ? 'domain' : 'domains'}`
    : 'Unknown';
  const reportedLatency = livePayload?.latency_ms;
  const latency = typeof reportedLatency === 'number' && Number.isFinite(reportedLatency)
    ? `${reportedLatency} ms` : 'Unknown';
  const routeRows = routes.map(route => {
    const routeId = typeof route.id === 'string' ? route.id : 'Route';
    const provider = typeof route.provider === 'string' ? route.provider : 'Unknown';
    const domains = Array.isArray(route.domains)
      ? route.domains.filter((domain): domain is string => typeof domain === 'string') : [];
    return `<li><strong>${esc(routeId)}</strong><span class="route-provider">${esc(provider)}</span><span class="route-domains">${esc(domains.length ? domains.join(', ') : 'No domains listed')}</span></li>`;
  }).join('');
  const configNote = hasCurrentConfig
    ? ''
    : `<p class="muted">${engineConfigUnavailable ? 'Could not read the current engine configuration. Preset and route values are unknown.' : 'Checking the current engine configuration. Preset and route values are unknown.'}</p>`;
  const action = previewState === 'connected' ? button('Disconnect', 'disconnect', 'quiet home-connect-btn') : previewState === 'disconnected' ? button('Connect', 'connect', 'primary home-connect-btn') : previewState === 'failed' || previewState === 'stale' ? button('Refresh status', 'refresh', 'primary home-connect-btn') : button('Reconnect', 'reconnect', 'primary home-connect-btn');
  return `<section class="page-section home-page" data-state="${previewState}">
    <div class="connection-hero home-hero-card">
      <div class="connection-emblem" aria-hidden="true">${homeShieldSvg}</div>
      <div class="hero-status-line"><span class="status-dot" aria-hidden="true"></span><h1 tabindex="-1">${title}</h1></div>
      <p class="lead">${description}</p>
      <div class="hero-mode-row"><p class="badge" id="live-vpn-mode" aria-label="Live VPN mode">${esc(modeLabel())}</p>${vpnModeControl()}</div>
      <div class="hero-actions">${action}</div>
      ${heroActionError()}
      ${dashboardStateReady && snapshot.profiles.length ? homeProfileControl('Profile') : ''}

      <p class="connection-status" aria-label="Live engine configuration"><span>Preset: <strong id="active-preset">${esc(preset)}</strong> · Providers: ${providerSummary} · Routes: ${esc(routeSummary)} · Latency: ${esc(latency)}</span><a class="text-link" href="#profiles">Manage routes <span aria-hidden="true">↗</span></a></p>
      <p class="connection-status" id="home-network-status"><span>Wi-Fi auto-switch: <strong>${networkState ? networkState.auto ? 'On' : 'Off' : 'Unknown'}</strong> · Network-loss protection: <strong>${networkState ? networkState.disconnect_on_loss !== false ? 'On' : 'Off' : 'Unknown'}</strong></span><a class="text-link" href="#connectivity">Network settings <span aria-hidden="true">↗</span></a></p>
      <details class="home-more-details">
        <summary class="home-more-trigger"><span class="more-label">View more</span><span class="less-label">View less</span><span class="select-chevron" aria-hidden="true"></span></summary>
        ${homeConnectionControls()}
        <details class="home-route-details"><summary>Current routing</summary>${configNote}<ul class="route-list" id="home-engine-routes">${routeRows || (hasCurrentConfig ? '<li class="muted">No routes configured.</li>' : '')}</ul></details>
      </details>
    </div>
    <div class="home-country-slot">${homeCountrySelector()}</div>
  </section>`;
}

function routeRuleFields(route: NonNullable<Profile['routeRules']>[number], index: number, existing = true): string {
  return `<fieldset class="route-rule" data-route-rule><legend>Routing rule ${index + 1}</legend><label>Route name<input name="route-id" required maxlength="48" ${existing ? 'readonly' : ''} value="${esc(route.id)}"></label><label>Connection<select name="route-provider">${snapshot.providers.some(provider => provider.id === route.providerId) ? providerOptions(route.providerId) : `<option selected value="${esc(route.providerId)}">${esc(route.providerId)} · Not configured</option>${providerOptions('')}`}</select></label><label>Domains · one per line<textarea name="route-domains" rows="3">${esc(route.domains.join('\n'))}</textarea></label><label><input type="checkbox" name="route-subdomains" ${route.autoSubdomains ? 'checked' : ''}> Include subdomains</label><p class="field-note">Subdomain coverage applies to these domains only. Cross-origin assets a site loads from other domains (CDN, API) are learned as exact dependency hosts by auto-detection and follow this route; they are never widened into a shared suffix.</p><label><input type="checkbox" name="route-enabled" ${route.enabled !== false ? 'checked' : ''}> Include domains in selective routing</label><label>When unavailable<select name="route-fallback"><option value="direct" ${route.fallback === 'direct' ? 'selected' : ''}>Use direct connection</option><option value="block" ${route.fallback === 'block' ? 'selected' : ''}>Block until healthy</option></select></label><button type="button" class="quiet" data-action="profile-route-remove">Remove routing rule</button></fieldset>`;
}

function providerServerPool(provider: Provider): string {
  const row = (server: string, restore = false) => `<tr><th scope="row">${esc(server)}</th><td>${restore ? 'Removed' : server === provider.server ? 'Current' : server === provider.preferredServer ? 'Preferred' : 'Available'}</td><td><button type="button" class="quiet" data-action="${restore ? 'restore-pool-server' : 'remove-pool-server'}" data-server="${esc(server)}" ${!restore && (server === provider.server || provider.servers.length <= 1) ? 'disabled' : ''}>${restore ? 'Restore' : 'Remove'}</button></td></tr>`;
  return `<section class="wide"><h3>Server pool</h3><p class="field-note">Remove unused servers from rotation. Removed configs can be restored below. Switch servers before removing the current one.</p><label>Search servers<input type="search" data-pool-search></label><div class="preset-route-scroll server-pool-scroll"><table class="preset-route-table"><caption>${provider.servers.length} servers · ${provider.name}</caption><thead><tr><th>Server</th><th>Status</th><th>Action</th></tr></thead><tbody data-pool-rows>${provider.servers.map(server => row(server)).join('')}${(provider.removedServers ?? []).map(server => row(server, true)).join('')}</tbody></table></div><p data-pool-empty hidden>No servers match your search.</p></section>`;
}

function profileForm(profile?: Profile): string {
  const value = profileDraft ?? profile ?? { name: '', description: '', providerId: snapshot.providers[0]?.id ?? '', fallbackProviderId: '', routeMode: 'selective' as RouteMode, domains: [] as string[], autoSubdomains: false, fallback: 'direct' as FallbackMode };
  if (value.routeRules || profile?.presetName) {
    const routes = value.routeRules ?? (profile?.presetRoutes ?? []).map(route => ({ ...route, autoSubdomains: false, fallback: 'direct' }));
    const rows = routes.map((route, index) => routeRuleFields(route, index)).join('');
    return `<form class="panel editor profile-editor" id="profile-form" data-route-rules><div class="panel-heading"><h2 id="profile-dialog-title">${esc(value.name || "Create profile")}</h2><button type="button" class="quiet" data-action="cancel-profile">← Back</button></div><label>Name<input id="profile-name" name="name" required maxlength="48" value="${esc(value.name)}"></label><label>Description<input name="description" maxlength="120" value="${esc(value.description)}"></label><label>Routing mode<select name="routeMode"><option value="selective" ${value.routeMode === 'selective' ? 'selected' : ''}>Route listed domains</option><option value="full" ${value.routeMode === 'full' ? 'selected' : ''}>Route all other traffic too</option><option value="direct" ${value.routeMode === 'direct' ? 'selected' : ''}>Direct connection</option></select></label><label>Default connection<select name="providerId">${snapshot.providers.some(provider => provider.id === value.providerId) ? providerOptions(value.providerId) : `<option selected value="${esc(value.providerId)}">${esc(value.providerId)} · Not configured</option>${providerOptions('')}`}</select></label><p class="field-note">Rules are evaluated in order. Existing advanced match options stay intact. Saving configures your next Connect.</p><div id="profile-route-rules">${rows}</div><button type="button" class="quiet" data-action="profile-route-add">Add routing rule</button><div class="form-actions"><button type="submit" class="primary">Save changes</button></div></form>`;
  }
  const selectedProviderId = pendingProviderId ?? value.providerId;
  const fallbackProvider = snapshot.providers.find(provider => provider.id === value.fallbackProviderId)?.id ?? '';
  return `<form class="panel editor profile-editor" id="profile-form"><div class="panel-heading"><div><span class="label">${profile ? 'Edit profile' : 'New profile'}</span><h2 id="profile-dialog-title">${profile ? esc(profile.name) : 'Create a profile'}</h2></div><button type="button" class="quiet" data-action="cancel-profile">← Back</button></div><div class="form-grid"><label>Name<input id="profile-name" name="name" required maxlength="48" value="${esc(value.name)}" placeholder="e.g. School access"></label><div class="field-with-action"><label>Connection<select name="providerId" ${value.routeMode === 'direct' ? '' : 'required'}>${providerOptions(selectedProviderId)}</select></label><button type="button" class="quiet" data-action="new-provider-from-profile">Add connection</button></div><label class="wide">Description<input name="description" maxlength="120" value="${esc(value.description)}" placeholder="What is this profile for?"></label><div class="wide form-subsection"><span class="label">Traffic routing</span><p class="muted">Choose where this profile sends traffic and what happens when its route fails.</p></div><label>Routing mode<select name="routeMode"><option value="selective" ${value.routeMode === 'selective' ? 'selected' : ''}>Selective routing</option><option value="direct" ${value.routeMode === 'direct' ? 'selected' : ''}>Direct connection</option><option value="full" ${value.routeMode === 'full' ? 'selected' : ''}>Full tunnel</option></select></label><label>Fallback<select name="fallback"><option value="direct" ${value.fallback === 'direct' ? 'selected' : ''}>Fall back to direct</option><option value="retry" ${value.fallback === 'retry' ? 'selected' : ''}>Retry another provider</option><option value="block" ${value.fallback === 'block' ? 'selected' : ''}>Block until healthy</option></select></label><label class="${value.fallback === 'retry' ? '' : 'wide'} fallback-provider-field" ${value.fallback === 'retry' ? '' : 'hidden'}>Fallback connection<select name="fallbackProviderId" ${value.fallback === 'retry' ? 'required' : ''}>${fallbackProviderOptions(fallbackProvider, selectedProviderId)}</select></label><label class="wide">Domains <span class="muted">one per line</span><textarea id="profile-domains" name="domains" rows="4" placeholder="example.com&#10;api.example.com">${esc(value.domains.join('\n'))}</textarea><span class="field-note">Enter the domains this profile should route. Turn on subdomain detection to include everything under each domain. Auto-detected cross-origin dependencies stay as exact hosts, separate from that suffix coverage.</span></label><label class="setting-row wide"><span><strong>Auto-detect subdomains</strong><small>Route subdomains under each domain in this profile automatically.</small></span><input type="checkbox" name="autoSubdomains" ${value.autoSubdomains ? 'checked' : ''}></label></div><button type="button" class="quiet" data-action="profile-enable-rules">Add more routing rules</button><div class="form-actions"><button type="submit" class="primary">${profile ? 'Save changes' : 'Create profile'}</button></div></form>`;
}

function profilesPage(): string {
  const cards = snapshot.profiles.map(profile => `<article class="profile-card ${profile.id === snapshot.activeProfileId ? 'selected' : ''}"><div class="panel-heading"><div><span class="label">${profile.id === snapshot.activeProfileId ? 'Active profile' : 'Profile'}</span><h2>${esc(profile.name)}</h2></div></div><p class="muted">${esc(profile.description || 'No description yet.')}</p><div class="profile-meta"><span>${profile.routeMode === 'full' ? 'Full tunnel' : profile.routeMode === 'direct' ? 'Direct' : `${profile.domains.length} routed sites`}</span><span>${profile.routeRules ? 'Subdomains set per rule' : profile.autoSubdomains ? 'Subdomains on' : 'Exact domains'}</span><span>${profile.routeRules ? 'Fallback set per rule' : fallbackLabel(profile.fallback)}${profile.fallback === 'retry' && profile.fallbackProviderId ? ` · ${esc(snapshot.providers.find(provider => provider.id === profile.fallbackProviderId)?.name ?? 'Backup')}` : ''}</span><span>${profile.routeMode === 'direct' ? 'Direct connection' : esc(profile.presetRoutes?.length ? [...new Set(profile.presetRoutes.map(route => route.providerId + (route.available ? '' : ' (not configured)')))].join(' + ') : snapshot.providers.find(provider => provider.id === profile.providerId)?.name ?? 'Connection unavailable')}</span></div><div class="card-actions">${profile.id === snapshot.activeProfileId ? '' : button('Use profile', 'select-profile', 'primary', `data-profile="${esc(profile.id)}"`)}${button('Edit', 'edit-profile', 'quiet', `data-profile="${esc(profile.id)}"`)}${profile.presetName ? '' : button('Duplicate', 'duplicate-profile', 'quiet', `data-profile="${esc(profile.id)}"`)}${profile.presetName ? '' : button('Export', 'export-profile', 'quiet', `data-profile="${esc(profile.id)}"`)}${button('Delete', 'delete-profile', 'quiet danger-text', `data-profile="${esc(profile.id)}"`)}</div></article>`).join('');
  const error = dashboardStateError ? `<p class="field-note" role="alert">Saved profile data could not be loaded: ${esc(dashboardStateError)}</p>` : '';
  const noProfiles = isTauri() && !snapshot.profiles.length ? `<p class="muted empty-state">${dashboardStateReady ? 'No profiles yet. Create one to save routing and fallback choices.' : 'Loading saved profiles…'}</p>` : '';
  const desktopNote = isTauri() ? '<p class="setting-note">Using a profile saves routing for your next explicit Connect. It never starts or reconnects the VPN by itself.</p>' : '';
  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Profiles</h1><p class="lead">Create a profile, add its connection, and keep routing and fallback choices together.</p></div><div class="section-actions">${button('Create profile', 'new-profile', 'primary')}${button('Import', 'import-profile', 'quiet')}</div></div>${error}${desktopNote}<div class="cards profile-cards">${cards || noProfiles}</div><article class="panel tip"><strong>Routing lives with the profile.</strong><span>Choose domains, subdomain detection, connection, and fallbacks here.</span></article></section>`;
}

function providerKindLabel(kind: ProviderKind): string { return kind === 'warp' ? 'Cloudflare WARP' : kind === 'proton' ? 'Proton VPN' : kind === 'wireguard' ? 'WireGuard' : kind === 'socks5' ? 'SOCKS5 proxy' : kind === 'tailscale' ? 'Tailscale exit node' : 'Custom VPN'; }
function tailscaleModeLabel(mode: TailscaleMode): string { return mode === 'pause-tailscale' ? 'Pause Tailscale while a VPN is active' : mode === 'prefer-tailscale' ? 'Prefer Tailscale when it is active' : 'Keep Tailscale running'; }
function providerForm(context: 'providers' | 'profile' = 'providers'): string {
  const fromProfile = context === 'profile';
  const provider = editingProviderId ? snapshot.providers.find(item => item.id === editingProviderId) : undefined;
  const desktop = isTauri();
  const kind = desktop ? provider?.connection?.kind === 'socks5' ? (provider.kind === 'warp' ? 'warp' : 'socks5') : 'wireguard' : provider?.kind ?? 'wireguard';
  const proxy = provider?.connection?.kind === 'socks5' ? provider.connection : undefined;
  const startup = provider?.startup ?? { mode: 'external' };
  const fileName = provider?.connection?.kind === 'wireguard' ? provider.connection.fileName : '';
  const providerKinds = desktop
    ? `<option value="wireguard" ${kind === 'wireguard' ? 'selected' : ''}>WireGuard</option><option value="warp" ${kind === 'warp' ? 'selected' : ''}>Cloudflare WARP (local proxy)</option><option value="socks5" ${kind === 'socks5' ? 'selected' : ''}>SOCKS5 proxy</option>`
    : [['wireguard', 'WireGuard'], ['proton', 'Proton VPN (WireGuard)'], ['warp', 'Cloudflare WARP'], ['tailscale', 'Tailscale exit node'], ['socks5', 'SOCKS5 proxy']].map(([value, label]) => `<option value="${value}" ${value === (kind === 'custom' ? 'wireguard' : kind) ? 'selected' : ''}>${label}</option>`).join('');
  const configControl = desktop
    ? `<button type="button" class="quiet" data-action="pick-wireguard-config">${selectedProviderPath ? 'Change selected config' : provider ? 'Add WireGuard config'  : 'Choose WireGuard config'}</button><span id="wireguard-file-label" class="field-note">${esc(selectedProviderPath?.split(/[\\/]/).pop() ?? (importingProviderServer ? 'Choose a new config to add.' : fileName) ?? 'Private config stays out of dashboard storage.')}</span>`
    : '<label class="config-import-label">Choose WireGuard configs<input name="wireguardConfig" type="file" accept=".conf,text/plain" multiple></label><p class="field-note">Select one or more .conf files. Each becomes a server in this provider.</p>';
  return `<form class="panel editor provider-editor" id="provider-form" data-provider-context="${context}"><div class="panel-heading"><div><span class="label">${provider ? importingProviderServer ? 'Add server' : 'Edit provider' : fromProfile ? 'New profile connection' : 'New provider'}</span><h2 id="provider-dialog-title">${provider ? importingProviderServer ? `Add server to ${esc(provider.name)}` : `Edit ${esc(provider.name)}` : fromProfile ? 'Add a connection to this profile' : 'Add a connection path'}</h2></div><button type="button" class="quiet" data-action="${fromProfile ? 'cancel-provider-profile' : 'cancel-provider'}">← Back</button></div><div class="form-grid"><label>Name<input id="provider-name" name="name" ${importingProviderServer && provider ? 'readonly' : ''} required maxlength="48" placeholder="e.g. Home WireGuard" value="${esc(provider?.name ?? '')}"></label><label>Type<select name="kind" data-provider-kind ${importingProviderServer && provider ? 'disabled' : ''}>${providerKinds}</select>${importingProviderServer && provider ? `<input type="hidden" name="kind" value="${kind}">` : ''}</label>${desktop ? '' : '<label class="wide endpoint-field" data-provider-endpoint>Server or endpoint<input name="server" maxlength="120" placeholder="e.g. us-ny-001.example.net"></label>'}<div class="wide provider-fields" data-provider-fields="config" ${kind === 'warp' || kind === 'socks5' ? 'hidden' : ''}><label>${desktop ? 'VPN configuration' : 'VPN configuration (.conf)'}</label>${configControl}${provider?.connection?.kind === 'wireguard' ? `<p class="field-note">${provider.servers.length} saved server${provider.servers.length === 1 ? '' : 's'} in this provider. Each config adds one server.</p>` : ''}<p class="field-note">Choose a WireGuard-compatible .conf file. Adding a config keeps existing servers and the current connection. Credentials stay in the private provider folder.</p></div>${desktop ? `<div class="wide provider-fields" data-provider-fields="socks5" ${kind === 'warp' || kind === 'socks5' ? '' : 'hidden'}><div class="form-grid"><label>Local SOCKS5 host<input name="socksHost" maxlength="253" value="${esc(proxy?.host ?? '127.0.0.1')}" aria-describedby="proxy-help"></label><label>Port<input name="socksPort" type="number" min="1" max="65535" value="${proxy?.port ?? 40000}" aria-describedby="proxy-help"></label></div><label>Startup<select name="startupMode" data-startup-mode><option value="external" ${startup.mode === 'external' ? 'selected' : ''}>Use an already running connection</option><option value="warp" ${startup.mode === 'warp' ? 'selected' : ''}>Start Cloudflare WARP automatically</option><option value="command" ${startup.mode === 'command' ? 'selected' : ''}>Run my startup command</option></select></label><label data-startup-command ${startup.mode === 'command' ? '' : 'hidden'}>Startup command<textarea name="startupCommand" rows="2" maxlength="4096" aria-describedby="startup-help" placeholder="program --config /path/to/config">${esc(startup.command ?? '')}</textarea><span id="startup-help" class="field-note">One program and its arguments, run as your user when this provider is needed. No shell operators or implicit administrator access. It must provide the local SOCKS5 endpoint above. OpenVPN alone provides a VPN tunnel, not a SOCKS5 listener.</span></label><p id="proxy-help" class="field-note">The proxy program must already be installed and configured. Proxy Router starts it when the selected routing needs this connection and waits for the SOCKS5 endpoint. Saving does not run the command. Automatic WARP requires the official client to be installed and registered.</p><details><summary>WARP setup commands</summary><p class="field-note">After registering the official WARP client, run these commands and use the same port above:</p><pre>warp-cli mode proxy
warp-cli proxy port 40000
warp-cli connect</pre><p class="field-note">To see an existing port, run <code>warp-cli settings</code>. A new Cloudflare WARP connection uses the provider ID <code>cloudflare</code> when available, matching school presets.</p></details></div>` : '<div class="wide provider-fields" data-provider-fields="tailscale" hidden><label>Tailscale exit node<input name="tailscaleExitNode" maxlength="255" placeholder="e.g. my-linux-box or 100.x.y.z"></label><p class="field-note">Use the machine name or Tailscale IP of the Linux box advertising the exit node. Tailscale must be running on both devices.</p></div><div class="wide provider-fields" data-provider-fields="socks5" hidden><div class="form-grid"><label>SOCKS5 host<input name="socksHost" maxlength="255" placeholder="127.0.0.1"></label><label>Port<input name="socksPort" type="number" min="1" max="65535" placeholder="10473"></label></div><p class="field-note">For Windscribe, enter the IP and port shown under Proxy Gateway while Windscribe is connected.</p></div>'}</div>${provider && (provider.connection?.kind === 'wireguard' || ['proton', 'wireguard', 'custom'].includes(provider.kind)) && !importingProviderServer ? providerServerPool(provider) : ''}<div class="form-actions"><button type="submit" class="primary">${provider ? importingProviderServer ? 'Add server' : 'Save connection' : fromProfile ? 'Add connection' : 'Add provider'}</button></div></form>`;
}
function syncProfileDialog(): void {
  const shouldOpen = page === 'Profiles' && editingProfileId !== undefined && !addingProviderFromProfile;
  if (!shouldOpen) {
    const wasOpen = profileDialog.open;
    if (profileDialog.open) profileDialog.close('sync');
    profileDialog.replaceChildren();
    profileDialog.dataset.context = '';
    if (wasOpen && profileReturnFocus) {
      const target = profileReturnFocus;
      profileReturnFocus = undefined;
      requestAnimationFrame(() => {
        const button = [...app.querySelectorAll<HTMLButtonElement>('[data-action]')].find(item =>
          target.action === 'new-profile' ? item.dataset.action === 'new-profile' : item.dataset.action === 'edit-profile' && item.dataset.profile === target.id,
        );
        button?.focus({ preventScroll: true });
      });
    }
    return;
  }
  const profile = editingProfileId === 'new' ? undefined : snapshot.profiles.find(item => item.id === editingProfileId);
  const context = editingProfileId === 'new' ? 'new' : `edit:${editingProfileId}`;
  if (!profileDialog.open || profileDialog.dataset.context !== context) {
    if (profileDialog.open) profileDialog.close('replace');
    profileDialog.dataset.context = context;
    profileDialog.returnValue = '';
    profileDialog.innerHTML = profileForm(profile);
    profileDialog.showModal();
    profileDialog.querySelector<HTMLInputElement>('#profile-name')?.focus({ preventScroll: true });
  }
}
function syncProviderDialog(): void {
  const shouldOpen = addingProvider || addingProviderFromProfile || editingProviderId !== undefined;
  if (!shouldOpen) {
    const returnFocusContext = providerReturnFocusContext;
    providerReturnFocusContext = undefined;
    if (providerDialog.open) providerDialog.close('sync');
    providerDialog.replaceChildren();
    providerDialog.dataset.context = '';
    if (returnFocusContext) {
      requestAnimationFrame(() => app.querySelector<HTMLElement>(`[data-action="${returnFocusContext === 'profile' ? 'new-provider-from-profile' : 'new-provider'}"]`)?.focus({ preventScroll: true }));
    }
    return;
  }
  const context = addingProviderFromProfile ? 'profile' : 'providers';
  if (!providerDialog.open || providerDialog.dataset.context !== context) {
    providerDialog.dataset.context = context;
    providerDialog.returnValue = '';
    providerDialog.innerHTML = providerForm(context);
    if (!isTauri() && editingProviderId) {
      const provider = snapshot.providers.find(item => item.id === editingProviderId);
      if (provider) {
        const kindSelect = providerDialog.querySelector<HTMLSelectElement>('[name="kind"]')!;
        kindSelect.value = provider.kind === 'custom' ? 'wireguard' : provider.kind;
        const fields: Record<string, string> = {server:provider.server};
        if (provider.connection?.kind === 'socks5') Object.assign(fields, {socksHost:provider.connection.host, socksPort:String(provider.connection.port)});
        if (provider.connection?.kind === 'tailscale') fields.tailscaleExitNode = provider.connection.exitNode;
        Object.entries(fields).forEach(([name, value]) => {
          const input = providerDialog.querySelector<HTMLInputElement>(`[name="${name}"]`);
          if (input) input.value = value;
        });
        kindSelect.dispatchEvent(new Event('change', {bubbles:true}));
      }
    }
    if (!providerDialog.open) providerDialog.showModal();
    providerDialog.querySelector<HTMLInputElement>('#provider-name')?.focus({ preventScroll: true });
  }
}
function providersPage(): string {
  if (isTauri()) return dashboardProvidersPage();
  const tailscale = snapshot.settings.tailscale;
  const cards = snapshot.providers.map(provider => `<article class="provider-card provider-managed"><div class="panel-heading"><div><span class="label">${providerKindLabel(provider.kind)}</span><h2>${esc(provider.name)}</h2></div><span class="health-pill ${provider.status}">${provider.status[0].toUpperCase() + provider.status.slice(1)}</span></div><div class="provider-meta"><span>Connection<strong>${esc(provider.server)}</strong></span><span>Latency<strong>${provider.latency ?? '—'} ms</strong></span></div><div class="provider-controls"><label class="sr-only" for="managed-${provider.id}">${esc(provider.name)} server</label><select id="managed-${provider.id}" data-server-provider="${provider.id}">${provider.servers.map(server => `<option ${server === provider.server ? 'selected' : ''}>${esc(server)}</option>`).join('')}</select>${provider.id === activeProfile().providerId ? '<span class="selected-note">Used by active profile</span>' : button('Use in active profile', 'choose-provider', 'quiet', `data-provider="${provider.id}"`)}</div><div class="card-actions">${provider.status === 'offline' ? button('Mark recovered', 'recover-provider', 'quiet', `data-provider="${provider.id}"`) : button('Simulate outage', 'outage-provider', 'quiet danger-text', `data-provider="${provider.id}"`)}</div></article>`).join('');
  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Providers</h1><p class="lead">Add WireGuard files, Tailscale exit nodes, or local SOCKS5 gateways here, then choose the connection from Profiles.</p></div><div class="section-actions">${button('Add provider', 'new-provider', 'primary')}</div></div><div class="cards provider-cards provider-management-cards">${cards}</div><article class="panel tailscale-panel"><div class="panel-heading"><div><span class="label">Network coordination</span><h2>Tailscale</h2></div><span class="badge">Profile option</span></div><p class="muted">Add a Tailscale exit node as a provider, then select it in any profile. The live Tailscale client remains responsible for advertising and accepting exit-node routes.</p><label for="tailscale-mode">When a VPN connects<select id="tailscale-mode" data-tailscale-mode><option value="pause-tailscale" ${tailscale.mode === 'pause-tailscale' ? 'selected' : ''}>Pause Tailscale while a VPN is active</option><option value="keep-running" ${tailscale.mode === 'keep-running' ? 'selected' : ''}>Keep Tailscale running</option><option value="prefer-tailscale" ${tailscale.mode === 'prefer-tailscale' ? 'selected' : ''}>Prefer Tailscale when it is active</option></select></label><p class="setting-note"><strong>Current policy:</strong> ${tailscaleModeLabel(tailscale.mode)}</p></article></section>`;
}

function dashboardProvidersPage(): string {
  const profile = snapshot.profiles.find(item => item.id === snapshot.activeProfileId);
  const cards = snapshot.providers.map(provider => `<article class="provider-card provider-managed dashboard-provider"><div class="panel-heading"><div><span class="label">${providerKindLabel(provider.kind)}</span><h2>${esc(provider.name)}</h2></div><span class="badge">Saved</span></div><div class="provider-meta"><span>Endpoint<strong>${esc(provider.server || 'WireGuard config')}</strong></span><span>${provider.connection?.kind === 'wireguard' ? 'Servers' : 'Credential'}<strong>${provider.connection?.kind === 'wireguard' ? provider.servers.length + ' saved' : 'Stored locally'}</strong></span></div><div class="card-actions">${button('Edit', 'edit-provider', 'quiet', `data-provider="${esc(provider.id)}"`)}${provider.connection?.kind === 'wireguard' ? button('Add WireGuard config', 'add-provider-server', 'quiet', `data-provider="${esc(provider.id)}"`) : ''}${button('Delete', 'delete-provider', 'quiet danger-text', `data-provider="${esc(provider.id)}"`)}${profile && provider.id === profile.providerId ? '<span class="selected-note">Used by active profile</span>' : profile ? button('Use in active profile', 'choose-provider', 'quiet', `data-provider="${esc(provider.id)}"`) : ''}</div></article>`).join('');
  const error = dashboardStateError ? `<p class="field-note" role="alert">Saved connections could not be loaded: ${esc(dashboardStateError)}</p>` : '';
  const empty = !snapshot.providers.length ? `<p class="muted empty-state">${dashboardStateReady ? 'No connections yet. Add a WireGuard configuration file to use it in a profile.' : 'Loading saved connections…'}</p>` : '';
  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Providers</h1><p class="lead">Add WireGuard or local proxy connections, then assign them to profiles.</p></div><div class="section-actions">${button('Add provider', 'new-provider', 'primary')}</div></div>${error}<p class="setting-note">Configuration files are copied into Proxy Router’s private provider folder. Adding or editing a connection never starts the VPN.</p><div class="cards provider-cards provider-management-cards">${cards || empty}</div></section>`;
}

function connectivityPage(): string {
  if (isTauri()) return liveConnectivityPage();
  const cards = snapshot.providers.map(provider => `<article class="provider-card ${provider.id === activeProfile().providerId ? 'selected' : ''}"><div class="panel-heading"><div><span class="label">${provider.kind.toUpperCase()}</span><h2>${esc(provider.name)}</h2></div><span class="health-pill ${provider.status}">${provider.status[0].toUpperCase() + provider.status.slice(1)}</span></div><p><strong>${provider.latency ?? '—'} ms</strong> · ${esc(provider.server)}</p><div class="provider-controls"><select aria-label="${esc(provider.name)} server" data-server-provider="${provider.id}">${provider.servers.map(server => `<option ${server === provider.server ? 'selected' : ''}>${esc(server)}</option>`).join('')}</select>${provider.id === activeProfile().providerId ? '<span class="selected-note">In use by active profile</span>' : button('Use provider', 'choose-provider', 'quiet', `data-provider="${provider.id}"`)}</div><div class="card-actions">${provider.status === 'offline' ? button('Mark recovered', 'recover-provider', 'quiet', `data-provider="${provider.id}"`) : button('Simulate outage', 'outage-provider', 'quiet danger-text', `data-provider="${provider.id}"`)}</div></article>`).join('');
  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Connectivity</h1><p class="lead">Pick a provider, check its endpoint, and recover quickly when a path goes unhealthy.</p></div><div class="section-actions">${button('Refresh health', 'refresh-health', 'primary')}${button('Reconnect', 'reconnect', 'quiet')}</div></div><div class="cards provider-cards">${cards}</div><article class="panel info-row"><span class="status-dot" aria-hidden="true"></span><div><strong>Automatic recovery is ${snapshot.settings.autoSwitch ? 'on' : 'off'}.</strong><p class="muted">The router can try another provider after ${snapshot.settings.switchAfterErrors} TLS errors.</p></div><a class="text-link" href="#settings">Tune recovery <span aria-hidden="true">↗</span></a></article></section>`;
}

/**
 * Desktop Connectivity: the real Wi-Fi network, its preset mapping, the engine's
 * routes and providers. Everything here comes from router.py, never the demo
 * fixture - the browser preview keeps the prototype markup.
 */
function liveConnectivityPage(): string {
  const net = networkState;
  const ssid = net?.ssid ?? null;
  const mapped = net?.mapped_preset ?? null;
  const auto = net?.auto ?? false;
  const last = (net?.last_applied ?? {}) as Record<string, unknown>;
  const choices = snapshot.profiles.map(p => ({value: `profile:${p.id}`, label: p.name}));
  for (const name of Object.values(net?.presets ?? {})) {
    if (!choices.some(p => p.value === name)) choices.push({value: name, label: name.startsWith('profile:') ? 'Unavailable saved profile' : name});
  }
  if (!choices.length) choices.push(...presetChoices.map(name => ({value: name, label: name})));
  const label = (name: string) => networkNamesVisible ? esc(name) : 'Hidden network';
  const mappedLabel = choices.find(choice => choice.value === mapped)?.label ?? mapped;
  const detected = !net ? 'Checking the network…' : ssid
    ? `Connected to <strong>${label(ssid)}</strong>${mapped ? ` — uses <strong>${esc(mappedLabel ?? mapped)}</strong>` : ' — keeps the current profile'}`
    : net?.connected ? 'Connected — Wi-Fi name is unavailable' : 'No Wi-Fi connection';
  const recent = (net?.recent ?? []).map((entry, index) => {
    const mapped = net?.presets[entry.ssid] ?? null;
    return `<li class="network-history-row"><div><strong>${label(entry.ssid)}</strong><small class="muted">${entry.ssid === ssid ? 'Connected now' : 'Previously connected'}</small></div>${networkProfilePicker(`recent-network-${index}`, `Profile for recent network ${index + 1}`, mapped, choices)}${button('Save', 'network-map', 'quiet', `data-network-index="${index}" data-network-ssid="${esc(entry.ssid)}"`)}</li>`;
  }).join('');

  const routes = Array.isArray(engineConfig?.routes) ? engineConfig!.routes! : [];
  const routeRows = routes.map(route => {
    const domains = Array.isArray(route.domains) ? (route.domains as string[]) : [];
    const shown = domains.slice(0, 4).join(', ');
    const more = domains.length > 4 ? ` +${domains.length - 4} more` : '';
    return `<li><strong>${esc(String(route.id ?? 'route'))}</strong> → ${esc(String(route.provider ?? 'direct'))}<span class="muted"> ${esc(shown)}${esc(more)}</span></li>`;
  }).join('') || '<li class="muted">No routes configured.</li>';

  const providers = Object.entries(engineConfig?.providers ?? {});
  const providerRows = providers.map(([name, spec]) => {
    const kind = spec.directory ? 'WireGuard' : spec.socks5 ? 'SOCKS5' : 'provider';
    const chain = Array.isArray(spec.fallback_providers) ? (spec.fallback_providers as string[]).join(' → ') : '—';
    return `<li><strong>${esc(name)}</strong> <span class="muted">${esc(kind)} · fallback ${esc(chain)}</span></li>`;
  }).join('') || '<li class="muted">No providers configured.</li>';

  const lanes = Array.isArray((livePayload ?? {}).degraded_lanes) ? ((livePayload ?? {}).degraded_lanes as string[]) : [];
  const laneNote = lanes.length
    ? `<p class="muted">Degraded lanes: ${esc(lanes.join('; '))}</p>`
    : '';

  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Connectivity</h1><p class="lead">The Wi-Fi network you are on, the preset it maps to, and the routes the engine is serving right now.</p></div><div class="section-actions">${button('Check network', 'network-check', 'primary')}${button('Reconnect', 'network-reconnect', 'quiet')}</div></div>
<article class="panel" id="network-panel"><div class="panel-heading"><div><span class="label">Network detection</span><h2>This Wi-Fi network</h2></div><span class="badge">${auto ? 'Auto-switch on' : 'Auto-switch off'}</span></div><p>${detected} ${button(networkNamesVisible ? 'Hide names' : 'Show names', 'network-reveal', 'quiet', `aria-pressed="${networkNamesVisible}"`)}</p>${networkIdentityNotice && !ssid ? `<p role="status" class="muted">${esc(networkIdentityNotice)}</p>` : ''}${laneNote}
${ssid ? `<div class="provider-controls"><span>Profile for this network</span>${networkProfilePicker('network-preset-select', 'Profile for this network', mapped, choices)}${button('Save mapping', 'network-map', 'primary', `data-network-ssid="${esc(ssid)}"`)}${mapped ? button('Remove mapping', 'network-remove-mapping', 'quiet', `data-network-ssid="${esc(ssid)}"`) : ''}</div>` : '<p class="muted">Show names to allow Wi-Fi access. You can map networks once their names are readable.</p>'}
<div class="card-actions">${auto ? button('Turn auto-switch off', 'network-auto', 'quiet', 'data-network-state="off"') : button('Turn auto-switch on', 'network-auto', 'quiet', 'data-network-state="on"')}</div>
<label class="setting-row"><span><strong>Disconnect when the network is lost</strong><small>Pause the router after two failed link checks; reconnect when the network returns. Manual disconnect stays off.</small></span><input type="checkbox" data-network-disconnect ${net?.disconnect_on_loss !== false ? 'checked' : ''}></label>
<p class="muted">Wi-Fi auto-switch chooses a mapped profile. Network-loss protection works independently.</p>
<h3>Last five connected networks</h3><ul class="route-list">${recent || '<li class="muted">Readable Wi-Fi names will appear here as you connect. No nearby networks are scanned.</li>'}</ul>
<p class="muted">Last applied: ${esc(String(last.preset ?? 'never'))}</p></article>
<div class="two-column"><article class="panel"><h2>Routes</h2><ul class="route-list" id="engine-routes">${routeRows}</ul></article><article class="panel"><h2>Providers</h2><ul class="route-list" id="engine-providers">${providerRows}</ul></article></div></section>`;
}

/** Profiles page in the desktop app: the engine's real configuration. */
function liveProfilesPage(): string {
  const active = engineConfig?.preset ?? null;
  const routes = Array.isArray(engineConfig?.routes) ? engineConfig!.routes! : [];
  const providers = Object.entries(engineConfig?.providers ?? {});
  const presetButtons = presetChoices.map(name => button(
    active === name ? `${name} ✓ active` : `Apply ${name}`, 'preset-apply',
    active === name ? 'quiet' : 'primary', `data-preset="${esc(name)}"`)).join('');
  const routeRows = routes.map(route => {
    const domains = Array.isArray(route.domains) ? (route.domains as string[]) : [];
    const id = String(route.id ?? '');
    return `<tr><td><strong>${esc(id)}</strong></td><td>${esc(String(route.provider ?? 'direct'))}</td><td class="muted">${esc(domains.join(', '))}</td><td>${button('Remove', 'route-remove', 'quiet danger-text', `data-route-id="${esc(id)}"`)}</td></tr>`;
  }).join('') || '<tr><td colspan="4" class="muted">No routes configured.</td></tr>';
  const providerRows = providers.map(([name, spec]) => {
    const chain = Array.isArray(spec.fallback_providers) ? (spec.fallback_providers as string[]).join(' → ') : '—';
    return `<li><strong>${esc(name)}</strong> <span class="muted">fallback ${esc(chain)}</span></li>`;
  }).join('') || '<li class="muted">No providers configured.</li>';
  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Profiles</h1><p class="lead">Your engine configuration: the active preset, its routes, and the providers behind them.</p></div><span class="badge">preset: ${esc(active ?? 'none')}</span></div>
<article class="panel"><div class="panel-heading"><div><span class="label">Presets</span><h2>Switch routing preset</h2></div></div><div class="card-actions">${presetButtons}</div></article>
<article class="panel"><h2>Routes</h2><table class="route-table"><thead><tr><th>Route</th><th>Provider</th><th>Domains</th><th></th></tr></thead><tbody id="engine-route-rows">${routeRows}</tbody></table>
<div class="provider-controls"><label for="route-domain">Add a domain</label><input id="route-domain" placeholder="example.com"><label for="route-provider">via</label><select id="route-provider">${Object.keys(engineConfig?.providers ?? {}).map(name => `<option value="${esc(name)}">${esc(name)}</option>`).join('')}</select>${button('Add route', 'route-add', 'primary')}</div></article>
<article class="panel"><h2>Providers</h2><ul class="route-list" id="engine-provider-list">${providerRows}</ul></article></section>`;
}

/** Destination-based TUN capture: choose which sites/services use the tunnel. */
function selectiveTunControl(): string {
  const vpn = (engineConfig?.vpn ?? {}) as Record<string, unknown>;
  const rulesets = (Array.isArray(vpn.rulesets) ? vpn.rulesets : []) as VpnRuleset[];
  const current = typeof vpn.selective === 'string' ? vpn.selective : '';
  const capture = typeof vpn.capture === 'string' && vpn.capture ? vpn.capture : '—';
  const enabled = liveMode() === 'TUN' && !busy;
  const options = rulesets.length
    ? rulesets.map(item => {
      const name = typeof item?.name === 'string' ? item.name : '';
      const usable = item?.usable === true;
      const suffix = usable ? '' : ' · provider unavailable';
      return `<option value="${esc(name)}" ${name === current ? 'selected' : ''} ${usable ? '' : 'disabled'}>${esc(name)}${suffix}</option>`;
    }).join('')
    : '<option value="" selected>No rulesets available</option>';
  const error = selectiveRulesetError
    ? `<p class="field-note" role="alert" id="selective-ruleset-error">${esc(selectiveRulesetError)}</p>` : '';
  const note = liveMode() === 'TUN'
    ? 'Sends only destinations in the chosen ruleset through the tunnel — destination-based, not per-app routing.'
    : 'Switch to TUN mode to choose destination rulesets.';
  return `<article class="panel" id="selective-tun-panel"><div class="panel-heading"><div><span class="label">TUN capture</span><h2>Selective TUN capture</h2></div></div>
<p class="muted">Capture: <strong>${esc(capture)}</strong> · Current ruleset: <strong>${esc(current || '—')}</strong></p>
<div class="vpn-mode-control selective-tun-control"><div class="selective-tun-row"><label for="selective-ruleset">Destination ruleset</label><select id="selective-ruleset" ${enabled ? '' : 'disabled'}>${options}</select><button type="button" class="primary" id="selective-apply" data-action="selective-apply" ${enabled ? '' : 'disabled'}>Apply</button></div><small>${esc(note)}</small>${error}</div></article>`;
}

/** Settings page in the desktop app: the engine's real values. */
function liveSettingsPage(): string {
  const vpn = (engineConfig?.vpn ?? {}) as Record<string, unknown>;
  const net = networkState;
  const mode = routingState?.mode ?? (engineConfig?.routing as Record<string, unknown> | undefined)?.mode ?? 'default';
  const modes = ['safe-list', 'vpn-list', 'default'].map(name => button(
    name === mode ? `${name} ✓` : name, 'routing-mode', name === mode ? 'quiet' : 'primary',
    `data-mode="${esc(name)}"`)).join('');
  const currentNetwork = !net ? 'Checking the network…' : net.ssid ? (networkNamesVisible ? net.ssid : 'Hidden network') : net.connected ? 'Connected — Wi-Fi name is unavailable' : 'No Wi-Fi connection';
  const row = (label: string, value: unknown) => `<li><strong>${esc(label)}</strong> <span class="muted">${esc(String(value ?? '—'))}</span></li>`;
  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Settings</h1><p class="lead">Values the engine is actually running with.</p></div><span class="badge">from router.json</span></div>
<article class="panel"><h2>Routing mode</h2><div class="card-actions">${modes}</div><p class="muted">Current mode: <strong>${esc(String(mode))}</strong></p></article>
<article class="panel"><h2>Engine</h2><ul class="route-list">${row('Live VPN mode', liveMode() === 'Unknown' ? '—' : modeLabel())}${row('Configured default mode', vpn.default_mode)}${row('Proxy port', engineConfig?.port)}${row('Preset', engineConfig?.preset)}${row('Capture', vpn.capture)}${row('MTU', vpn.mtu)}${row('DNS transport', vpn.dns_transport)}${row('Selective ruleset', vpn.selective)}${row('Ruleset provider', vpn.selective_provider)}</ul></article>
${selectiveTunControl()}
<article class="panel"><h2>Network detection</h2><ul class="route-list">${row('Auto-switch on Wi-Fi change', net?.auto === true ? 'on' : 'off')}${row('Mapped networks', Object.keys(net?.presets ?? {}).length)}${row('Current network', currentNetwork)}</ul><div class="card-actions">${net?.auto ? button('Turn auto-switch off', 'network-auto', 'quiet', 'data-network-state="off"') : button('Turn auto-switch on', 'network-auto', 'quiet', 'data-network-state="on"')}<a class="text-link" href="#connectivity">Map a network <span aria-hidden="true">↗</span></a></div></article>
<article class="panel"><h2>Rotation & keepalive</h2><ul class="route-list">${row('Rotate every (s)', (engineConfig?.rotation as Record<string, unknown> | undefined)?.interval_seconds)}${row('Rotation jitter (s)', (engineConfig?.rotation as Record<string, unknown> | undefined)?.jitter_seconds)}${row('Keepalive enabled', (engineConfig?.keepalive as Record<string, unknown> | undefined)?.enabled)}${row('Keepalive interval (s)', (engineConfig?.keepalive as Record<string, unknown> | undefined)?.interval)}</ul></article></section>`;
}

function toggle(name: string, label: string, checked: boolean, note: string): string { return `<label class="setting-row"><span><strong>${label}</strong><small>${note}</small></span><input type="checkbox" data-setting="${name}" ${checked ? 'checked' : ''}></label>`; }
function settingsPage(): string {
  if (isTauri()) return liveSettingsPage();
  return `<section class="page-section"><div class="section-heading"><div><h1 tabindex="-1">Settings</h1><p class="lead">Small defaults that make the local proxy feel like a normal VPN client.</p></div><span class="badge">Saved locally</span></div><div class="two-column"><article class="panel settings-panel"><h2>Window & connection</h2>${toggle('launchAtLogin', 'Launch at login', snapshot.settings.launchAtLogin, 'Start the tray helper when you sign in.')}${toggle('closeToTray', 'Close to tray', snapshot.settings.closeToTray, 'Closing the window hides it; the tray menu can reopen it.')}${toggle('disconnectOnNetworkLoss', 'Disconnect on Wi-Fi loss', snapshot.settings.disconnectOnNetworkLoss, 'Prevent stale routes while moving between networks.')}${toggle('autoSwitch', 'Auto-switch providers', snapshot.settings.autoSwitch, 'Try the healthiest provider after repeated TLS errors.')}</article><article class="panel settings-panel"><h2>Router details</h2><label>Proxy port<input type="number" min="1024" max="65535" data-setting-number="proxyPort" value="${snapshot.settings.proxyPort}"></label><label>Switch after TLS errors<select data-setting-select="switchAfterErrors"><option value="3" ${snapshot.settings.switchAfterErrors === 3 ? 'selected' : ''}>3 errors</option><option value="5" ${snapshot.settings.switchAfterErrors === 5 ? 'selected' : ''}>5 errors</option><option value="8" ${snapshot.settings.switchAfterErrors === 8 ? 'selected' : ''}>8 errors</option></select></label><label>Log detail<select data-setting-select="logLevel"><option value="normal" ${snapshot.settings.logLevel === 'normal' ? 'selected' : ''}>Normal</option><option value="verbose" ${snapshot.settings.logLevel === 'verbose' ? 'selected' : ''}>Verbose</option></select></label><div class="setting-link"><a class="text-link" href="#appearance">Customize appearance <span aria-hidden="true">↗</span></a></div></article></div></section>`;
}

function appearancePage(): string {
  const layoutPresets = (['compact', 'console', 'sidebar', 'vertical', 'horizontal'] as LayoutPreset[]).map(item => {
    const selected = snapshot.theme.layout === item;
    const name = item === 'compact' ? 'Compact' : item === 'console' ? 'Console' : item === 'sidebar' ? 'Sidebar' : item === 'vertical' ? 'Vertical' : 'Horizontal';
    const note = item === 'compact' ? 'Just the country selector and Connect button. Expand for the full app.' : item === 'console' ? 'Signal Console: instrument-style status, routes, and activity.' : item === 'sidebar' ? 'Persistent side navigation with a focused overview.' : item === 'vertical' ? 'Stacked controls for a narrow window.' : 'Side-by-side controls for a wide window.';
    return `<button type='button' class='layout-preset ${selected ? 'selected' : ''}' data-action='theme-layout' data-layout='${item}' aria-pressed='${selected}'><strong>${name}</strong><small>${note}</small></button>`;
  }).join('');
  const schemeOptions = (['system', 'light', 'dark'] as Scheme[]).map(item => `<option value='${item}' ${snapshot.theme.scheme === item ? 'selected' : ''}>${item[0].toUpperCase() + item.slice(1)}</option>`).join('');
  const accentOptions = accents.map(item => `<option value='${item.id}' ${snapshot.theme.accent === item.id ? 'selected' : ''}>${item.name}</option>`).join('');
  return `<section class='page-section'><div class='section-heading'><div><h1 tabindex='-1'>Appearance</h1><p class='lead'>Choose a layout preset, then tune colour, density, and motion.</p></div><span class='badge'>Live preview</span></div><article class='panel'><div class='panel-heading'><div><span class='label'>Layout preset</span><h2>Choose how content is arranged</h2></div></div><div class='layout-presets' role='group' aria-label='Layout preset'>${layoutPresets}</div></article><article class='panel'><div class='panel-heading'><div><span class='label'>Theme</span><h2>Colour and scheme</h2></div></div><div class='two-column appearance-fields'><label>Colour scheme<select data-theme-scheme>${schemeOptions}</select></label><label>Accent<select data-theme-accent>${accentOptions}</select></label></div></article><div class='two-column'><article class='panel compact-controls'><h2>Details</h2><label>Density<select data-theme-density><option value='compact' ${snapshot.theme.density === 'compact' ? 'selected' : ''}>Compact</option><option value='comfortable' ${snapshot.theme.density === 'comfortable' ? 'selected' : ''}>Comfortable</option></select></label><label>Contrast<select data-theme-contrast><option value='standard' ${snapshot.theme.contrast === 'standard' ? 'selected' : ''}>Standard</option><option value='high' ${snapshot.theme.contrast === 'high' ? 'selected' : ''}>High</option></select></label><label>Animation speed<select id='animation-speed' data-theme-speed><option value='fast' ${snapshot.theme.motionSpeed === 'fast' ? 'selected' : ''}>Fast</option><option value='normal' ${snapshot.theme.motionSpeed === 'normal' ? 'selected' : ''}>Normal</option><option value='slow' ${snapshot.theme.motionSpeed === 'slow' ? 'selected' : ''}>Slow</option></select></label><label class='setting-row'><span><strong>Reduce motion</strong><small>Respect a calmer interaction style.</small></span><input type='checkbox' data-theme-motion ${snapshot.theme.reducedMotion ? 'checked' : ''}></label></article><article class='panel preview-card'><span class='label'>Preview</span><div class='mini-window'><span class='mini-dot'></span><strong>${esc(activeProfile().name)}</strong><span class='mini-line'></span><button type='button' class='mini-button'>Connected</button></div><p class='muted'>The selected style applies immediately and persists across launches.</p></article></div></section>`;
}

function diagnosticsSettings(): string {
  const logs = snapshot.logs.slice(0, 8).map(log => `<li><span class="log-dot"></span><span>${esc(log)}</span><time>now</time></li>`).join('');
  return `<section class="page-section diagnostics-settings" aria-label="Diagnostics"><article class="panel"><div class="panel-heading"><div><span class="label">Diagnostics</span><h2>Recent dashboard events</h2></div><button type="button" class="quiet" data-action="export-logs">Export</button></div><ul class="logs">${logs}</ul></article>${isTauri() ? '' : `<article class="panel danger-zone"><div><h2>Reset local prototype</h2><p class="muted">Remove saved profiles, themes, and settings from this browser only.</p></div>${button('Reset demo data', 'reset-data', 'quiet danger-text')}</article>`}</section>`;
}

/** Wrap a legacy page with the console identity (heading + card surface) for the console layout. */
function consoleLegacyPage(label: string, markup: string): string {
  return `<div class="console-page"><div class="console-head"><h1 class="console-title" tabindex="-1">${esc(label)}</h1></div>${markup}</div>`;
}

function render(options?: { background?: boolean }): void {
  document.querySelector('#prototype-badge')!.textContent = isTauri() ? 'Live controller' : 'Local prototype';
  document.querySelector<HTMLButtonElement>('#preview')!.hidden = isTauri();
  app.dataset.state = previewState;
  app.dataset.page = page.toLowerCase();
  if (!isTauri() && lastTrayState !== previewState) { lastTrayState = previewState; setTrayStatus(previewState); }
  const consoleLayout = snapshot.theme.layout === 'console' || snapshot.theme.layout === 'compact';
  document.querySelector('#page-label')!.textContent = page;
  document.querySelector('#view-breadcrumb')!.textContent = page === 'Home' ? 'Overview' : 'Proxy Router';
  document.querySelector('#view-title')!.textContent = page;
  document.querySelector('#crumb-page')!.textContent = consoleLayout ? consoleNavLabel(page) : page === 'Home' ? 'Overview' : page;
  document.title = `${page} — Proxy router`;
  document.querySelector('#rail-status')!.textContent = busy ? 'Saving…' : previewState === 'failed' ? 'Controller unavailable' : `${previewState[0].toUpperCase()}${previewState.slice(1)}`;
  menu.setAttribute('aria-expanded', 'false');
  const expandBtn = document.querySelector<HTMLButtonElement>('#expand-app');
  if (expandBtn) {
    expandBtn.hidden = snapshot.theme.layout !== 'compact';
    if (!expandBtn.firstElementChild) expandBtn.innerHTML = expandIcon;
  }
  const collapseBtn = document.querySelector<HTMLButtonElement>('#collapse-app');
  if (collapseBtn) {
    collapseBtn.hidden = snapshot.theme.layout !== 'console';
    if (!collapseBtn.firstElementChild) collapseBtn.innerHTML = collapseIcon;
  }
  const nav = document.querySelector<HTMLElement>('#nav')!;
  nav.querySelectorAll<HTMLAnchorElement>('a').forEach(link => {
    const current = link.hash === `#${page.toLowerCase()}`;
    link.classList.toggle('current', current);
    if (current) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
    const label = link.querySelector<HTMLElement>('.nav-label');
    if (label) {
      const next = consoleLayout ? label.dataset.consoleLabel : label.dataset.label;
      if (next && label.textContent !== next) label.textContent = next;
    }
  });
  const headingFocused = document.activeElement === main.querySelector('h1');
  const focused = document.activeElement instanceof HTMLElement
    && main.contains(document.activeElement)
    && document.activeElement.matches('input, textarea, select, button, a, summary, [contenteditable="true"], [role="option"]');
  const draft = Array.from(main.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>('input, textarea, select'))
    .some(field => field instanceof HTMLSelectElement
      ? Array.from(field.options).some(option => option.selected !== option.defaultSelected)
      : field.value !== field.defaultValue || (field instanceof HTMLInputElement && field.checked !== field.defaultChecked));
  // Background polls update the rail but leave active controls and unsaved
  // drafts intact. Explicit navigation and actions can rebuild the page.
  const editing = options?.background && (focused || draft || main.querySelector('[data-network-draft="true"]') !== null
    || main.querySelector('[aria-expanded="true"][aria-haspopup="listbox"]') !== null);
  if (!editing) {
    const markup = page === 'Home'
      ? (consoleLayout ? consoleHomePage() : homePage())
      : page === 'Profiles' ? (consoleLayout ? consoleRoutesPage() : profilesPage())
        : page === 'Providers' ? (consoleLayout ? consoleLegacyPage('Providers', providersPage()) : providersPage())
          : page === 'Connectivity' ? (consoleLayout ? consoleLegacyPage('Network', connectivityPage()) : connectivityPage())
            : page === 'Settings' ? (consoleLayout ? consoleLegacyPage('Settings', settingsPage() + diagnosticsSettings()) : settingsPage() + diagnosticsSettings())
              : (consoleLayout ? consoleLegacyPage('Appearance', appearancePage()) : appearancePage());
    if (!options?.background || markup !== renderedPageMarkup) {
      const scrollTop = main.scrollTop;
      const scrollLeft = main.scrollLeft;
      const openDetails = Array.from(main.querySelectorAll('details')).map(item => item.open);
      const homeMoreOpen = main.querySelector<HTMLDetailsElement>('.home-more-details')?.open ?? false;
      const homeRoutesOpen = main.querySelector<HTMLDetailsElement>('.home-route-details')?.open ?? false;
      const countryListScroll = main.querySelector<HTMLElement>('.nord-country-list, .country-list')?.scrollTop ?? 0;
      const searchValue = main.querySelector<HTMLInputElement>('[data-country-search]')?.value ?? '';
      const activeInside = document.activeElement instanceof HTMLElement && main.contains(document.activeElement)
        ? document.activeElement : null;
      if (activeInside?.id) pickerFocusSelector = `#${CSS.escape(activeInside.id)}`;
      else if (activeInside?.dataset.action) {
        pickerFocusSelector = `[data-action="${CSS.escape(activeInside.dataset.action)}"]`
          + (activeInside.dataset.country !== undefined ? `[data-country="${CSS.escape(activeInside.dataset.country)}"]` : '');
      }
      const prevArcStroke = consoleLayout
        ? (main.querySelector('.power .arc') ? getComputedStyle(main.querySelector('.power .arc')!).stroke : null)
        : null;
      main.innerHTML = markup;
      renderedPageMarkup = markup;
      // Keep the country list scroll, search text, page scroll and picker
      // focus stable across re-renders so picking a location does not bounce.
      const nextList = main.querySelector<HTMLElement>('.nord-country-list, .country-list');
      if (nextList && countryListScroll) nextList.scrollTop = countryListScroll;
      const nextSearch = main.querySelector<HTMLInputElement>('[data-country-search]');
      if (nextSearch && searchValue) { nextSearch.value = searchValue; applyCountryFilter(nextSearch); }
      main.scrollTop = scrollTop;
      main.scrollLeft = scrollLeft;
      // render() replaces #main wholesale, so CSS transitions on the power ring
      // never interpolate. Replay the stroke change on the fresh node via WAAPI.
      if (prevArcStroke && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        const newArc = main.querySelector<SVGElement>('.power .arc');
        if (newArc) {
          const nextStroke = getComputedStyle(newArc).stroke;
          if (nextStroke !== prevArcStroke) newArc.animate([{ stroke: prevArcStroke }, { stroke: nextStroke }], { duration: 220, easing: 'ease' });
        }
      }
      const homeMore = main.querySelector<HTMLDetailsElement>('.home-more-details');
      if (homeMore) homeMore.open = homeMoreOpen;
      const homeRoutes = main.querySelector<HTMLDetailsElement>('.home-route-details');
      if (homeRoutes) homeRoutes.open = homeRoutesOpen;
      const focusTarget = pickerFocusSelector ? main.querySelector<HTMLElement>(pickerFocusSelector) : null;
      if (focusTarget && !focusTarget.matches(':disabled')) focusTarget.focus({ preventScroll: true });
      else if (headingFocused) main.querySelector<HTMLElement>('h1')?.focus({ preventScroll: true });
      if (options?.background) {
        main.querySelectorAll('details').forEach((item, index) => { item.open = openDetails[index] ?? false; });
      }
    }
  }
  syncProfileDialog();
  syncProviderDialog();
  polishDashboard({page, desktop:isTauri(), snapshot, config:engineConfig, configUnavailable:engineConfigUnavailable, status:livePayload});
  syncWebSelects(app);
  applyTheme();
  if (consoleLayout) hydrateConsoleLogos(main, isTauri());
}

function resetMainScroll(): void {
  main.scrollTo({ top: 0, left: 0, behavior: 'auto' });
}

/** The poller's reading is served without a controller call while younger
 *  than this; older than it, a tick falls back to a real fetch. */
const LIVE_STALE_MS = 20000;
const ENGINE_CONFIG_REFRESH_MS = 15000;

function applyLive(live: { state: string; status?: Record<string, unknown> | null }): void {
  previewState = (states as readonly string[]).includes(live.state)
    ? (live.state as PreviewState) : 'failed';
  livePayload = live.status ?? null;
}

/**
 * Refresh the hero/rail. `poll` is the 5s tick: it paints the Rust cache
 * immediately and only pays for a controller call once that cache goes stale,
 * so the poller - not the UI - owns the poll cadence.
 */
let backgroundRefreshRunning = false;
async function refreshStatus(options?: { silent?: boolean; poll?: boolean }): Promise<void> {
  if (options?.poll) {
    if (backgroundRefreshRunning || document.hidden) return;
    backgroundRefreshRunning = true;
  }
  try { await refreshStatusOnce(options); }
  finally { if (options?.poll) backgroundRefreshRunning = false; }
}

async function refreshStatusOnce(options?: { silent?: boolean; poll?: boolean }): Promise<void> {
  const generation = ++requestGeneration;
  const previousState = previewState;
  if (!options?.silent) { previewState = 'loading'; render({ background: options?.poll }); }
  try { if (!isTauri()) status = await getPreviewStatus(); if (generation !== requestGeneration) return; }
  catch { if (generation !== requestGeneration) return; if (!options?.silent) { previewState = 'failed'; } }
  // In the desktop app the hero and the tray follow the real controller, not
  // the build-time fixture; an unreadable controller is a real failure (#144).
  if (isTauri()) {
    if (options?.poll) {
      try {
        const cached = await getCachedLiveStatus();
        if (generation !== requestGeneration) return;
        if (cached.status) applyLive(cached);
        const age = typeof cached.age_ms === 'number' ? cached.age_ms : Number.POSITIVE_INFINITY;
        const fresh = age < LIVE_STALE_MS;
        if (fresh && Date.now() - engineConfigCheckedAt >= ENGINE_CONFIG_REFRESH_MS) {
          await refreshEngineConfig({ poll: true });
          if (generation !== requestGeneration) return;
        }
        render({ background: options?.poll });
        if (fresh) {
          if (previousState !== previewState) announce(copy[previewState][0]);
          return;
        }
      } catch { /* fall through to a real fetch */ }
    }
    try {
      // Actions refresh the snapshot in Rust before returning (run_router_action
      // and apply_preset), and a startup read has no cache to bypass. Forcing
      // here only repeats a 110-330ms CLI spawn the poller just paid for.
      const live = await getLiveStatus({ force: false });
      if (generation !== requestGeneration) return;
      applyLive(live);
    } catch {
      if (generation !== requestGeneration) return;
      previewState = 'failed';
    }
    if (!options?.poll) await refreshEngineData();
    else if (Date.now() - engineConfigCheckedAt >= ENGINE_CONFIG_REFRESH_MS) await refreshEngineConfig({ poll: true });
  }
  render({ background: options?.poll });
  if (!options?.poll || previousState !== previewState) announce(copy[previewState][0]);
}

let networkCheckedAt = 0;
const NETWORK_BACKGROUND_REFRESH_MS = 60000;

/** Poll the engine config periodically so outside preset changes stay visible. */
async function refreshEngineConfig(options?: { poll?: boolean; skipDashboardState?: boolean }): Promise<void> {
  engineConfigCheckedAt = Date.now();
  const needNetwork = !options?.poll
    || page === 'Home'
    || page === 'Connectivity'
    || page === 'Settings'
    || networkState === null
    || Date.now() - networkCheckedAt >= NETWORK_BACKGROUND_REFRESH_MS;
  await Promise.allSettled([
    getConfig()
      .then(cfg => { engineConfig = cfg; engineConfigUnavailable = false; })
      .catch(() => { engineConfigUnavailable = true; }),
    options?.skipDashboardState
      ? Promise.resolve()
      : getDashboardState()
        .then(next => { installDashboardState(next, false); })
        .catch(() => { /* Preserve the current profile inventory if discovery is unavailable. */ }),
    needNetwork
      ? getNetwork()
        .then(net => { networkState = net.presets; networkCheckedAt = Date.now(); })
        .catch(() => { /* Keep the last readable network state. */ })
      : Promise.resolve(),
  ]);
}

/** Refresh the engine's config + network detection after dashboard actions. */
async function refreshEngineData(options?: { skipDashboardState?: boolean }): Promise<void> {
  await Promise.allSettled([
    refreshEngineConfig(options),
    getRouting()
      .then(next => { routingState = next; })
      .catch(() => { /* keep the last good read */ }),
  ]);
}
function navigate(focus: boolean): void { pickerFocusSelector = ''; mapClusterOpen = ''; const name = location.hash.slice(1).toLowerCase(); if (name === 'routing') { history.replaceState(null, '', '#profiles'); page = 'Profiles'; } else if (name === 'about') { history.replaceState(null, '', '#settings'); page = 'Settings'; } else page = pages.find(item => item.toLowerCase() === name) ?? 'Home'; menu.setAttribute('aria-expanded', 'false'); render(); resetMainScroll(); if (focus) main.querySelector<HTMLElement>('h1')?.focus({ preventScroll: true }); if (page === 'Home' && (isTauri() || livePreview) && !exitMap) void refreshExitMap(); if ((page === 'Connectivity' || page === 'Settings') && isTauri() && Date.now() - networkCheckedAt >= ENGINE_CONFIG_REFRESH_MS) void getNetwork().then(net => { networkState = net.presets; networkCheckedAt = Date.now(); render({ background: true }); }).catch(() => {}); }
function formInput(form: HTMLFormElement, name: string): string { return (new FormData(form).get(name) as string | null ?? '').trim(); }
function readProfileDraft(form: HTMLFormElement): Omit<Profile, 'id' | 'updatedAt'> {
  if (form.hasAttribute('data-route-rules')) {
    const routeRules = [...form.querySelectorAll<HTMLElement>('[data-route-rule]')].map(row => ({
      id: row.querySelector<HTMLInputElement>('[name="route-id"]')!.value.trim(),
      providerId: row.querySelector<HTMLSelectElement>('[name="route-provider"]')!.value,
      domains: row.querySelector<HTMLTextAreaElement>('[name="route-domains"]')!.value.split('\n').map(value => value.trim()).filter(Boolean),
      autoSubdomains: row.querySelector<HTMLInputElement>('[name="route-subdomains"]')!.checked,
      fallback: row.querySelector<HTMLSelectElement>('[name="route-fallback"]')!.value,
      enabled: row.querySelector<HTMLInputElement>('[name="route-enabled"]')!.checked,
    }));
    return { name: formInput(form, 'name'), description: formInput(form, 'description'), providerId: formInput(form, 'providerId'), routeMode: formInput(form, 'routeMode') as RouteMode, domains: routeRules.flatMap(row => row.domains), autoSubdomains: false, fallback: 'direct', routeRules };
  }
  return { name: formInput(form, 'name'), description: formInput(form, 'description'), providerId: formInput(form, 'providerId'), fallbackProviderId: formInput(form, 'fallbackProviderId'), routeMode: formInput(form, 'routeMode') as RouteMode, domains: (formInput(form, 'domains') || '').split('\n'), autoSubdomains: form.querySelector<HTMLInputElement>('[name="autoSubdomains"]')?.checked ?? false, fallback: formInput(form, 'fallback') as FallbackMode };
}
function download(filename: string, content: string, type = 'application/json'): void { const link = document.createElement('a'); link.href = URL.createObjectURL(new Blob([content], { type })); link.download = filename; document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(link.href); }

function saveProfileToDashboard(profile: Omit<Profile, 'id' | 'updatedAt'> | Profile, profileId?: string): Promise<void> {
  const { name, description, providerId, fallbackProviderId, routeMode, domains, autoSubdomains, fallback, routeRules } = profile;
  return performDashboard(async () => {
    const previousIds = new Set(snapshot.profiles.map(item => item.id));
    const wasActive = profileId !== undefined && snapshot.activeProfileId === profileId;
    let next = await saveDashboardProfile({ name, description, providerId, fallbackProviderId, routeMode, domains, autoSubdomains, fallback, ...(routeRules ? { routeRules } : {}) }, profileId);
    const createdId = profileId === undefined ? next.profiles.find(item => !previousIds.has(item.id))?.id : undefined;
    const profileToApply = profileId === undefined ? createdId : wasActive ? profileId : undefined;
    if (profileToApply) {
      try { next = await applyDashboardProfile(profileToApply); }
      catch (error) {
        editingProfileId = undefined;
        pendingProviderId = undefined;
        profileDraft = undefined;
        installDashboardState(next);
        throw error;
      }
    }
    editingProfileId = undefined;
    pendingProviderId = undefined;
    profileDraft = undefined;
    return next;
  }, 'Profile saved for the next explicit Connect');
}

async function importProfile(raw: string): Promise<void> {
  const profile = parseProfileExport(raw);
  if (isTauri()) {
    installDashboardState(await saveDashboardProfile(profile));
    announce('Profile imported. Select it when you are ready.');
  } else sync(await controller.importProfile(raw));
}

function confirmAction(title: string, description: string, label = 'Delete'): Promise<boolean> {
  const opener = document.activeElement as HTMLElement | null;
  const dialog = document.createElement('dialog');
  dialog.setAttribute('aria-labelledby', 'confirm-action-title');
  dialog.setAttribute('aria-describedby', 'confirm-action-description');
  dialog.innerHTML = `<form method="dialog"><h2 id="confirm-action-title">${esc(title)}</h2><p id="confirm-action-description">${esc(description)}</p><div class="dialog-actions"><button value="cancel" autofocus>Cancel</button><button value="confirm" class="danger-text">${esc(label)}</button></div></form>`;
  app.append(dialog);
  return new Promise(resolve => {
    dialog.addEventListener('close', () => {
      const confirmed = dialog.returnValue === 'confirm'; dialog.remove();
      if (opener?.isConnected) {
        const menu = opener.closest('details');
        const target = menu && !menu.open ? menu.querySelector('summary') : opener;
        target?.focus();
      }
      resolve(confirmed);
    }, {once:true});
    dialog.showModal();
  });
}

async function deleteItem(kind: 'profile' | 'provider', id: string): Promise<void> {
  const item = (kind === 'profile' ? snapshot.profiles : snapshot.providers).find(item => item.id === id);
  if (!item || !await confirmAction(`Delete ${kind} “${item.name}”?`, 'This removes the saved configuration. This action cannot be undone.')) return;
  if (isTauri()) await performDashboard(() => kind === 'profile' ? deleteDashboardProfile(id) : deleteDashboardProvider(id), `${kind === 'profile' ? 'Profile' : 'Connection'} deleted`);
  else if (kind === 'profile') await perform(() => controller.deleteProfile(id));
  else announce('Deleting providers is available in the desktop app');
}

async function pickWireGuardConfig(): Promise<void> {
  if (!isTauri()) {
    app.querySelector<HTMLInputElement>('[name="wireguardConfig"]')?.click();
    return;
  }
  try {
    const selected = await openNativeFile({ multiple: false, directory: false, filters: [{ name: 'WireGuard configuration', extensions: ['conf'] }] });
    if (typeof selected !== 'string') return;
    selectedProviderPath = selected;
    const label = providerDialog.querySelector<HTMLElement>('#wireguard-file-label');
    if (label) label.textContent = selected.split(/[\\/]/).pop() ?? 'Configuration selected';
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not open the selected file');
  }
}

async function chooseDashboardProvider(providerId: string): Promise<void> {
  const profile = snapshot.profiles.find(item => item.id === snapshot.activeProfileId);
  if (!profile) { announce('Create a profile before assigning a connection'); return; }
  const { name, description, routeMode, domains, autoSubdomains, fallback, fallbackProviderId } = profile;
  await performDashboard(async () => {
    const saved = await saveDashboardProfile({ name, description, providerId, fallbackProviderId, routeMode, domains, autoSubdomains, fallback }, profile.id);
    try { return await applyDashboardProfile(profile.id); }
    catch (error) { installDashboardState(saved); throw error; }
  }, 'Connection saved for the next explicit Connect');
}

menu.addEventListener('click', () => menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true')));
document.querySelector('#preview')!.addEventListener('click', () => { scenario.value = previewState; previewDialog.showModal(); });
providerDialog.addEventListener('cancel', event => {
  if (!addingProvider && !addingProviderFromProfile && editingProviderId === undefined) return;
  event.preventDefault();
  addingProvider = false;
  addingProviderFromProfile = false;
  editingProviderId = undefined;
  selectedProviderPath = undefined;
  render();
});
providerDialog.addEventListener('close', () => {
  providerDialog.returnValue = '';
});
profileDialog.addEventListener('cancel', event => {
  if (editingProfileId === undefined) return;
  event.preventDefault();
  editingProfileId = undefined;
  pendingProviderId = undefined;
  profileDraft = undefined;
  addingProviderFromProfile = false;
  render();
});
profileDialog.addEventListener('close', () => {
  profileDialog.returnValue = '';
});
previewDialog.addEventListener('close', () => { if (previewDialog.returnValue === 'apply') { ++requestGeneration; previewState = scenario.value as PreviewState; page = 'Home'; history.replaceState(null, '', '#home'); render(); resetMainScroll(); announce(copy[previewState][0]); if (previewState === 'loading') window.setTimeout(() => { if (previewState === 'loading') { previewState = 'failed'; render(); announce(copy.failed[0]); } }, 3000); } previewDialog.returnValue = ''; document.querySelector<HTMLButtonElement>('#preview')?.focus({ preventScroll: true }); });
const importFeedback = document.createElement('p');
importFeedback.id = 'import-feedback'; importFeedback.setAttribute('role', 'alert'); importFeedback.className = 'field-note';
document.querySelector('#profile-json')!.setAttribute('aria-describedby', importFeedback.id);
document.querySelector('#profile-json')!.after(importFeedback);
document.querySelector('#import-form')!.addEventListener('submit', async event => {
  if ((event as SubmitEvent).submitter && ((event as SubmitEvent).submitter as HTMLButtonElement).value !== 'import') return;
  event.preventDefault();
  const submit = document.querySelector<HTMLButtonElement>('#import-form [value="import"]')!;
  if (submit.disabled) return;
  submit.disabled = true; importFeedback.textContent = '';
  const input = document.querySelector<HTMLTextAreaElement>('#profile-json')!;
  try { await importProfile(input.value); input.removeAttribute('aria-invalid'); importDialog.close(); }
  catch (error) { importFeedback.textContent = error instanceof Error ? error.message : 'Could not import profile. Try again.'; input.setAttribute('aria-invalid', 'true'); input.focus(); }
  finally { submit.disabled = false; }
});

app.addEventListener('click', event => {
  const element = event.target as HTMLElement;
  const trigger = profileMenuTriggerFor(element);
  if (trigger) { const isOpen = trigger.getAttribute('aria-expanded') === 'true'; closeProfileMenus(trigger); profileMenu(trigger, !isOpen); return; }
  const option = element.closest<HTMLElement>('[data-profile-option]');
  if (option) {
    chooseProfileOption(option);
    return;
  }
  closeProfileMenus();
  if (mapClusterOpen && !element.closest('.map-cluster-menu, [data-action="toggle-map-cluster"]')) {
    mapClusterOpen = '';
    if (!element.closest('[data-action]')) { render(); return; }
  }
  const mapCountry = element.closest<Element>('[data-map-country]');
  if (mapCountry && !element.closest('[data-action]')) {
    const code = mapCountry.getAttribute('data-map-country') ?? '';
    const selectable = snapshot.providers.filter(provider => provider.capabilities?.countrySelection);
    const hasExits = selectable.some(provider => Object.values(provider.serverCountries ?? {}).includes(code));
    if (code && hasExits) {
      if (selectable.length && !selectable.some(provider => provider.id === selectedServerProvider)) selectedServerProvider = selectable[0].id;
      void chooseCountry(code);
      return;
    }
  }
  const target = element.closest<HTMLElement>('[data-action]'); if (!target) return;
  const action = target.dataset.action; const profileId = target.dataset.profile;
  if (action === 'connect' || action === 'disconnect' || action === 'reconnect' || action === 'vpn-on' || action === 'vpn-off') {
    // #241: ignore a second click while a verb is in flight.
    if (busy || engineActionLabel) return;
    // Desktop: change the real engine, then re-read it so the hero shows the
    // truth. Browser preview keeps the local demo controller.
    void (async () => {
      if (isTauri()) {
        busy = true;
        engineActionLabel = action === 'connect' ? 'Connecting…'
          : action === 'disconnect' ? 'Disconnecting…'
          : action === 'reconnect' ? 'Reconnecting…'
          : action === 'vpn-on' ? 'Enabling TUN…' : 'Switching to Proxy…';
        engineActionError = '';
        try {
          render();
          try { await applyEngineAction(action); }
          catch (error) {
            // Tauri rejects with the raw Err value (often a plain string),
            // not an Error instance — preserve the controller's real reason.
            engineActionError = typeof error === 'string' && error ? error
              : error instanceof Error ? error.message : String(error ?? 'Engine action failed');
            announce(engineActionError);
          }
          try { await refreshStatus({ silent: true }); }
          catch { /* keep the persistent error line below */ }
        } finally {
          // Never leave busy set: a throw in render()/announce() would
          // otherwise disable every control and block the poll forever.
          busy = false;
          engineActionLabel = '';
          render();
        }
        return;
      }
      await perform(() => action === 'connect' ? controller.connect() : action === 'disconnect' ? controller.disconnect() : controller.reconnect());
    })().catch(error => { busy = false; engineActionLabel = ''; render(); announce(String(error)); });
  }
  else if (action === 'expand-app' || action === 'collapse-app') {
    const next = action === 'expand-app' ? 'console' : 'compact';
    menu.setAttribute('aria-expanded', 'false');
    void perform(() => controller.updateTheme({ layout: next }));
    announce(next === 'console' ? 'Full app opened' : 'Compact view restored');
  }
  else if (action === 'toggle-map-cluster') {
    const key = target.dataset.cluster ?? '';
    mapClusterOpen = mapClusterOpen === key ? '' : key;
    render();
  }
  else if (action === 'pick-country') {
    mapClusterOpen = '';
    const selectable = snapshot.providers.filter(provider => provider.capabilities?.countrySelection);
    if (selectable.length && !selectable.some(provider => provider.id === selectedServerProvider)) {
      selectedServerProvider = selectable[0].id;
    }
    void chooseCountry(target.dataset.country ?? '');
  }
  else if (action === 'refresh') void refreshStatus();
  else if (action === 'refresh-countries') {
    if (busy) return;
    busy = true;
    render();
    void (async () => {
      try {
        if (isTauri() || livePreview) {
          await resolveExitCountries();
          const refreshed = await getDashboardState();
          installDashboardState(refreshed, false);
          if (!refreshed.exitMap) {
            exitMap = await getExitMap();
            exitMapError = null;
          }
        }
        announce('Countries refreshed');
      } catch (error) {
        announce(error instanceof Error ? error.message : 'Could not refresh countries');
      } finally {
        busy = false;
        render();
      }
    })();
  }
  else if (action === 'new-profile') { profileReturnFocus = { action: 'new-profile' }; editingProfileId = 'new'; pendingProviderId = undefined; profileDraft = undefined; addingProviderFromProfile = false; render(); }
  else if (action === 'cancel-profile') { editingProfileId = undefined; pendingProviderId = undefined; profileDraft = undefined; addingProviderFromProfile = false; render(); }
  else if (action === 'new-provider') { providerReturnFocusContext = 'providers'; editingProviderId = undefined; selectedProviderPath = undefined; addingProvider = true; render(); }
  else if (action === 'cancel-provider') { addingProvider = false; editingProviderId = undefined; selectedProviderPath = undefined; render(); }
  else if (action === 'new-provider-from-profile') { providerReturnFocusContext = 'profile'; editingProviderId = undefined; selectedProviderPath = undefined; const form = app.querySelector<HTMLFormElement>('#profile-form'); if (form) profileDraft = readProfileDraft(form); addingProviderFromProfile = true; render(); }
  else if (action === 'cancel-provider-profile') { addingProviderFromProfile = false; editingProviderId = undefined; selectedProviderPath = undefined; render(); }
  else if (action === 'edit-profile' && profileId) { profileReturnFocus = { action: 'edit-profile', id: profileId }; editingProfileId = profileId; render(); }
  else if (action === 'select-profile' && profileId) void selectProfile(profileId);
  else if (action === 'duplicate-profile' && profileId) {
    if (isTauri()) { const source = snapshot.profiles.find(item => item.id === profileId); if (source) void saveProfileToDashboard({ ...source, name: `${source.name} copy` }, undefined); }
    else void perform(() => controller.duplicateProfile(profileId));
  }
  else if (action === 'delete-profile' && profileId) {
    void deleteItem('profile', profileId);
  }
  else if (action === 'export-profile' && profileId) {
    const profile = snapshot.profiles.find(item => item.id === profileId);
    if (profile) { download(`${profileId}.proxy-router.json`, JSON.stringify({ proxyRouterProfile: 1, profile }, null, 2)); announce('Profile export ready'); }
  }
  else if (action === 'import-profile') { importFeedback.textContent = ''; document.querySelector('#profile-json')!.removeAttribute('aria-invalid'); importDialog.showModal(); }
  else if ((action === 'edit-provider' || action === 'add-provider-server') && target.dataset.provider) { providerReturnFocusContext = 'providers'; editingProviderId = target.dataset.provider; selectedProviderPath = undefined; importingProviderServer = action === 'add-provider-server'; render(); }
  else if (action === 'delete-provider' && target.dataset.provider) {
    void deleteItem('provider', target.dataset.provider);
  }
  else if ((action === 'remove-pool-server' || action === 'restore-pool-server') && editingProviderId && target.dataset.server) {
    const providerId = editingProviderId;
    const name = providerDialog.querySelector<HTMLInputElement>('[name="name"]')?.value;
    const restore = action === 'restore-pool-server';
    const update = isTauri()
      ? performDashboard(() => manageDashboardServer(providerId, target.dataset.server!, restore), restore ? 'Server restored' : 'Server removed from pool')
      : perform(() => controller.manageProviderServer(providerId, target.dataset.server!, restore));
    void update.then(() => {
      if (editingProviderId !== providerId) return;
      providerDialog.innerHTML = providerForm();
      if (name) providerDialog.querySelector<HTMLInputElement>('[name="name"]')!.value = name;
      providerDialog.querySelector<HTMLInputElement>('[data-pool-search]')?.focus();
    });
  }
  else if (action === 'profile-enable-rules') {
    const form = profileDialog.querySelector<HTMLFormElement>('#profile-form')!;
    profileDraft = readProfileDraft(form);
    profileDraft.routeRules = [{ id: 'route-1', providerId: profileDraft.providerId, domains: profileDraft.domains, autoSubdomains: profileDraft.autoSubdomains, fallback: profileDraft.fallback === 'block' ? 'block' : 'direct' }];
    profileDialog.innerHTML = profileForm(snapshot.profiles.find(profile => profile.id === editingProfileId));
  }
  else if (action === 'profile-route-add') {
    const form = profileDialog.querySelector<HTMLFormElement>('#profile-form')!;
    form.querySelector('#profile-route-rules')!.insertAdjacentHTML('beforeend', routeRuleFields({ id: 'route-' + Date.now().toString(36), providerId: snapshot.providers[0]?.id ?? '', domains: [], autoSubdomains: true, fallback: 'direct' }, form.querySelectorAll('[data-route-rule]').length, false));
    form.querySelectorAll<HTMLInputElement>('[name="route-id"]').item(form.querySelectorAll('[data-route-rule]').length - 1)?.focus();
  }
  else if (action === 'profile-route-remove') target.closest('[data-route-rule]')?.remove();
  else if (action === 'pick-wireguard-config') void pickWireGuardConfig();
  else if (action === 'choose-provider' && target.dataset.provider) {
    if (isTauri()) void chooseDashboardProvider(target.dataset.provider);
    else void perform(() => controller.setProvider(target.dataset.provider!));
  }
  else if (action === 'refresh-health') void perform(() => controller.refreshHealth());
  else if (action === 'network-check' || action === 'network-reconnect' || action === 'network-disconnect') void networkAction(action);
  else if (action === 'network-auto') void networkAuto(target.dataset.networkState === 'on');
  else if (action === 'network-map') void networkMap(target.dataset.networkSsid, target.dataset.networkIndex);
  else if (action === 'network-reveal') void toggleNetworkNames();
  else if (action === 'preset-apply' && target.dataset.preset) void applyPresetAction(target.dataset.preset);
  else if (action === 'routing-mode' && target.dataset.mode) void routingModeAction(target.dataset.mode);
  else if (action === 'selective-apply') void selectRulesetAction();
  else if (action === 'route-add') void routeAddAction();
  else if (action === 'route-remove' && target.dataset.routeId) void routeRemoveAction(target.dataset.routeId);
  else if (action === 'console-domain-remove' && target.dataset.domain) void perform(() => controller.removeDomain(target.dataset.domain!));
  else if (action === 'console-route-remove' && target.dataset.routeId) void routeRemoveAction(target.dataset.routeId!);
  else if (action === 'network-remove-mapping') void networkRemoveMapping(target.dataset.networkSsid);
  else if (action === 'theme-layout' && target.dataset.layout) void perform(() => controller.updateTheme({ layout: target.dataset.layout as LayoutPreset }));
  else if (action === 'theme-scheme' && target.dataset.scheme) void perform(() => controller.updateTheme({ scheme: target.dataset.scheme as Scheme }));
  else if (action === 'theme-accent' && target.dataset.accent) void perform(() => controller.updateTheme({ accent: target.dataset.accent as Accent }));
  else if (action === 'export-logs') { download('proxy-router-logs.json', JSON.stringify({ exportedAt: new Date().toISOString(), logs: snapshot.logs }, null, 2)); announce('Log export ready'); }
  else if (action === 'reset-data' && !isTauri()) void confirmAction('Reset local prototype?', 'This removes profiles and settings saved in this browser. This action cannot be undone.', 'Reset').then(confirmed => { if (confirmed) { snapshot = controller.reset(); previewState = snapshot.connection; render(); announce('Demo data reset'); } });
});
app.addEventListener('keydown', event => {
  const element = event.target as HTMLElement;
  const trigger = profileMenuTriggerFor(element) ?? element.closest<HTMLElement>('[data-profile-picker]')?.querySelector<HTMLElement>('[data-profile-trigger]');
  if (!trigger) return;
  const menuId = trigger.getAttribute('aria-controls');
  const menu = menuId ? document.getElementById(menuId) : null;
  const isOpen = trigger.getAttribute('aria-expanded') === 'true';
  if (element.matches('[data-profile-option]') && (event.key === 'Enter' || event.key === ' ')) {
    event.preventDefault();
    chooseProfileOption(element);
  } else if (event.key === 'Tab') {
    profileMenu(trigger, false);
  } else if (event.key === 'Escape') {
    event.preventDefault(); profileMenu(trigger, false); trigger.focus();
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    if (!isOpen) profileMenu(trigger, true, true); else moveProfileOption(trigger, event.key === 'ArrowDown' ? 1 : -1);
  } else if (isOpen && (event.key === 'Home' || event.key === 'End') && menu) {
    event.preventDefault();
    const option = event.key === 'Home' ? menu.firstElementChild : menu.lastElementChild;
    (option as HTMLElement | null)?.focus();
  }
});

// Signal Console throughput: reveal the value at the hovered/focused sample
// point. Delegated on #app because render() rebuilds main.innerHTML. All values
// are read from the chart's fixed sample data — no polling or network.
function sparkPoint(spark: SVGElement): string[] {
  return (spark.getAttribute('data-points') ?? '').split(',').filter(Boolean);
}
function showSparkTip(spark: SVGElement, index: number, ratio?: number): void {
  const wrap = spark.closest<HTMLElement>('.spark-wrap');
  const tip = wrap?.querySelector<HTMLElement>('.spark-tip');
  const value = tip?.querySelector<HTMLElement>('.spark-tip-value');
  const time = tip?.querySelector<HTMLElement>('.spark-tip-time');
  const points = sparkPoint(spark);
  const times = (spark.getAttribute('data-times') ?? '').split(',').filter(Boolean);
  if (!tip || !value || !points.length) return;
  const clamped = Math.max(0, Math.min(points.length - 1, index));
  spark.setAttribute('data-spark-index', String(clamped));
  // Unhide first: the tip is the aria-live region, and changes inside a
  // [hidden] subtree are never announced.
  tip.hidden = false;
  value.textContent = `${points[clamped]} Mb/s`;
  if (time && times[clamped]) time.textContent = `${times[clamped]} · sample`;
  // Follow the hovered point in viewport coordinates, then convert to the
  // wrap-relative offset the absolutely-positioned tip uses. A stable width
  // (set in CSS) keeps the measurement and the caret in agreement.
  const sparkRect = spark.getBoundingClientRect();
  const wrapRect = wrap?.getBoundingClientRect();
  const x = ratio ?? clamped / Math.max(1, points.length - 1);
  const pointerX = (wrapRect?.left ?? sparkRect.left) + x * sparkRect.width;
  const tipW = tip.offsetWidth;
  const center = Math.max(tipW / 2 + 6, Math.min(window.innerWidth - tipW / 2 - 6, pointerX));
  const left = center - (wrapRect?.left ?? 0);
  tip.style.left = `${left}px`;
  const caret = Math.max(12, Math.min(tipW - 12, pointerX - (center - tipW / 2)));
  tip.style.setProperty('--caret-x', `${caret}px`);
}
app.addEventListener('pointermove', event => {
  const spark = (event.target as Element).closest?.('svg.spark');
  if (!(spark instanceof SVGElement)) return;
  const rect = spark.getBoundingClientRect();
  const points = sparkPoint(spark);
  const ratio = rect.width ? (event.clientX - rect.left) / rect.width : 0;
  showSparkTip(spark, Math.round(Math.max(0, Math.min(1, ratio)) * (points.length - 1)), ratio);
});
app.addEventListener('pointerout', event => {
  const spark = (event.target as Element).closest?.('svg.spark');
  if (!(spark instanceof SVGElement)) return;
  const tip = spark.closest<HTMLElement>('.spark-wrap')?.querySelector<HTMLElement>('.spark-tip');
  if (tip) tip.hidden = true;
});
app.addEventListener('focusin', event => {
  const spark = event.target as SVGElement;
  if (spark instanceof SVGElement && spark.matches?.('svg.spark')) showSparkTip(spark, sparkPoint(spark).length - 1);
});
app.addEventListener('focusout', event => {
  const spark = event.target as SVGElement;
  if (spark instanceof SVGElement && spark.matches?.('svg.spark')) {
    const tip = spark.closest<HTMLElement>('.spark-wrap')?.querySelector<HTMLElement>('.spark-tip');
    if (tip) tip.hidden = true;
  }
});
app.addEventListener('keydown', event => {
  const spark = event.target as SVGElement;
  if (!(spark instanceof SVGElement) || !spark.matches?.('svg.spark')) return;
  const points = sparkPoint(spark);
  const tip = spark.closest<HTMLElement>('.spark-wrap')?.querySelector<HTMLElement>('.spark-tip');
  if (!tip) return;
  const storedIndex = Number(spark.getAttribute('data-spark-index'));
  const index = Number.isFinite(storedIndex) ? storedIndex : points.length - 1;
  if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
    event.preventDefault();
    showSparkTip(spark, (index < 0 ? points.length - 1 : index) + (event.key === 'ArrowRight' ? 1 : -1));
  } else if (event.key === 'Escape') {
    event.preventDefault();
    tip.hidden = true;
  }
});
document.addEventListener('click', event => {
  if (!(event.target instanceof Node) || !app.contains(event.target)) closeProfileMenus();
});
app.addEventListener('change', event => {
  const target = event.target as HTMLInputElement | HTMLSelectElement; if (target.dataset.bind === 'active-profile') void perform(() => controller.selectProfile(target.value));
  else if (target.dataset.bind === 'fallback') void perform(() => controller.setFallback(target.value as FallbackMode));
  else if (target.name === 'routeMode') {
    const connection = profileDialog.querySelector<HTMLSelectElement>('[name="providerId"]');
    if (connection) connection.required = target.value !== 'direct';
  }
  else if (target.name === 'fallback') {
    const field = profileDialog.querySelector<HTMLElement>('.fallback-provider-field');
    if (field) field.hidden = target.value !== 'retry';
    const backup = profileDialog.querySelector<HTMLSelectElement>('[name="fallbackProviderId"]');
    if (backup) backup.required = target.value === 'retry';
  }
  else if (target.name === 'providerId') {
    const form = target.closest<HTMLFormElement>('#profile-form');
    const backup = form?.querySelector<HTMLSelectElement>('[name="fallbackProviderId"]');
    if (backup) {
      const current = backup.value;
      const available = snapshot.providers.filter(provider => provider.id !== target.value);
      const selected = available.some(provider => provider.id === current) ? current : available[0]?.id ?? '';
      backup.innerHTML = fallbackProviderOptions(selected, target.value);
      backup.required = form?.querySelector<HTMLSelectElement>('[name="fallback"]')?.value === 'retry';
    }
  }
  else if (target.hasAttribute('data-startup-mode')) {
    const command = providerDialog.querySelector<HTMLElement>('[data-startup-command]');
    if (command) command.hidden = target.value !== 'command';
  }
  else if (target.hasAttribute('data-provider-kind')) {
    const kind = target.value;
    const endpoint = app.querySelector<HTMLElement>('[data-provider-endpoint]');
    const wireguard = app.querySelector<HTMLElement>('[data-provider-fields="config"]');
    const tailscale = app.querySelector<HTMLElement>('[data-provider-fields="tailscale"]');
    const socks5 = app.querySelector<HTMLElement>('[data-provider-fields="socks5"]');
    if (endpoint) endpoint.hidden = kind === 'wireguard' || kind === 'proton' || kind === 'socks5' || kind === 'tailscale';
    if (wireguard) wireguard.hidden = kind !== 'wireguard' && kind !== 'custom' && kind !== 'proton';
    if (tailscale) tailscale.hidden = kind !== 'tailscale';
    if (socks5) socks5.hidden = kind !== 'socks5' && kind !== 'warp';
    const file = app.querySelector<HTMLInputElement>('[name="wireguardConfig"]');
    // Submit validation announces missing configs; hidden file inputs cannot show browser validation bubbles.
    if (file) file.required = false;
    const exitNode = app.querySelector<HTMLInputElement>('[name="tailscaleExitNode"]');
    if (exitNode) exitNode.required = kind === 'tailscale';
  }
  else if (target.id==='server-provider' || target.id==='home-country-provider') {selectedServerProvider=target.value;render();}
  else if (target.id==='preferred-country') void chooseCountry(target.value);
  else if (target.dataset.serverProvider) void perform(() => controller.setServer(target.dataset.serverProvider!, target.value));
  else if (target.hasAttribute('data-theme-scheme')) void perform(() => controller.updateTheme({ scheme: target.value as Scheme }));
  else if (target.hasAttribute('data-theme-accent')) void perform(() => controller.updateTheme({ accent: target.value as Accent }));
  else if (target.hasAttribute('data-theme-motion')) void perform(() => controller.updateTheme({ reducedMotion: (target as HTMLInputElement).checked }));
  else if (target.hasAttribute('data-theme-speed')) void perform(() => controller.updateTheme({ motionSpeed: target.value as MotionSpeed }));
  else if (target.hasAttribute('data-tailscale-mode')) void perform(() => controller.updateTailscale({ mode: target.value as TailscaleMode }));
  else if (target.hasAttribute('data-network-disconnect')) void changeNetworkDisconnect((target as HTMLInputElement).checked);
  else if (target.dataset.setting) { const key = target.dataset.setting as 'launchAtLogin' | 'closeToTray' | 'disconnectOnNetworkLoss' | 'autoSwitch' | 'fullTunnel'; void perform(() => controller.updateSettings({ [key]: (target as HTMLInputElement).checked })); }
  else if (target.dataset.settingNumber) { const key = target.dataset.settingNumber as 'proxyPort'; void perform(() => controller.updateSettings({ [key]: Number(target.value) })); }
  else if (target.dataset.settingSelect) { const key = target.dataset.settingSelect as 'switchAfterErrors' | 'logLevel'; const value = key === 'logLevel' ? target.value as 'normal' | 'verbose' : Number(target.value); void perform(() => controller.updateSettings({ [key]: value } as Partial<Snapshot['settings']>)); }
  else if (target.hasAttribute('data-theme-density')) void perform(() => controller.updateTheme({ density: target.value as Density }));
  else if (target.hasAttribute('data-theme-contrast')) void perform(() => controller.updateTheme({ contrast: target.value as 'standard' | 'high' }));
});

/** Filter the visible country rows by country name, code or server name. */
function applyCountryFilter(input: HTMLInputElement): void {
  const query = input.value.trim().toLowerCase();
  const picker = input.closest<HTMLElement>('[data-country-picker]');
  if (!picker) return;
  const rows = [...picker.querySelectorAll<HTMLLIElement>('[data-country-list] li')];
  rows.forEach(row => {
    const haystack = `${row.getAttribute('data-search') ?? ''} ${row.querySelector('.country-name')?.textContent ?? ''} ${row.querySelector('.country-code')?.textContent ?? ''}`.toLowerCase();
    row.hidden = !haystack.includes(query);
  });
  const empty = picker.querySelector<HTMLElement>('[data-country-empty]');
  if (empty) empty.hidden = rows.some(row => !row.hidden);
}

app.addEventListener('input', event => {
  const target = event.target as HTMLInputElement;
  if (target.hasAttribute('data-pool-search')) {
    const query = target.value.trim().toLowerCase();
    const rows = [...providerDialog.querySelectorAll<HTMLTableRowElement>('[data-pool-rows] tr')];
    rows.forEach(row => { row.hidden = !row.querySelector('th')!.textContent!.toLowerCase().includes(query); });
    providerDialog.querySelector<HTMLElement>('[data-pool-empty]')!.hidden = rows.some(row => !row.hidden);
    return;
  }
  if (target.hasAttribute('data-country-search')) {
    applyCountryFilter(target);
    return;
  }
  if (target.hasAttribute('data-setting-number') && Number.isFinite(Number(target.value))) {
    const key = target.dataset.settingNumber as 'proxyPort'; void perform(() => controller.updateSettings({ [key]: Number(target.value) }));
  }
});
app.addEventListener('submit', event => {
  const form = event.target as HTMLFormElement; if (form.id === 'domain-form') { event.preventDefault(); const domain = formInput(form, 'domain'); void perform(() => controller.addDomain(domain)); }
  if (form.dataset.consoleRouteForm !== undefined) { event.preventDefault(); void consoleRouteAdd(); }
  if (form.id === 'provider-form') {
    event.preventDefault();
    const name = formInput(form, 'name'); const kind = formInput(form, 'kind') as ProviderKind; const context = form.dataset.providerContext === 'profile' ? 'profile' : 'providers';
    if (isTauri()) {
      const providerId = editingProviderId;
      if (kind !== 'warp' && kind !== 'socks5' && (!providerId || importingProviderServer) && !selectedProviderPath) { showActionError('Choose a WireGuard .conf file'); return; }
      if (kind !== 'wireguard' && kind !== 'custom' && kind !== 'warp' && kind !== 'socks5') { announce('Choose a supported connection type'); return; }
      void performDashboard(async () => {
        const next = await saveDashboardProvider({ name, kind, ...(kind === 'warp' || kind === 'socks5' ? { host: formInput(form, 'socksHost'), port: Number(formInput(form, 'socksPort')), startup: { mode: formInput(form, 'startupMode') as 'external' | 'warp' | 'command', command: formInput(form, 'startupCommand') } } : {}) }, providerId, kind === 'warp' || kind === 'socks5' ? undefined : selectedProviderPath);
        const saved = providerId ? next.providers.find(item => item.id === providerId) : next.providers.find(item => item.name === name);
        if (context === 'profile' && saved) {
          pendingProviderId = saved.id;
          if (profileDraft) profileDraft = { ...profileDraft, providerId: saved.id };
          addingProviderFromProfile = false;
        } else if (context === 'providers') {
          addingProvider = false;
        }
        editingProviderId = undefined;
        selectedProviderPath = undefined;
        return next;
      }, context === 'profile' ? 'Connection added to profile' : providerId ? 'Connection saved' : 'Connection added');
      return;
    }
    void perform(async () => {
      let next: Snapshot;
      const providerId = editingProviderId;
      const existing = snapshot.providers.find(item => item.id === providerId);
      const file = new FormData(form).get('wireguardConfig');
      const files = new FormData(form).getAll('wireguardConfig').filter((item): item is File => item instanceof File && item.size > 0);
      if (existing && files.length && ['wireguard', 'proton', 'custom'].includes(kind)) {
        next = await controller.addProviderConfigs(existing.id, await Promise.all(files.map(async item => ({fileName:item.name, raw:await item.text()}))));
        if (!importingProviderServer && name !== existing.name) next = await controller.addProvider({name, kind:existing.kind, server:existing.server, connection:existing.connection}, existing.id);
      } else if (existing && importingProviderServer) {
        throw new Error('Choose at least one WireGuard .conf file');
      } else if (existing && (kind === existing.kind || (existing.kind === 'custom' && kind === 'wireguard')) && (!(file instanceof File) || file.size === 0) && kind !== 'tailscale' && kind !== 'socks5') {
        next = await controller.addProvider({name, kind, server:formInput(form, 'server'), connection:existing.connection}, providerId);
      } else if (kind === 'wireguard' || kind === 'proton' || (kind === 'custom' && file instanceof File && file.size > 0)) {
        if (!(file instanceof File) || file.size === 0) throw new Error('Choose a VPN .conf file');
        next = await controller.importProviderConfig({ name, kind:kind === 'custom' ? 'custom' : 'wireguard', fileName: file.name, raw: await file.text() }, providerId);
        const saved = next.providers[next.providers.length - 1];
        if (kind === 'proton') next = await controller.addProvider({name, kind, server:saved.server, connection:saved.connection}, saved.id);
        if (files.length > 1) next = await controller.addProviderConfigs(saved.id, await Promise.all(files.slice(1).map(async item => ({fileName:item.name, raw:await item.text()}))));
      } else if (kind === 'tailscale') {
        next = await controller.addTailscaleProvider({ name, exitNode: formInput(form, 'tailscaleExitNode') }, providerId);
      } else if (kind === 'socks5') {
        next = await controller.addSocks5Provider({ name, host: formInput(form, 'socksHost'), port: formInput(form, 'socksPort') }, providerId);
      } else {
        next = await controller.addProvider({ name, kind, server: formInput(form, 'server') }, providerId);
      }
      if (context === 'profile') { pendingProviderId = next.providers[next.providers.length - 1]?.id; addingProviderFromProfile = false; }
      else addingProvider = false;
      editingProviderId = undefined;
      return next;
    });
  }
  if (form.id === 'profile-form') {
    event.preventDefault();
    const data = readProfileDraft(form);
    const current = editingProfileId;
    if (isTauri()) void saveProfileToDashboard(data, current === 'new' ? undefined : current);
    else void perform(async () => { const next = await controller.saveProfile(data, current === 'new' ? undefined : current); editingProfileId = undefined; pendingProviderId = undefined; profileDraft = undefined; return next; });
  }
});
async function selectProfile(profileId: string): Promise<void> {
  if (isTauri()) {
    await performDashboard(() => applyDashboardProfile(profileId), 'Profile saved for the next explicit Connect');
    return;
  }
  await perform(() => controller.selectProfile(profileId));
}

/** Network panel actions: engine verbs + the SSID->preset mapping. */
async function networkAction(action: 'network-check' | 'network-reconnect' | 'network-disconnect'): Promise<void> {
  if (!isTauri()) return;
  try {
    await runNetworkAction(action);
    announce(action === 'network-check' ? 'Network checked' : action === 'network-reconnect' ? 'Reconnecting' : 'Disconnected until Wi-Fi returns');
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Network action failed');
  }
  await refreshStatus({ silent: true });
  render();
}

async function toggleNetworkNames(): Promise<void> {
  if (networkNamesVisible) { networkNamesVisible = false; render(); return; }
  try {
    networkState = (await revealNetwork()).presets;
    networkNamesVisible = true;
    networkIdentityNotice = networkState.ssid ? '' : networkState.identity === 'permission' ? 'Allow Proxy Router in System Settings → Privacy & Security → Location Services, then check the network again. macOS requires this permission to read Wi-Fi names.' : 'The network name is unavailable. Connect to Wi-Fi and check the network again.';
  } catch (error) {
    networkIdentityNotice = error instanceof Error ? error.message : 'Could not read Wi-Fi names. Try again.';
  }
  render();
}
async function changeNetworkDisconnect(enabled: boolean): Promise<void> {
  try {
    networkState = await setNetworkDisconnect(enabled ? 'on' : 'off');
    announce(enabled ? 'Network-loss protection on' : 'Network-loss protection off');
  } catch (error) { announce(error instanceof Error ? error.message : 'Could not save network-loss protection'); }
  render();
}

async function networkAuto(on: boolean): Promise<void> {
  try {
    networkState = await setNetworkAuto(on ? 'on' : 'off');
    announce(on ? 'Auto-switch on' : 'Auto-switch off');
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not change auto-switch');
  }
  render();
}

async function networkMap(ssid?: string, index?: string): Promise<void> {
  const preset = document.querySelector<HTMLInputElement>(index === undefined ? '#network-preset-select' : `#recent-network-${Number(index)}`)?.value;
  if (!ssid) { announce('No Wi-Fi network detected'); return; }
  if (preset === undefined) return;
  try {
    networkState = preset ? await setNetworkPreset(ssid, preset) : await removeNetworkPreset(ssid);
    announce(preset ? 'Network mapping saved' : 'Network will keep the current profile');
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not save the mapping');
  }
  render();
}

async function networkRemoveMapping(ssid?: string): Promise<void> {
  if (!ssid) { announce('No Wi-Fi network detected'); return; }
  try {
    networkState = await removeNetworkPreset(ssid);
    announce('Network mapping removed');
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not remove the mapping');
  }
  render();
}

/** Apply a destination ruleset through the allowlisted Tauri command. */
async function selectRulesetAction(): Promise<void> {
  if (busy || engineActionLabel) return;
  const chosen = app.querySelector<HTMLSelectElement>('#selective-ruleset')?.value ?? '';
  if (!chosen) return;
  busy = true;
  selectiveRulesetError = '';
  try {
    render();
    await selectRuleset(chosen);
    announce(`Ruleset ${chosen} selected`);
  } catch (error) {
    selectiveRulesetError = typeof error === 'string' && error ? error
      : error instanceof Error ? error.message : String(error ?? 'Could not select the ruleset');
    announce(selectiveRulesetError);
  } finally {
    // Never leave busy set: a failed select must stay operable.
    busy = false;
    await refreshEngineConfig();
    render();
  }
}

/** Preset, routing-mode and route actions against the real engine. */
async function applyPresetAction(name: string): Promise<void> {
  try {
    await applyPreset(name);
    announce(`Preset ${name} applied`);
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not apply the preset');
  }
  await refreshEngineConfig();
  await refreshStatus({ silent: true });
  render();
}

async function routingModeAction(mode: string): Promise<void> {
  const nextMode = mode as 'safe-list' | 'vpn-list' | 'default';
  if (!isTauri()) {
    // Browser preview has no engine; reflect the choice in local state so the
    // control works and aria-pressed moves. No engine claim is made.
    routingState = { ...(routingState ?? {}), mode: nextMode };
    announce(`Routing mode: ${nextMode} (preview)`);
    render();
    return;
  }
  try {
    routingState = await setRoutingMode(nextMode);
    announce(`Routing mode: ${nextMode}`);
  } catch {
    announce('Could not change the routing mode');
  }
  render();
}

async function routeAddAction(): Promise<void> {
  const domain = document.querySelector<HTMLInputElement>('#route-domain')?.value.trim() ?? '';
  const provider = document.querySelector<HTMLSelectElement>('#route-provider')?.value ?? '';
  if (!domain) { announce('Enter a domain to route'); return; }
  if (!provider) { announce('Pick a provider for the route'); return; }
  try {
    await addRoute(domain, provider);
    announce(`Route added: ${domain} via ${provider}`);
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not add the route');
  }
  await refreshStatus({ silent: true });
  render();
}

async function routeRemoveAction(id: string): Promise<void> {
  try {
    await removeRoute(id);
    announce(`Route removed: ${id}`);
  } catch (error) {
    announce(error instanceof Error ? error.message : 'Could not remove the route');
  }
  await refreshStatus({ silent: true });
  render();
}

window.addEventListener('hashchange', () => navigate(true));
navigate(false); reportNavigationDone(performance.now());
requestAnimationFrame((timestamp) => reportPreviewFrame(timestamp));

// The hero, the rail and the tray follow the real controller (#144):
// refresh now and poll on the cadence the Rust backend already uses.
if (isTauri()) {
  // Paint the poller's last reading immediately (in-memory Rust cache, <1ms),
  // then load dashboard state + engine data in parallel without duplicating
  // getDashboardState() twice on startup.
  void (async () => {
    try {
      const cached = await getCachedLiveStatus();
      if (cached.status) { applyLive(cached); render(); }
    } catch { /* first run: nothing cached yet */ }
    const generation = ++requestGeneration;
    await Promise.allSettled([
      refreshDashboardState().catch(error => {
        dashboardStateReady = true;
        dashboardStateError = error instanceof Error ? error.message : 'Saved profile data could not be loaded';
        render();
      }),
      getLiveStatus({ force: false })
        .then(live => { if (generation === requestGeneration) applyLive(live); })
        .catch(() => { if (generation === requestGeneration) previewState = 'failed'; }),
      refreshEngineData({ skipDashboardState: true }),
    ]);
    if (generation === requestGeneration) render();
  })();
  window.setInterval(() => { if (!busy) void refreshStatus({ silent: true, poll: true }); }, 5000);
} else {
  // Browser preview: when the Vite dev server runs with PROXY_ROUTER_PREVIEW_LIVE=1,
  // load the real installed dashboard state so the country list shows every
  // WireGuard config stored in proxy-router instead of the demo fixture.
  void (async () => {
    livePreview = await hasLivePreview();
    if (!livePreview) return;
    let loaded: DashboardState | null = null;
    try { loaded = await getDashboardState(); installDashboardState(loaded, false); }
    catch { /* keep fixture state */ }
    if (!loaded?.exitMap) {
      try { exitMap = await getExitMap(); exitMapError = null; } catch { /* ignore */ }
    }
    try { await refreshStatus({ silent: true }); } catch { /* ignore */ }
    render();
  })();
}
