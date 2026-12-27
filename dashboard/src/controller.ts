import { invoke, isTauri } from '@tauri-apps/api/core';
import fixture from './status.json' with { type: 'json' };

export const states = ['connected', 'connecting', 'disconnected', 'degraded', 'offline', 'stale', 'failed', 'empty', 'loading'] as const;
export type PreviewState = typeof states[number];
export type Connection = 'connected' | 'disconnected' | 'degraded';
export type RouteMode = 'selective' | 'direct' | 'full';
export type FallbackMode = 'direct' | 'retry' | 'block';
export type Scheme = 'system' | 'light' | 'dark';
export type Accent = 'signal' | 'ocean' | 'moss' | 'iris';
export type Density = 'compact' | 'comfortable';
export type LayoutPreset = 'vertical' | 'horizontal' | 'sidebar' | 'console' | 'compact';
export type MotionSpeed = 'slow' | 'normal' | 'fast';
export type ProviderStartup = { mode: 'external' | 'warp' | 'command'; command?: string };
export type ProviderKind = 'warp' | 'proton' | 'wireguard' | 'socks5' | 'tailscale' | 'custom';
export type TailscaleMode = 'pause-tailscale' | 'keep-running' | 'prefer-tailscale';

export type ProviderConnection =
  | { kind: 'wireguard'; fileName: string; endpoint: string; interfaceAddress?: string }
  | { kind: 'socks5'; host: string; port: number }
  | { kind: 'tailscale'; exitNode: string };

export interface Status {
  version: 1; source: 'fixture'; connection: 'connected'; profile: string;
  route_mode: 'selective'; router: 'ready'; network: 'online';
  health: string; observed_at: number; stale: boolean; action: 'idle';
}
export interface Profile {
  id: string; name: string; description: string; providerId: string;
  routeRules?: Array<{ id: string; providerId: string; domains: string[]; autoSubdomains: boolean; fallback: string; enabled?: boolean }>;
  presetName?: string; presetRoutes?: Array<{ id: string; providerId: string; domains: string[]; available: boolean }>;
  fallbackProviderId?: string; routeMode: RouteMode; domains: string[]; autoSubdomains: boolean; fallback: FallbackMode; updatedAt: number;
}
export interface Provider {
  id: string; name: string; kind: ProviderKind;
  status: 'healthy' | 'degraded' | 'offline' | 'unknown'; latency: number | null;
  server: string; servers: string[]; removedServers?: string[]; preferredServer?: string | null; preferredCountry?: string | null; serverCountries?: Record<string, string>; capabilities?: { serverSelection: boolean; reconnect: boolean; countrySelection?: boolean }; connection?: ProviderConnection; startup?: ProviderStartup;
}

/** One country's installed exits, aggregated across WireGuard providers. */
export interface ExitCountry {
  code: string; name: string; lat: number; lon: number; flag: string;
  serverCount: number; providers: string[]; pinned: boolean; active: boolean;
  healthy: number; blocked: number; cooled: number; bestLatencyMs: number | null;
}

export interface ExitMapProvider {
  id: string; name: string; kind: ProviderKind; pinnedCountry: string | null; fallback: boolean;
  activeServer: string | null; activeCountry: string | null; serverCount: number; unknownCountries: number;
}

export interface ExitMap {
  generatedAt: number; countries: ExitCountry[]; providers: ExitMapProvider[];
}
export interface ThemeSettings {
  scheme: Scheme; accent: Accent; density: Density; layout: LayoutPreset; contrast: 'standard' | 'high'; motionSpeed: MotionSpeed; reducedMotion: boolean;
}
export interface Settings {
  launchAtLogin: boolean; closeToTray: boolean; disconnectOnNetworkLoss: boolean;
  autoSwitch: boolean; switchAfterErrors: number; proxyPort: number;
  fullTunnel: boolean; logLevel: 'normal' | 'verbose';
  tailscale: { mode: TailscaleMode };
}
export interface Snapshot {
  connection: Connection; network: 'online' | 'offline'; activeProfileId: string | null;
  profiles: Profile[]; providers: Provider[]; settings: Settings; theme: ThemeSettings;
  logs: string[]; lastAction: string;
}

const STORAGE_KEY = 'proxy-router.dashboard.state.v2';
const LAYOUT_CHOICE_KEY = 'proxy-router.dashboard.layout.v3';
export function parseProfileExport(raw: string): Omit<Profile, 'id' | 'updatedAt'> {
  let value: { proxyRouterProfile?: unknown; profile?: Partial<Profile> };
  try { value = JSON.parse(raw); }
  catch { throw new Error('Invalid JSON. Check the pasted export and try again.'); }
  const profile = value?.profile;
  if (value?.proxyRouterProfile !== 1 || !profile || typeof profile.name !== 'string' || !profile.name.trim()) throw new Error('Paste a proxy-router profile export with a profile name.');
  const fallback = profile.fallback ?? 'direct';
  const routeMode = profile.routeMode ?? 'selective';
  const domains = profile.domains ?? [];
  const autoSubdomains = profile.autoSubdomains ?? false;
  const domainList = (items: unknown): items is string[] => Array.isArray(items) && items.every(item => typeof item === 'string');
  if (!['direct', 'retry', 'block'].includes(fallback)) throw new Error('Imported profile has an unknown fallback mode');
  if (!['selective', 'direct', 'full'].includes(routeMode)) throw new Error('Imported profile has an unknown routing mode');
  if (!domainList(domains)) throw new Error('Imported profile has an invalid domain list');
  if (typeof autoSubdomains !== 'boolean') throw new Error('Imported profile has an invalid subdomain flag');
  if (profile.routeRules !== undefined) {
    if (!Array.isArray(profile.routeRules) || profile.routeRules.some(rule => !rule || typeof rule.id !== 'string' || !rule.id.trim() || typeof rule.providerId !== 'string' || !domainList(rule.domains) || typeof rule.autoSubdomains !== 'boolean' || !['direct', 'block'].includes(rule.fallback) || (rule.enabled !== undefined && typeof rule.enabled !== 'boolean'))) throw new Error('Imported profile has invalid routing rules');
    if (new Set(profile.routeRules.map(rule => rule.id)).size !== profile.routeRules.length) throw new Error('Imported routing rule names must be unique');
  }
  return { name: profile.name, description: typeof profile.description === 'string' ? profile.description : '', providerId: typeof profile.providerId === 'string' ? profile.providerId : '', fallbackProviderId: typeof profile.fallbackProviderId === 'string' ? profile.fallbackProviderId : '', fallback, routeMode, domains, autoSubdomains, ...(profile.routeRules ? { routeRules: profile.routeRules } : {}) };
}
const now = () => Date.now();
const id = (prefix: string) => `${prefix}-${Math.random().toString(36).slice(2, 9)}`;
const defaultState: Snapshot = {
  connection: 'disconnected', network: 'online', activeProfileId: 'school',
  profiles: [
    { id: 'school', name: 'School access', description: 'Blocked sites through a resilient provider.', providerId: 'warp', routeMode: 'selective', domains: ['discord.com', 'twitch.tv', 'static.twitchcdn.net'], autoSubdomains: false, fallback: 'direct', updatedAt: now() },
    { id: 'opencode', name: 'OpenCode only', description: 'Keep the rest of the computer on the normal connection.', providerId: 'proton', routeMode: 'selective', domains: ['opencode.ai', 'api.opencode.ai'], autoSubdomains: false, fallback: 'retry', updatedAt: now() },
    { id: 'direct', name: 'Direct connection', description: 'No routed sites; useful at home or on trusted Wi-Fi.', providerId: 'warp', routeMode: 'direct', domains: [], autoSubdomains: false, fallback: 'direct', updatedAt: now() },
  ],
  providers: [
    { id: 'warp', name: 'Cloudflare WARP', kind: 'warp', status: 'healthy', latency: 42, server: 'Automatic', servers: ['Automatic', 'Los Angeles', 'Singapore', 'Tokyo'] },
    { id: 'proton', name: 'Proton VPN', kind: 'proton', status: 'healthy', latency: 68, server: '15-US-FREE-36', servers: ['15-US-FREE-36', '22-SG-FREE-15', '30-NL-FREE-21'], preferredCountry: null, serverCountries: {'15-US-FREE-36': 'US', '22-SG-FREE-15': 'SG', '30-NL-FREE-21': 'NL'}, capabilities: {serverSelection: true, reconnect: false, countrySelection: true} },
    { id: 'wireguard', name: 'WireGuard', kind: 'wireguard', status: 'degraded', latency: 112, server: 'wg-no-free-9', servers: ['wg-no-free-9', 'wg-no-free-12'] },
  ],
  settings: { launchAtLogin: false, closeToTray: true, disconnectOnNetworkLoss: true, autoSwitch: true, switchAfterErrors: 5, proxyPort: 2080, fullTunnel: false, logLevel: 'normal', tailscale: { mode: 'pause-tailscale' } },
  theme: { scheme: 'dark', accent: 'signal', density: 'compact', layout: 'compact', contrast: 'standard', motionSpeed: 'normal', reducedMotion: false },
  logs: ['Dashboard ready', 'Profile “School access” selected', 'Selective routing is active'], lastAction: 'Ready',
};
function clone<T>(value: T): T { return JSON.parse(JSON.stringify(value)) as T; }
function storage(): Storage | null { try { return typeof localStorage === 'undefined' ? null : localStorage; } catch { return null; } }
function readStored(key: string): string | null { try { return storage()?.getItem(key) ?? null; } catch { return null; } }
function writeStored(key: string, value: string): void { try { storage()?.setItem(key, value); } catch { /* quota/blocked: state stays in memory */ } }

export function parseWireGuardConfig(raw: string, fileName = 'wireguard.conf'): ProviderConnection & { kind: 'wireguard' } {
  if (!raw.trim() || raw.length > 128 * 1024) throw new Error('Choose a non-empty WireGuard configuration under 128 KB');
  const interfaceBlock = raw.match(/\[Interface\]([\s\S]*?)(?=\n\s*\[|$)/i)?.[1] ?? '';
  const peerBlock = raw.match(/\[Peer\]([\s\S]*?)(?=\n\s*\[|$)/i)?.[1] ?? '';
  const value = (block: string, key: string) => block.match(new RegExp(`^\\s*${key}\\s*=\\s*([^#\\r\\n]+)`, 'im'))?.[1]?.trim();
  if (!interfaceBlock || !peerBlock || !value(interfaceBlock, 'PrivateKey') || !value(peerBlock, 'PublicKey') || !value(peerBlock, 'Endpoint')) {
    throw new Error('WireGuard config needs [Interface] PrivateKey and [Peer] PublicKey/Endpoint');
  }
  const endpoint = value(peerBlock, 'Endpoint')!;
  const interfaceAddress = value(interfaceBlock, 'Address');
  return { kind: 'wireguard', fileName: fileName.trim() || 'wireguard.conf', endpoint, ...(interfaceAddress ? { interfaceAddress } : {}) };
}

export class LocalController {
  private data: Snapshot;
  constructor() {
    const saved = readStored(STORAGE_KEY);
    const chosenLayout = readStored(LAYOUT_CHOICE_KEY);
    const validChoice = chosenLayout === 'vertical' || chosenLayout === 'horizontal' || chosenLayout === 'sidebar' || chosenLayout === 'console' || chosenLayout === 'compact';
    try {
      const initial = saved ? this.validate(JSON.parse(saved)) : clone(defaultState);
      if (validChoice) initial.theme.layout = chosenLayout as LayoutPreset;
      // A saved UI snapshot is not proof that the router is still connected after relaunch.
      this.data = { ...initial, connection: 'disconnected' };
    } catch {
      const initial = clone(defaultState);
      if (validChoice) initial.theme.layout = chosenLayout as LayoutPreset;
      this.data = initial;
    }
    writeStored(STORAGE_KEY, JSON.stringify(this.data));
  }
  private validate(value: unknown): Snapshot {
    if (!value || typeof value !== 'object') throw new Error('Invalid saved state');
    const candidate = value as Partial<Snapshot>;
    if (!Array.isArray(candidate.profiles) || !Array.isArray(candidate.providers) || !candidate.settings || !candidate.theme) throw new Error('Invalid saved state');
    const profiles = candidate.profiles.map(profile => ({ ...profile, autoSubdomains: profile.autoSubdomains === true }));
    const savedTailscale = (candidate.settings as Partial<Settings>).tailscale;
    // Default the dashboard to the newer Compact UI once; a layout the user
    // explicitly picked in Appearance is remembered from then on.
    const chosenLayout = readStored(LAYOUT_CHOICE_KEY);
    const layout = chosenLayout === 'vertical' || chosenLayout === 'horizontal' || chosenLayout === 'sidebar' || chosenLayout === 'console' || chosenLayout === 'compact'
      ? chosenLayout as LayoutPreset
      : defaultState.theme.layout;
    return { ...clone(defaultState), ...clone(candidate), profiles, settings: { ...clone(defaultState.settings), ...candidate.settings, tailscale: { mode: savedTailscale?.mode ?? defaultState.settings.tailscale.mode } }, theme: { ...clone(defaultState.theme), ...candidate.theme, layout } };
  }
  snapshot(): Snapshot { return clone(this.data); }
  private commit(message: string): Snapshot {
    this.data.lastAction = message; this.data.logs = [message, ...this.data.logs].slice(0, 30);
    writeStored(STORAGE_KEY, JSON.stringify(this.data)); return this.snapshot();
  }
  private async settle(message: string): Promise<Snapshot> { return this.commit(message); }
  async connect(): Promise<Snapshot> { this.data.connection = 'connected'; return this.settle('Connected'); }
  async disconnect(): Promise<Snapshot> { this.data.connection = 'disconnected'; return this.settle('Disconnected'); }
  async reconnect(): Promise<Snapshot> { this.data.connection = 'connected'; return this.settle('Reconnected using the healthiest provider'); }
  async selectProfile(profileId: string): Promise<Snapshot> {
    if (!this.data.profiles.some(profile => profile.id === profileId)) throw new Error('Profile not found');
    this.data.activeProfileId = profileId; return this.settle(`Profile “${this.data.profiles.find(profile => profile.id === profileId)?.name}” selected`);
  }
  async saveProfile(input: Omit<Profile, 'id' | 'updatedAt'>, profileId?: string): Promise<Snapshot> {
    const name = input.name.trim(); if (!name) throw new Error('Give this profile a name');
    const domains = [...new Set(input.domains.map(domain => domain.trim().toLowerCase()).filter(Boolean))];
    const autoSubdomains = input.autoSubdomains === true;
    if (profileId) { const profile = this.data.profiles.find(item => item.id === profileId); if (!profile) throw new Error('Profile not found'); Object.assign(profile, { ...input, name, domains, autoSubdomains, updatedAt: now() }); return this.settle(`Profile “${name}” updated`); }
    const profile = { ...input, id: id('profile'), name, domains, autoSubdomains, updatedAt: now() }; this.data.profiles.push(profile); this.data.activeProfileId = profile.id; return this.settle(`Profile “${name}” created`);
  }
  async duplicateProfile(profileId: string): Promise<Snapshot> { const source = this.data.profiles.find(profile => profile.id === profileId); if (!source) throw new Error('Profile not found'); return this.saveProfile({ ...clone(source), name: `${source.name} copy` }); }
  async deleteProfile(profileId: string): Promise<Snapshot> {
    if (this.data.profiles.length <= 1) throw new Error('Keep at least one profile'); const removed = this.data.profiles.find(profile => profile.id === profileId);
    this.data.profiles = this.data.profiles.filter(profile => profile.id !== profileId); if (this.data.activeProfileId === profileId) this.data.activeProfileId = this.data.profiles[0].id; return this.settle(`Profile “${removed?.name ?? 'Profile'}” deleted`);
  }
  async addDomain(domain: string): Promise<Snapshot> { const profile = this.activeProfile(); const value = domain.trim().toLowerCase(); if (!value || !value.includes('.')) throw new Error('Enter a domain such as twitch.tv'); if (!profile.domains.includes(value)) profile.domains.push(value); profile.updatedAt = now(); return this.settle(`Added ${value} to ${profile.name}`); }
  async removeDomain(domain: string): Promise<Snapshot> { const profile = this.activeProfile(); profile.domains = profile.domains.filter(item => item !== domain); profile.updatedAt = now(); return this.settle(`Removed ${domain}`); }
  async applyPreset(mode: RouteMode, domains: string[] = []): Promise<Snapshot> { const profile = this.activeProfile(); profile.routeMode = mode; if (domains.length) profile.domains = [...new Set(domains)]; profile.updatedAt = now(); return this.settle(`${mode === 'selective' ? 'Selective routing' : mode === 'full' ? 'Full tunnel' : 'Direct connection'} preset applied`); }
  async setFallback(fallback: FallbackMode): Promise<Snapshot> { const profile = this.activeProfile(); profile.fallback = fallback; profile.updatedAt = now(); return this.settle(`Fallback set to ${fallback}`); }
  async setProvider(providerId: string): Promise<Snapshot> { const profile = this.activeProfile(); const provider = this.data.providers.find(item => item.id === providerId); if (!provider) throw new Error('Provider not found'); profile.providerId = providerId; profile.updatedAt = now(); return this.settle(`${provider.name} selected`); }
  async addProvider(input: { name: string; kind: ProviderKind; server: string; connection?: ProviderConnection }, providerId?: string): Promise<Snapshot> {
    const name = input.name.trim(); const server = input.server.trim(); if (!name) throw new Error('Give this provider a name'); if (!server) throw new Error('Add a server or endpoint');
    if (providerId) {
      const provider = this.data.providers.find(item => item.id === providerId);
      if (!provider) throw new Error('Provider not found');
      if (!provider.servers.includes(server)) provider.servers.push(server);
      Object.assign(provider, input, {name, server});
      return this.settle(`${name} updated`);
    }
    const provider: Provider = { id: id('provider'), name, kind: input.kind, status: 'healthy', latency: null, server, servers: [server], ...(input.connection ? { connection: input.connection } : {}) }; this.data.providers.push(provider); return this.settle(`${name} added`);
  }
  async importProviderConfig(input: { name: string; kind: 'wireguard' | 'custom'; fileName: string; raw: string }, providerId?: string): Promise<Snapshot> {
    const connection = parseWireGuardConfig(input.raw, input.fileName);
    return this.addProvider({ name: input.name, kind: input.kind, server: connection.endpoint, connection }, providerId);
  }
  async addProviderConfigs(providerId: string, files: Array<{fileName: string; raw: string}>): Promise<Snapshot> {
    const provider = this.data.providers.find(item => item.id === providerId);
    if (!provider) throw new Error('Provider not found');
    if (!files.length) throw new Error('Choose at least one WireGuard .conf file');
    const connections = files.map(file => parseWireGuardConfig(file.raw, file.fileName));
    const endpoints = connections.map(connection => connection.endpoint);
    provider.servers = [...new Set([...provider.servers, ...endpoints])];
    provider.removedServers = (provider.removedServers ?? []).filter(server => !endpoints.includes(server));
    provider.connection ??= connections[0];
    return this.settle(`${files.length} WireGuard config${files.length === 1 ? '' : 's'} added to ${provider.name}`);
  }
  async manageProviderServer(providerId: string, server: string, restore: boolean): Promise<Snapshot> {
    const provider = this.data.providers.find(item => item.id === providerId);
    if (!provider) throw new Error('Provider not found');
    if (restore) {
      if (!provider.removedServers?.includes(server)) throw new Error('Removed server not found');
      provider.servers.push(server);
      provider.removedServers = provider.removedServers.filter(item => item !== server);
    } else {
      if (server === provider.server || provider.servers.length <= 1) throw new Error('Switch servers before removing the current one');
      if (!provider.servers.includes(server)) throw new Error('Server not found');
      provider.servers = provider.servers.filter(item => item !== server);
      provider.removedServers = [...(provider.removedServers ?? []), server];
    }
    return this.settle(restore ? 'Server restored' : 'Server removed from pool');
  }
  async addSocks5Provider(input: { name: string; host: string; port: string | number }, providerId?: string): Promise<Snapshot> {
    const host = input.host.trim(); const port = Number(input.port);
    if (!host) throw new Error('Add the SOCKS5 host');
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Use a SOCKS5 port from 1 to 65535');
    const connection: ProviderConnection = { kind: 'socks5', host, port };
    return this.addProvider({ name: input.name, kind: 'socks5', server: `${host}:${port}`, connection }, providerId);
  }
  async addTailscaleProvider(input: { name: string; exitNode: string }, providerId?: string): Promise<Snapshot> {
    const exitNode = input.exitNode.trim();
    if (!exitNode) throw new Error('Add a Tailscale exit node name or address');
    if (exitNode.length > 255) throw new Error('Use a Tailscale exit node under 255 characters');
    const connection: ProviderConnection = { kind: 'tailscale', exitNode };
    return this.addProvider({ name: input.name, kind: 'tailscale', server: exitNode, connection }, providerId);
  }
  async setServer(providerId: string, server: string): Promise<Snapshot> { const provider = this.data.providers.find(item => item.id === providerId); if (!provider || !provider.servers.includes(server)) throw new Error('Server not found'); provider.server = server; return this.settle(`${provider.name} server changed to ${server}`); }
  async refreshHealth(): Promise<Snapshot> { this.data.providers = this.data.providers.map(provider => ({ ...provider, status: 'healthy', latency: provider.id === 'warp' ? 42 : provider.id === 'proton' ? 68 : 96 })); return this.settle('Provider health refreshed'); }
  async simulateOutage(providerId: string, offline: boolean): Promise<Snapshot> { const provider = this.data.providers.find(item => item.id === providerId); if (!provider) throw new Error('Provider not found'); provider.status = offline ? 'offline' : 'healthy'; if (offline && this.activeProfile().providerId === providerId) this.data.connection = 'degraded'; return this.settle(offline ? `${provider.name} marked unavailable` : `${provider.name} recovered`); }
  async updateSettings(patch: Partial<Settings>): Promise<Snapshot> { this.data.settings = { ...this.data.settings, ...patch }; return this.settle('Settings saved'); }
  async updateTailscale(patch: Partial<Settings['tailscale']>): Promise<Snapshot> { this.data.settings.tailscale = { ...this.data.settings.tailscale, ...patch }; return this.settle('Tailscale settings saved'); }
  async updateTheme(patch: Partial<ThemeSettings>): Promise<Snapshot> {
    if (patch.layout) writeStored(LAYOUT_CHOICE_KEY, patch.layout);
    this.data.theme = { ...this.data.theme, ...patch };
    return this.settle('Appearance saved');
  }
  activeProfile(): Profile { return this.data.profiles.find(profile => profile.id === this.data.activeProfileId) ?? this.data.profiles[0]; }
  exportProfile(profileId = this.data.activeProfileId): string { const profile = this.data.profiles.find(item => item.id === profileId); if (!profile) throw new Error('Profile not found'); return JSON.stringify({ proxyRouterProfile: 1, profile }, null, 2); }
  async importProfile(raw: string): Promise<Snapshot> {
    return this.saveProfile(parseProfileExport(raw));
  }
  setPreviewLayout(layout: LayoutPreset): Snapshot {
    writeStored(LAYOUT_CHOICE_KEY, layout);
    this.data.theme.layout = layout;
    return this.commit(`Layout set to ${layout}`);
  }
  setPreviewCountry(providerId: string, country: string | null): Snapshot {
    const provider = this.data.providers.find(item => item.id === providerId);
    if (provider) provider.preferredCountry = country || null;
    return this.commit(country ? `Country set to ${country}` : 'Country set to automatic');
  }
  reset(): Snapshot { this.data = clone(defaultState); writeStored(STORAGE_KEY, JSON.stringify(this.data)); return this.snapshot(); }
}

export function parseStatus(value: unknown): Status {
  if (!value || typeof value !== 'object') throw new Error('Invalid status'); const s = value as Record<string, unknown>;
  if (s.version !== 1 || s.source !== 'fixture' || s.connection !== 'connected' || s.route_mode !== 'selective' || s.router !== 'ready' || s.network !== 'online' || s.action !== 'idle' || typeof s.profile !== 'string' || typeof s.health !== 'string' || typeof s.stale !== 'boolean' || typeof s.observed_at !== 'number' || !Number.isFinite(s.observed_at)) throw new Error('Invalid status');
  return s as unknown as Status;
}
export async function getPreviewStatus(): Promise<Status> {
  let timer: ReturnType<typeof setTimeout> | undefined; try { const request = isTauri() ? invoke<unknown>('get_preview_status') : Promise.resolve(fixture); const result = await Promise.race([request, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('Status timeout')), 3000); })]); return parseStatus(result); } finally { clearTimeout(timer); }
}
export function setTrayStatus(state: PreviewState): void {
  if (isTauri()) void invoke('set_tray_status', { state }).catch(() => {});
}

export interface LiveStatus {
  state: PreviewState;
  status: Record<string, unknown> | null;
  /** Milliseconds since the reading was captured; null when never fetched. */
  age_ms?: number | null;
  /** Set by cached_live_status when the last controller call failed. */
  error?: string | null;
}

/**
 * Real controller reading from the desktop app (`router.py status --json`).
 *
 * The build-time fixture above only backs the browser preview; the tray and
 * the connection state must follow the actual router (#144).
 */
export async function getLiveStatus(options?: { force?: boolean }): Promise<LiveStatus> {
  if (!isTauri()) throw new Error('Live status requires the desktop app');
  return await invoke<LiveStatus>('get_live_status', { force: options?.force ?? false });
}

/**
 * The tray poller's last reading, straight from the Rust cache. Never runs the
 * controller, so it is safe to call on first paint and on every UI tick.
 */
export async function getCachedLiveStatus(): Promise<LiveStatus> {
  if (!isTauri()) throw new Error('Live status requires the desktop app');
  return await invoke<LiveStatus>('cached_live_status');
}
/** Engine verbs the desktop app may run (mirrors the Rust allowlist). */
export type EngineAction = 'connect' | 'disconnect' | 'reconnect' | 'vpn-on' | 'vpn-off';

/** Preset each built-in profile maps to in the real router config. */
const PROFILE_PRESET: Record<string, string> = {
  opencode: 'opencode',
  school: 'school-warp',
};

/**
 * Run a real engine verb from the window.
 *
 * The prototype controller only flipped browser-local state, so a Disconnect
 * looked like it reverted as soon as the next live poll landed.
 */
export async function applyEngineAction(action: EngineAction): Promise<void> {
  if (!isTauri()) return;
  await invoke('run_router_action', { action });
}

/**
 * Apply the real routing for a profile choice.
 *
 * `direct` stops the engine (no routed sites); the other built-in profiles
 * apply their matching preset. Unknown local profiles are not installed in
 * the engine and must be rejected instead of appearing active.
 */
export async function applyProfileToEngine(profileId: string): Promise<void> {
  if (!isTauri()) return;
  if (profileId === 'direct') {
    await invoke('run_router_action', { action: 'disconnect' });
    return;
  }
  const preset = PROFILE_PRESET[profileId];
  if (preset) await invoke('apply_preset', { name: preset });
  else throw new Error(`Profile “${profileId}” is not installed in the router`);
}

/** Redacted router.json view (allowlisted keys only). */
export interface EngineConfig {
  port?: number;
  preset?: string;
  providers?: Record<string, Record<string, unknown>>;
  routes?: Array<Record<string, unknown>>;
  routing?: Record<string, unknown>;
  vpn?: Record<string, unknown>;
  keepalive?: Record<string, unknown>;
  rotation?: Record<string, unknown>;
}

/** One destination ruleset advertised by `vpn rulesets`. */
export interface VpnRuleset {
  name: string;
  usable: boolean;
  provider?: string;
  description?: string;
  cidr_count?: number;
}

/** Network detection: current Wi-Fi plus the SSID -> preset map. */
export interface NetworkPresetState {
  ssid: string | null;
  connected: boolean;
  supported?: boolean;
  identity?: string;
  recent?: Array<{ssid: string; last_seen: number}>;
  disconnect_on_loss?: boolean;
  auto: boolean;
  mapped_preset: string | null;
  presets: Record<string, string>;
  last_applied: Record<string, unknown>;
}

/** Presets the dashboard may map a network to (mirrors the engine built-ins). */
export const presetChoices = ['opencode', 'school-warp', 'roblox', 'default'] as const;

export async function getConfig(): Promise<EngineConfig> {
  if (!isTauri()) throw new Error('Live config requires the desktop app');
  return await invoke<EngineConfig>('get_config');
}

/** Saved dashboard profiles and providers, with no WireGuard secret material. */
export interface DashboardState {
  profiles: Profile[];
  providers: Provider[];
  activeProfileId: string | null;
  exitMap?: ExitMap;
}

export async function getDashboardState(): Promise<DashboardState> {
  if (!isTauri()) {
    const local = await localBridge<DashboardState>('state');
    if (local) return local;
    throw new Error('Saved profiles require the desktop app');
  }
  return await invoke<DashboardState>('get_dashboard_state');
}

export async function saveDashboardProfile(profile: Omit<Profile, 'id' | 'updatedAt'>, profileId?: string): Promise<DashboardState> {
  return await invoke<DashboardState>('save_dashboard_profile', { profile, profileId: profileId ?? null });
}

export async function deleteDashboardProfile(profileId: string): Promise<DashboardState> {
  return await invoke<DashboardState>('delete_dashboard_profile', { profileId });
}

/** Writes routing choices for the next explicit connection; it never reloads or starts the engine. */
export async function applyDashboardProfile(profileId: string): Promise<DashboardState> {
  return await invoke<DashboardState>('apply_dashboard_profile', { profileId });
}

export async function saveDashboardProvider(
  provider: { name: string; kind: 'wireguard' | 'custom' | 'warp' | 'socks5'; host?: string; port?: number; startup?: ProviderStartup },
  providerId?: string,
  sourcePath?: string,
): Promise<DashboardState> {
  return await invoke<DashboardState>('save_dashboard_provider', {
    provider,
    providerId: providerId ?? null,
    sourcePath: sourcePath ?? null,
  });
}

export async function deleteDashboardProvider(providerId: string): Promise<DashboardState> {
  return await invoke<DashboardState>('delete_dashboard_provider', { providerId });
}

export async function getNetwork(): Promise<{ status: Record<string, unknown>; presets: NetworkPresetState }> {
  if (!isTauri()) throw new Error('Network detection requires the desktop app');
  return await invoke<{ status: Record<string, unknown>; presets: NetworkPresetState }>('get_network');
}

export async function setNetworkPreset(ssid: string, preset: string): Promise<NetworkPresetState> {
  return await invoke<NetworkPresetState>('set_network_preset', { ssid, preset });
}

export async function removeNetworkPreset(ssid: string): Promise<NetworkPresetState> {
  return await invoke<NetworkPresetState>('remove_network_preset', { ssid });
}

export async function setNetworkAuto(state: 'on' | 'off'): Promise<NetworkPresetState> {
  return await invoke<NetworkPresetState>('set_network_auto', { state });
}

/** Recovery verbs owned by the engine (no UI-side policy). */
export async function runNetworkAction(action: 'network-check' | 'network-reconnect' | 'network-disconnect'): Promise<void> {
  if (!isTauri()) return;
  await invoke('run_router_action', { action });
}

/** Effective routing mode and lists. */
export interface RoutingState {
  mode?: string;
  default_provider?: string | null;
  direct_domains?: string[];
  vpn_domains?: string[];
  health_order?: boolean;
}

/** Apply a named preset to the live config and reload (allowlisted engine-side). */
export async function applyPreset(name: string): Promise<void> {
  if (!isTauri()) return;
  await invoke('apply_preset', { name });
}

/** Select a destination ruleset for selective TUN (allowlisted engine-side). */
export async function selectRuleset(name: string): Promise<void> {
  if (!isTauri()) return;
  await invoke('select_ruleset', { name });
}

export async function getRouting(): Promise<RoutingState> {
  if (!isTauri()) throw new Error('Live routing requires the desktop app');
  return await invoke<RoutingState>('get_routing');
}

export async function setRoutingMode(mode: 'safe-list' | 'vpn-list' | 'default'): Promise<RoutingState> {
  return await invoke<RoutingState>('set_routing_mode', { mode });
}

export async function addRoute(domain: string, provider: string, id?: string): Promise<void> {
  await invoke('add_route', { domain, provider, id: id ?? null });
}

export async function removeRoute(id: string): Promise<void> {
  await invoke('remove_route', { id });
}

export function reportNavigationDone(atMs: number): void { if (isTauri()) void invoke('preview_navigation_done', { atMs }).catch(() => {}); }
export function reportPreviewFrame(atMs?: number): void { if (isTauri()) void invoke('preview_rendered', { atMs: atMs ?? null }).catch(() => {}); }

/** Optional dev-server bridge (PROXY_ROUTER_PREVIEW_LIVE=1) that serves the
 * real installed dashboard state to the browser preview. Returns null when the
 * bridge is absent, so Playwright and static builds keep the demo fixture. */
async function localBridge<T>(action: string, body?: unknown): Promise<T | null> {
  if (isTauri() || typeof fetch === 'undefined') return null;
  try {
    const response = await fetch(`/__local/dashboard/${action}`, {
      method: action === 'available' ? 'GET' : 'POST',
      headers: {'Content-Type': 'application/json'},
      body: action === 'available' ? undefined : JSON.stringify(body ?? {}),
    });
    if (!response.ok) return null;
    return await response.json() as T;
  } catch { return null; }
}

export async function hasLivePreview(): Promise<boolean> {
  const info = await localBridge<{live?: boolean} | null>('available');
  return info?.live === true;
}

export async function getExitMap(): Promise<ExitMap> {
  if (!isTauri()) {
    const local = await localBridge<ExitMap>('exit-map');
    if (local) return local;
    throw new Error('The country map uses installed exits in the desktop app');
  }
  return await invoke<ExitMap>('get_exit_map');
}

export async function resolveExitCountries(): Promise<{resolved: number; cached: number; countries: number}> {
  if (!isTauri()) {
    const local = await localBridge<{resolved: number; cached: number; countries: number}>('geo-lookup');
    if (local) return local;
  }
  return await invoke<{resolved: number; cached: number; countries: number}>('resolve_exit_countries');
}

export async function importWireguardProfiles(providerId: string, paths: string[]): Promise<{imported: number; skipped: number; state: DashboardState}> {
  if (!isTauri()) throw new Error('Importing WireGuard files runs in the desktop app');
  return await invoke<{imported: number; skipped: number; state: DashboardState}>('import_wireguard_profiles', { providerId, paths });
}

export async function setProviderCountry(providerId: string, country: string | null): Promise<DashboardState> {
  if (!isTauri()) {
    const local = await localBridge<DashboardState>('country-preference', { providerId, country });
    if (local) return local;
  }
  return await invoke<DashboardState>('set_provider_country', { providerId, country });
}

export async function saveServerPreference(providerId: string, server: string): Promise<DashboardState> {
  return await invoke<DashboardState>("save_server_preference", { providerId, server });
}
export async function switchDashboardServer(providerId: string, server: string): Promise<void> {
  await invoke("switch_dashboard_server", { providerId, server });
}

export async function manageDashboardServer(providerId: string, server: string, restore = false): Promise<DashboardState> {
  return await invoke<DashboardState>('manage_dashboard_server', { providerId, server, restore });
}

export async function revealNetwork(): Promise<{status: Record<string, unknown>; presets: NetworkPresetState}> {
  return await invoke('reveal_network');
}
export async function setNetworkDisconnect(state: 'on' | 'off'): Promise<NetworkPresetState> {
  return await invoke('set_network_disconnect', {state});
}
