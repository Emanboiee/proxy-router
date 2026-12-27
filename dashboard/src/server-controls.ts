import type { Provider } from './controller';
import {flagImage, globeIcon, refreshIcon, searchIcon} from './icons';

function esc(value: string): string {
  return value.replace(/[&<>"']/g, character =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]!));
}

const regionDisplayNames: Intl.DisplayNames | null = (() => {
  try { return new Intl.DisplayNames(['en'], { type: 'region' }); }
  catch { return null; }
})();
const regionNameCache = new Map<string, string>();

function countryName(code: string): string {
  const cached = regionNameCache.get(code);
  if (cached !== undefined) return cached;
  let resolved = code;
  try { resolved = regionDisplayNames?.of(code) ?? code; }
  catch { resolved = code; }
  regionNameCache.set(code, resolved);
  return resolved;
}

export interface CountryInventoryItem {
  code: string;
  count: number;
  latencyMs: number | null;
  healthy: number;
  bestServer?: string;
  servers: Array<{ providerId: string; server: string }>;
}

export interface CountryPickerOptions {
  providers: Provider[];
  selectedProviderId: string;
  exitMap?: { countries?: Array<{ code: string; serverCount?: number; bestLatencyMs?: number | null; healthy?: number }> } | null;
  busy: boolean;
}

/** Real country inventory from installed .conf servers across every WireGuard pool. */
export function countryInventory(options: Pick<CountryPickerOptions, 'providers' | 'exitMap'>): CountryInventoryItem[] {
  const serversByCountry = new Map<string, Array<{ providerId: string; server: string }>>();
  for (const provider of options.providers) {
    if (!provider.capabilities?.countrySelection) continue;
    const map = provider.serverCountries ?? {};
    for (const server of provider.servers) {
      const code = map[server];
      if (!code) continue;
      const list = serversByCountry.get(code) ?? [];
      list.push({ providerId: provider.id, server });
      serversByCountry.set(code, list);
    }
  }
  const latencyByCode = new Map<string, { latency: number | null; healthy: number }>();
  for (const item of options.exitMap?.countries ?? []) {
    latencyByCode.set(item.code, { latency: item.bestLatencyMs ?? null, healthy: item.healthy ?? 0 });
  }
  return [...serversByCountry.entries()]
    .map(([code, servers]) => ({
      code,
      count: servers.length,
      latencyMs: latencyByCode.get(code)?.latency ?? null,
      healthy: latencyByCode.get(code)?.healthy ?? 0,
      bestServer: servers[0]?.server,
      servers,
    }))
    .sort((a, b) => countryName(a.code).localeCompare(countryName(b.code)));
}

function flagBadge(code: string): string {
  return `<span class="nord-flag" aria-hidden="true">${code ? flagImage(code) : globeIcon()}</span>`;
}

/**
 * NordVPN-style locations pane: quick-pick flag chips, search field, and a
 * scrollable country list where each row shows flag, country name, ISO code
 * and installed-exit count. Rows keep the `country-row` class and
 * `data-action="pick-country"` contract used by the dashboard controller.
 */
export function nordLocationsList(options: CountryPickerOptions & { scope?: string }): string {
  const selectable = options.providers.filter(provider => provider.capabilities?.countrySelection);
  const provider = selectable.find(item => item.id === options.selectedProviderId) ?? selectable[0];
  if (!provider) {
    return `<div class="nord-locations nord-empty" data-country-picker>
      <h3 class="nord-empty-title">Locations</h3>
      <p class="nord-empty-note">Add WireGuard <code>.conf</code> files in Providers to choose countries.</p>
    </div>`;
  }
  const inventory = countryInventory(options);
  const current = provider.preferredCountry ?? '';
  const searchId = 'country-search';
  const quick = [...inventory].sort((a, b) => (b.count - a.count) || a.code.localeCompare(b.code)).slice(0, 5);
  const quickRow = `<div class="nord-quick-row" aria-label="Popular countries">
    <button type="button" class="nord-quick-chip ${current === '' ? 'is-selected' : ''}" data-action="pick-country" data-country="" aria-pressed="${current === ''}" aria-label="Fastest" title="Fastest">${globeIcon()}</button>
    ${quick.map(item => `<button type="button" class="nord-quick-chip ${current === item.code ? 'is-selected' : ''}" data-action="pick-country" data-country="${esc(item.code)}" aria-pressed="${current === item.code}" aria-label="${esc(countryName(item.code))}" title="${esc(countryName(item.code))} (${item.count})">${flagImage(item.code)}</button>`).join('')}
  </div>`;

  const rows = [
    `<li data-country-entry data-search="fastest automatic auto any"><button type="button" class="country-row nord-row ${current === '' ? 'is-selected' : ''}" data-action="pick-country" data-country="" aria-pressed="${current === ''}" ${options.busy ? 'disabled' : ''}><span class="country-flag" aria-hidden="true">${globeIcon()}</span><span class="country-name">Fastest</span><span class="country-code">ANY</span></button></li>`,
    ...inventory.map(item => `<li data-country-entry data-search="${esc(countryName(item.code).toLowerCase())} ${item.code.toLowerCase()} ${esc(item.servers.map(entry => entry.server).join(' ').toLowerCase())}"><button type="button" class="country-row nord-row ${current === item.code ? 'is-selected' : ''}" data-action="pick-country" data-country="${esc(item.code)}" data-count="${item.count}" aria-pressed="${current === item.code}" aria-label="${esc(countryName(item.code))}, ${item.count} installed server${item.count === 1 ? '' : 's'}" ${options.busy ? 'disabled' : ''}><span class="country-flag" aria-hidden="true">${flagImage(item.code)}</span><span class="country-name">${esc(countryName(item.code))}</span><span class="country-code">${esc(item.code)}</span></button></li>`),
  ].join('');

  return `<div class="nord-locations" data-country-picker data-nord-provider="${esc(provider.id)}">
    ${quickRow}
    <div class="nord-search-row">
      <div class="nord-search-wrap">
        <label class="sr-only" for="${esc(searchId)}">Search countries or servers</label>
        <input id="${esc(searchId)}" class="country-search nord-search" type="search" data-country-search placeholder="Search countries or servers" autocomplete="off" ${options.busy ? 'disabled' : ''}>
        <span class="nord-search-icon" aria-hidden="true">${searchIcon()}</span>
      </div>
      <button type="button" class="nord-refresh-btn" data-action="refresh-countries" aria-label="Refresh countries and servers" title="Refresh countries and servers" ${options.busy ? 'disabled' : ''}>${refreshIcon()}</button>
    </div>
    <ul class="country-list nord-country-list" data-country-list>${rows}</ul>
    <p class="country-empty nord-empty-match" data-country-empty hidden>No matching countries or servers.</p>
  </div>`;
}

/** Legacy list kept for the non-console Home country panel. */
export function countryList(provider: Provider, busy: boolean): string {
  const current = provider.preferredCountry ?? '';
  const countries = Array.from(new Set(Object.values(provider.serverCountries ?? {})))
    .sort((a, b) => countryName(a).localeCompare(countryName(b)));
  const rows = [
    `<li><button type="button" class="country-row" data-action="pick-country" data-country="" aria-pressed="${current === ''}" ${busy ? 'disabled' : ''}><span class="country-flag" aria-hidden="true">${globeIcon()}</span><span class="country-name">Fastest</span><span class="country-code">ANY</span></button></li>`,
    ...countries.map(code => `<li><button type="button" class="country-row" data-action="pick-country" data-country="${esc(code)}" aria-pressed="${code === current}" ${busy ? 'disabled' : ''}><span class="country-flag" aria-hidden="true">${flagImage(code)}</span><span class="country-name">${esc(countryName(code))}</span><span class="country-code">${esc(code)}</span></button></li>`),
  ].join('');
  return `<div class="country-picker" data-country-picker>
    <label class="country-search-label" for="country-search">Search locations</label>
    <input id="country-search" class="country-search" type="search" data-country-search placeholder="Search countries" autocomplete="off" ${busy ? 'disabled' : ''}>
    <ul class="country-list" data-country-list>${rows}</ul>
    <p class="country-empty" data-country-empty hidden>No matching countries.</p>
  </div>`;
}

export function connectionControls(providers: Provider[], selected: string, busy: boolean, connected: boolean): string {
  const provider = providers.find(item => item.id === selected);
  if (!provider) return '';
  const disabled = busy ? 'disabled' : '';
  const selector = providers.length > 1 ? `
    <label for="server-provider">Connection controls</label>
    <select id="server-provider" ${disabled}>
      ${providers.map(item => `<option value="${esc(item.id)}" ${item.id === selected ? 'selected' : ''}>${esc(item.name)}</option>`).join('')}
    </select>` : '';
  const hint = provider.capabilities?.countrySelection
    ? 'Pick a country in the Overview to pin this provider to its installed exits. Saving keeps the current connection; automatic recovery can move to another exit in that country. Automatic allows every installed country.'
    : provider.capabilities?.reconnect
      ? 'This connection chooses its endpoint automatically.'
      : 'No installed server inventory is available for this connection.';
  return `<div class="home-server-controls">${selector}<p class="server-current">${esc(provider.name)} · Current: ${esc(provider.server || 'Unknown')}</p><p class="muted server-hint">${hint}</p></div>`;
}

void flagBadge;
