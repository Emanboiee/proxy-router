import type { Provider } from './controller';

function esc(value: string): string {
  return value.replace(/[&<>"']/g, character =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]!));
}

function countryName(code: string): string {
  try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(code) ?? code; }
  catch { return code; }
}

function countryFlag(code: string): string {
  return /^[A-Z]{2}$/.test(code)
    ? String.fromCodePoint(...[...code].map(character => 0x1F1E6 + character.charCodeAt(0) - 65))
    : '';
}

export function countryList(provider: Provider, busy: boolean): string {
  const current = provider.preferredCountry ?? '';
  const countries = Array.from(new Set(Object.values(provider.serverCountries ?? {})))
    .sort((a, b) => countryName(a).localeCompare(countryName(b)));
  const rows = [
    `<li><button type="button" class="country-row" data-action="pick-country" data-country="" aria-pressed="${current === ''}" ${busy ? 'disabled' : ''}><span class="country-flag" aria-hidden="true">🌐</span><span class="country-name">Automatic</span><span class="country-code">ANY</span></button></li>`,
    ...countries.map(code => `<li><button type="button" class="country-row" data-action="pick-country" data-country="${esc(code)}" aria-pressed="${code === current}" ${busy ? 'disabled' : ''}><span class="country-flag" aria-hidden="true">${countryFlag(code)}</span><span class="country-name">${esc(countryName(code))}</span><span class="country-code">${esc(code)}</span></button></li>`),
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
