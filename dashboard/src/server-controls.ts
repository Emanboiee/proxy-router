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

export function connectionControls(providers: Provider[], selected: string, busy: boolean, connected: boolean): string {
  const provider = providers.find(item => item.id === selected);
  if (!provider) return '';
  const disabled = busy ? 'disabled' : '';
  const selector = providers.length > 1 ? `
    <label for="server-provider">Connection controls</label>
    <select id="server-provider" ${disabled}>
      ${providers.map(item => `<option value="${esc(item.id)}" ${item.id === selected ? 'selected' : ''}>${esc(item.name)}</option>`).join('')}
    </select>` : '';
  let controls: string;
  if (provider.capabilities?.countrySelection) {
    const current = provider.preferredCountry ?? '';
    const countries = Array.from(new Set(Object.values(provider.serverCountries ?? {}))).sort((a, b) => countryName(a).localeCompare(countryName(b)));
    const options = [
      `<option value="">Automatic · router chooses</option>`,
      ...countries.map(code => `<option value="${esc(code)}" ${code === current ? 'selected' : ''}>${countryFlag(code)} ${esc(countryName(code))} (${esc(code)})</option>`),
    ].join('');
    controls = `
      <label for="preferred-country">Country</label>
      <div class="server-preference-row">
        <select id="preferred-country" ${disabled}>${options}</select>
      </div>
      <p class="muted server-hint">Picking a country pins this provider to its installed exits. Saving keeps the current connection; automatic recovery can move to another exit in that country. Automatic allows every installed country.</p>`;
  } else {
    const hint = provider.capabilities?.reconnect
      ? 'This connection chooses its endpoint automatically.'
      : 'No installed server inventory is available for this connection.';
    controls = `<p class="muted server-hint">${hint}</p>`;
  }
  return `<div class="home-server-controls">${selector}<p class="server-current">${esc(provider.name)} · Current: ${esc(provider.server || 'Unknown')}</p>${controls}</div>`;
}
