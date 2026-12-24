import type { Provider } from './controller';

function esc(value: string): string {
  return value.replace(/[&<>"']/g, character =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]!));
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
    const pin = provider.preferredCountry;
    controls = `<p class="muted server-hint">Country pin: ${pin ? esc(pin) : 'Automatic · any country'} · pick a country chip in the top bar.</p>`;
  } else {
    const hint = provider.capabilities?.reconnect
      ? 'This connection chooses its endpoint automatically.'
      : 'No installed server inventory is available for this connection.';
    controls = `<p class="muted server-hint">${hint}</p>`;
  }
  return `<div class="home-server-controls">${selector}<p class="server-current">${esc(provider.name)} · Current: ${esc(provider.server || 'Unknown')}</p>${controls}</div>`;
}
