/** Small inline icon + local circle-flag image helpers (no emoji logos). */

export function flagImage(code: string, className = ''): string {
  if (!/^[A-Z]{2}$/.test(code)) return globeIcon(className);
  const extra = className ? ` ${className}` : '';
  return `<img class="flag-img${extra}" src="/flags/${code.toLowerCase()}.svg" alt="" width="24" height="24" decoding="async">`;
}

export function globeIcon(className = ''): string {
  const extra = className ? ` ${className}` : '';
  return `<svg class="ui-icon globe-icon${extra}" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3.4 9h17.2M3.4 15h17.2"/></svg>`;
}

export function searchIcon(className = ''): string {
  const extra = className ? ` ${className}` : '';
  return `<svg class="ui-icon${extra}" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.2 4.2"/></svg>`;
}

export function refreshIcon(className = ''): string {
  const extra = className ? ` ${className}` : '';
  return `<svg class="ui-icon${extra}" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 1 0-2.3 6.3"/><path d="M20 4.5V11h-6.5"/></svg>`;
}

export const expandIcon = `<svg class="ui-icon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 14v6h6M20 10V4h-6M20 4l-7 7M4 20l7-7"/></svg>`;

export const collapseIcon = `<svg class="ui-icon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 4v6H4M14 20v-6h6M4 4l6 6M20 20l-6-6"/></svg>`;
