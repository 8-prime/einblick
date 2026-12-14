export const formatNumber = (n = 0) => new Intl.NumberFormat('en', { notation: n >= 1000000 ? 'compact' : 'standard', maximumFractionDigits: 1 }).format(n);
export const formatBytes = (n = 0) => n >= 1e9 ? `${(n / 1e9).toFixed(2)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1000 ? `${(n / 1000).toFixed(1)} kB` : `${n} B`;
export const percentage = (n, total) => total > 0 ? `${(100 * n / total).toFixed(1)}%` : '0%';

// Preserve unknown/untracked groups when limiting a ranking. All displayed
// shares use the aggregate total, including traffic outside retained sources.
export function rankingRows(rows, metric, limit = 8) {
  const special = new Set(['unknown', 'untracked', 'other', 'none']);
  const known = rows.filter(row => !special.has(row.key)).sort((a, b) => b[metric] - a[metric] || a.key.localeCompare(b.key));
  const tail = [...known.slice(limit), ...rows.filter(row => row.key === 'other')];
  const other = tail.reduce((sum, row) => ({key: 'other', label: 'Other tracked groups', packets: sum.packets + row.packets, bytes: sum.bytes + row.bytes}), {key: 'other', label: 'Other tracked groups', packets: 0, bytes: 0});
  return [...known.slice(0, limit), ...(other[metric] > 0 ? [other] : []), ...rows.filter(row => special.has(row.key) && row.key !== 'other')].filter(row => row[metric] > 0);
}

export function liveCountries(snapshot) {
  const totals = snapshot?.session_totals || {packets: 0, bytes: 0};
  const groups = new Map();
  let trackedPackets = 0, trackedBytes = 0, mappedPackets = 0;
  for (const source of snapshot?.sources || []) {
    const key = source.ip_info?.country_code || 'unknown';
    const group = groups.get(key) || {key, label: source.ip_info?.country || source.ip_info?.country_code || 'Country unavailable', packets: 0, bytes: 0};
    group.packets += source.packets; group.bytes += source.bytes;
    trackedPackets += source.packets; trackedBytes += source.bytes;
    if (key !== 'unknown') mappedPackets += source.packets;
    groups.set(key, group);
  }
  groups.set('untracked', {key: 'untracked', label: 'Other / untracked sources', packets: Math.max(0, totals.packets - trackedPackets), bytes: Math.max(0, totals.bytes - trackedBytes)});
  return {rows: [...groups.values()], totals, mappedPackets};
}

// Groups live sources and recent detections by ISO country code for the origin
// map. Sources without a country stay out of the map but count toward `unmapped`.
export function originsByCountry(snapshot) {
  const countries = new Map();
  const entry = (code, name) => {
    if (!countries.has(code)) countries.set(code, {code, name: name || code, packets: 0, bytes: 0, sources: [], signals: []});
    return countries.get(code);
  };
  let unmapped = 0;
  for (const source of snapshot?.sources || []) {
    const code = source.ip_info?.country_code;
    if (!code) { unmapped += source.packets; continue; }
    const country = entry(code, source.ip_info.country);
    country.packets += source.packets; country.bytes += source.bytes;
    country.sources.push(source);
  }
  const signals = [...(snapshot?.detections || [])].reverse();
  for (const signal of signals) {
    const code = signal.ip_info?.country_code;
    if (code) entry(code, signal.ip_info.country).signals.push(signal);
  }
  for (const country of countries.values()) country.sources.sort((a, b) => b.packets - a.packets);
  return {countries, signals, unmapped, totals: snapshot?.session_totals || {packets: 0, bytes: 0}};
}

// Five-step log scale between the quietest and busiest country: traffic is
// heavy-tailed, so a linear scale would leave all but the top country looking
// empty. Zero means no traffic at all.
export function intensityStep(value, min, max, steps = 5) {
  if (!(value > 0) || !(max > 0)) return 0;
  const low = Math.log(Math.max(1, Math.min(min, value))), high = Math.log(Math.max(1, max));
  if (high <= low) return steps;
  return Math.min(steps, 1 + Math.floor((Math.log(Math.max(1, value)) - low) / (high - low) * steps));
}
