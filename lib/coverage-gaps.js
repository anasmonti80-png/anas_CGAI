// CG-234 Coverage gap dashboard. Per site or network, an offline report lists each asset and which telemetry covers it:
// endpoint agent, flow source, DNS logs, identity logs and firewall logs, the last event time and, when nothing covers
// it, the reason. Coverage percentages are computed per telemetry type. Weak data coverage caps any security score that
// is displayed: a high score is never shown on top of thin evidence.
import { fail, object, choice, text, timestamp } from './common.js';

export const TELEMETRY = ['agent', 'flow', 'dns', 'identity', 'firewall'];
export const REASONS = ['agent-not-supported', 'agent-not-deployed', 'no-span-or-tap', 'no-log-forwarding', 'no-authorization', 'outage', 'out-of-scope'];
export const CAPS = Object.freeze([{ below: 50, cap: 400, band: 'low-coverage' }, { below: 80, cap: 700, band: 'partial-coverage' }]);
const DAY = 86_400_000;

export function normalizeCoverageReport(d, now = Date.now()) {
  object(d, ['site_ref', 'network_ref', 'assets'], 'details');
  fail(Array.isArray(d.assets) && d.assets.length >= 1 && d.assets.length <= 5000, 400, 'invalid_coverage_assets');
  const assets = d.assets.map(a => {
    object(a, ['asset_ref', ...TELEMETRY, 'last_event_at', 'no_visibility_reason'], 'coverage_asset');
    const out = { asset_ref: text(a.asset_ref, 'coverage_asset_ref', 200) };
    for (const t of TELEMETRY) { fail(typeof a[t] === 'boolean', 400, `invalid_coverage_${t}`); out[t] = a[t]; }
    out.last_event_at = a.last_event_at === null ? null : timestamp(a.last_event_at, 'coverage_last_event_at', now);
    out.no_visibility_reason = a.no_visibility_reason === null ? null : choice(a.no_visibility_reason, REASONS, 'coverage_reason');
    fail(TELEMETRY.some(t => out[t]) || out.no_visibility_reason, 400, 'coverage_blind_asset_needs_reason');
    return out;
  });
  fail(new Set(assets.map(a => a.asset_ref)).size === assets.length, 400, 'duplicate_coverage_asset');
  return { site_ref: text(d.site_ref, 'coverage_site', 200), network_ref: text(d.network_ref, 'coverage_network', 100), assets };
}

export function assessCoverage(r, now = Date.now()) {
  const n = r.assets.length, pct = t => Math.round(r.assets.filter(a => a[t]).length / n * 100);
  const percent = Object.fromEntries(TELEMETRY.map(t => [t, pct(t)]));
  const stale = r.assets.filter(a => a.last_event_at && (now - Date.parse(a.last_event_at)) / DAY > 1).map(a => a.asset_ref);
  const blind = r.assets.filter(a => !TELEMETRY.some(t => a[t])).map(a => ({ asset_ref: a.asset_ref, reason: a.no_visibility_reason }));
  const coverage_index = Math.round(TELEMETRY.reduce((s, t) => s + percent[t], 0) / TELEMETRY.length);
  const reasons = {}; for (const a of r.assets) if (a.no_visibility_reason) reasons[a.no_visibility_reason] = (reasons[a.no_visibility_reason] || 0) + 1;
  const last = r.assets.map(a => a.last_event_at).filter(Boolean).sort().at(-1) || null;
  return { ...r, assets_total: n, percent, coverage_index, blind_assets: blind, stale_assets: stale, reasons, last_event_at: last, ...scoreCap(coverage_index) };
}

export function scoreCap(coverageIndex) {
  const c = CAPS.find(x => coverageIndex < x.below);
  return c ? { score_cap: c.cap, coverage_band: c.band } : { score_cap: 1000, coverage_band: 'broad-coverage' };
}
