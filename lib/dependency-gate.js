// CG-221 Open-source maintenance and license gate. Every runtime dependency, externally invoked tool and studied-only
// project is listed in a versioned register (docs/supply-chain/dependencies.json) with its SPDX license, whether a
// SECURITY policy exists, maintenance (archived, last release, releases in the last 12 months), known open CVEs with the
// date and source of the check, an optional OpenSSF Scorecard result, how CyberGuard uses it and whether CyberGuard
// redistributes it. Missing or stale evidence is reported as a gap, never filled in. Studying a tool never permits
// redistributing it or copying its protected features: studied-only entries must state both as not allowed.
// Every package.json dependency must be in the register, and a pinned version listed in a CG-219 compromise is blocked.
import fs from 'node:fs';
import { ADVISORIES } from './supply-chain-incident.js';

export const USAGE = ['bundled', 'invoked-externally', 'test-only', 'studied-only'];
const PERMISSIVE = ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'CC0-1.0', '0BSD', 'Zlib', 'BlueOak-1.0.0'];
const WEAK_COPYLEFT = ['MPL-2.0', 'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0-only', 'LGPL-3.0-or-later', 'EPL-2.0'];
const STRONG_COPYLEFT = ['GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later', 'AGPL-3.0-only', 'AGPL-3.0-or-later'];
const NON_COMMERCIAL = ['CC-BY-NC-SA-4.0', 'CC-BY-NC-4.0', 'LicenseRef-NPSL', 'LicenseRef-proprietary'];
export const licenseCategory = l => PERMISSIVE.includes(l) ? 'permissive' : WEAK_COPYLEFT.includes(l) ? 'weak-copyleft' : STRONG_COPYLEFT.includes(l) ? 'strong-copyleft' : NON_COMMERCIAL.includes(l) ? 'restricted' : 'unknown';
const DAY = 86_400_000;
const age = (d, now) => d ? Math.floor((now - Date.parse(d)) / DAY) : null;

export function assessDependency(e, now = Date.now()) {
  const gaps = [], blocks = [], reviews = [];
  const cat = licenseCategory(e.license);
  if (cat === 'unknown') gaps.push('license-unknown');
  if (e.redistributed && (cat === 'strong-copyleft' || cat === 'restricted' || cat === 'unknown')) blocks.push('license-forbids-redistribution');
  if (e.redistributed && cat === 'weak-copyleft') reviews.push('weak-copyleft-obligations');
  if (e.usage === 'studied-only' && (e.redistributed || e.feature_copy_allowed !== false)) blocks.push('studied-only-must-not-be-redistributed-or-copied');
  if (e.security_policy?.present === true) {} else if (e.security_policy?.present === false) reviews.push('no-security-policy'); else gaps.push('security-policy-unchecked');
  const m = e.maintenance || {}, lastAge = age(m.last_release_at, now);
  if (m.archived === true) (e.usage === 'bundled' ? blocks : reviews).push('archived');
  if (lastAge === null || !Number.isInteger(m.releases_last_12_months)) gaps.push('maintenance-unchecked');
  else if (lastAge > 365 || m.releases_last_12_months === 0) reviews.push('no-release-in-12-months');
  const c = e.cves || {}, cveAge = age(c.checked_at, now);
  if (cveAge === null || !Number.isInteger(c.open_known)) gaps.push('cve-unchecked'); else if (cveAge > 90) gaps.push('cve-check-stale');
  if (Number.isInteger(c.open_known) && c.open_known > 0) (e.usage === 'bundled' ? blocks : reviews).push('open-known-cves');
  if (e.scorecard && Number.isFinite(e.scorecard.score) && e.scorecard.score < 5) reviews.push('low-scorecard');
  for (const adv of ADVISORIES) for (const comp of adv.components) if (comp.tool === e.source && e.pinned_version && comp.affected(e.pinned_version)) blocks.push(`compromised-version:${adv.id}`);
  const gate = blocks.length ? 'blocked' : gaps.length ? 'evidence-missing' : reviews.length ? 'review' : 'pass';
  return { ...e, license_category: cat, gate, blocks, reviews, gaps, last_release_age_days: lastAge, cve_check_age_days: cveAge };
}

export function assessRegister(reg, pkg, now = Date.now()) {
  const entries = (reg?.entries || []).map(e => assessDependency(e, now));
  const declared = Object.keys({ ...(pkg?.dependencies || {}), ...(pkg?.optionalDependencies || {}), ...(pkg?.peerDependencies || {}) });
  const unregistered = declared.filter(n => !entries.some(e => e.package === n));
  const count = g => entries.filter(e => e.gate === g).length;
  return { schema_version: reg?.schema_version || null, reviewed_at: reg?.reviewed_at || null, entries, unregistered_dependencies: unregistered,
    runtime_dependency_count: declared.length, counts: { total: entries.length, blocked: count('blocked') + unregistered.length, evidence_missing: count('evidence-missing'), review: count('review'), pass: count('pass') },
    release_gate: unregistered.length || count('blocked') ? 'blocked' : 'not-blocked' };
}

export function validateDependencyRegister(reg) {
  const errors = [], ids = new Set();
  if (reg?.schema_version !== 'cg.dependency-register/1') errors.push('schema_version');
  for (const e of reg?.entries || []) {
    if (!/^D-\d{3}$/.test(e.id) || ids.has(e.id)) errors.push(`${e.id}: id must be unique D-NNN`); ids.add(e.id);
    if (!USAGE.includes(e.usage)) errors.push(`${e.id}: usage`);
    if (typeof e.name !== 'string' || !/^https:\/\//.test(e.repository || '')) errors.push(`${e.id}: name and https repository`);
    if (typeof e.license !== 'string') errors.push(`${e.id}: license`);
    if (typeof e.redistributed !== 'boolean' || typeof e.feature_copy_allowed !== 'boolean') errors.push(`${e.id}: redistributed and feature_copy_allowed must be explicit`);
  }
  return errors;
}

export const loadRegister = () => JSON.parse(fs.readFileSync(new URL('../docs/supply-chain/dependencies.json', import.meta.url), 'utf8'));
export const loadPackage = () => JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
