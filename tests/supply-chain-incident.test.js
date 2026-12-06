import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeToolUsage, assessToolUse, ADVISORIES } from '../lib/supply-chain-incident.js';

const INV = () => JSON.parse(fs.readFileSync(new URL('./fixtures/supply-chain-ir/tool-usage.json', import.meta.url), 'utf8'));
const uses = d => normalizeToolUsage(d).uses.map(assessToolUse);

test('CG-219 a tool use is potentially exposed only for an affected mutable reference run inside the window and stays open until full rotation and an indicator audit', () => {
  const [action, setup, image, legacy] = uses(INV());
  assert.equal(action.exposure, 'potentially-exposed'); assert.equal(action.advisories[0].cve, 'CVE-2026-33634'); assert.equal(action.advisories[0].run_time, 'inside-window');
  assert.deepEqual([action.rotation_state, action.audit_state, action.response_open, action.severity], ['rotation-partial', 'indicator-audit-required', true, 'critical']);
  assert.deepEqual(action.control_gaps, ['pin-actions-by-sha', 'verify-signatures', 'verify-provenance']);
  assert.deepEqual([setup.pinning, setup.exposure, setup.severity], ['pinned-commit', 'no-advisory-match', 'medium'], 'an action pinned by commit SHA is not matched by tag');
  assert.deepEqual([image.pinning, image.exposure, image.control_gaps, image.severity], ['pinned-digest', 'no-advisory-match', [], 'info']);
  assert.deepEqual([legacy.exposure, legacy.advisories[0].run_time, legacy.rotation_state, legacy.severity], ['potentially-exposed', 'unknown', 'rotation-required', 'high'], 'an unknown run time is not assumed safe');
  const done = INV(); done.uses[0].rotation = { completed_at: '2026-03-21T09:00:00Z', rotated: 6, evidence_ref: 'fixture:rotation' };
  done.uses[0].indicator_audit = { result: 'no-indicators-found', checked_at: '2026-03-22T09:00:00Z', evidence_ref: 'fixture:audit' };
  const closed = uses(done)[0]; assert.deepEqual([closed.rotation_state, closed.response_open], ['rotation-complete', false]);
  const early = INV(); early.uses[0].rotation = { completed_at: '2026-03-19T19:00:00Z', rotated: 6, evidence_ref: 'fixture:rotation' };
  assert.equal(uses(early)[0].rotation_state, 'rotated-before-window-end', 'credentials rotated during the window may already be stolen again');
  const outside = INV(); outside.uses[0].first_run_at = '2026-03-25T00:00:00Z'; outside.uses[0].last_run_at = '2026-03-26T00:00:00Z';
  assert.equal(uses(outside)[0].exposure, 'no-advisory-match');
  const safe = INV(); safe.uses[0].reference = '0.35.0'; assert.equal(uses(safe)[0].exposure, 'no-advisory-match');
  const docker = INV(); Object.assign(docker.uses[2], { image_digest: null, registry: 'docker.io', reference: '0.69.5', first_run_at: '2026-03-22T20:00:00Z', last_run_at: '2026-03-22T20:00:00Z' });
  assert.equal(uses(docker)[2].exposure, 'potentially-exposed', 'Docker Hub tags 0.69.5 and 0.69.6 were affected');
});

test('CG-219 the registry is dated and sourced and the inventory rejects malformed pins and run windows', () => {
  assert.equal(ADVISORIES[0].published, '2026-03-21'); assert.ok(ADVISORIES[0].url.endsWith('GHSA-69fq-xp46-6x23')); assert.deepEqual(ADVISORIES[0].indicators.ips, ['45.148.10.212']);
  const bad = INV(); bad.uses[1].commit_sha = 'v0.2.6'; assert.throws(() => normalizeToolUsage(bad), /invalid_tool_use_commit_sha/);
  const win = INV(); win.uses[0].first_run_at = '2026-03-20T00:00:00Z'; assert.throws(() => normalizeToolUsage(win), /invalid_tool_use_run_window/);
  const extra = INV(); extra.uses[0].credential_value = 'x'; assert.throws(() => normalizeToolUsage(extra), /unknown_tool_use_0_field/);
});

test('CG-219 the domain raises one alert per open response and reports advisories, controls and uses', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString());
  const src = d.createSource('a', { name: 'CI inventory', stale_seconds: 86400 });
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: 'inv-219', kind: 'devsecops.tool_usage', observed_at: new Date().toISOString(), asset: { external_id: 'ci:fixture', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: INV() }] });
  const alerts = s.all("SELECT severity FROM alerts WHERE rule_id='CG-SUPPLY-CHAIN-219'").map(a => a.severity).sort();
  assert.deepEqual(alerts, ['critical', 'high']);
  const v = d.supplyChainIncidents(); assert.deepEqual([v.counts.uses, v.counts.exposed, v.counts.response_open, v.counts.mutable], [4, 2, 2, 2]);
  assert.equal(v.controls.length, 5); assert.equal(v.execution_allowed, false); assert.match(v.claim_ar, /CVE-2026-33634/);
});
