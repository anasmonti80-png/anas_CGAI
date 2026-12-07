import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeCoverageReport, assessCoverage } from '../lib/coverage-gaps.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/coverage-gaps/reports.json', import.meta.url), 'utf8')).reports;
const NOW = Date.parse('2026-12-01T00:00:00Z');
const run = r => assessCoverage(normalizeCoverageReport(r, NOW), NOW);

test('CG-234 coverage is measured per telemetry type per site, with blind assets and their reasons', () => {
  const [hq, br] = F().map(run);
  assert.deepEqual([hq.percent, hq.coverage_index, hq.coverage_band, hq.score_cap], [{ agent: 75, flow: 100, dns: 100, identity: 50, firewall: 100 }, 85, 'broad-coverage', 1000]);
  assert.deepEqual([hq.stale_assets, hq.blind_assets, hq.reasons], [['fixture-printer-1'], [], { 'agent-not-supported': 1 }]);
  assert.deepEqual([br.percent.agent, br.coverage_index, br.coverage_band, br.score_cap], [33, 20, 'low-coverage', 400]);
  assert.deepEqual(br.blind_assets, [{ asset_ref: 'fixture-br-cam-1', reason: 'no-span-or-tap' }]);
  const blind = F()[1]; blind.assets[1].no_visibility_reason = null; assert.throws(() => normalizeCoverageReport(blind, NOW), /coverage_blind_asset_needs_reason/);
});

test('CG-234 weak data coverage caps the displayed security score', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Coverage', stale_seconds: 86400 });
  const ing = (reports, tag) => d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: reports.map((r, i) => ({ event_id: `cov-${tag}-${i}`, kind: 'visibility.coverage_report', observed_at: new Date(NOW).toISOString(), asset: { external_id: `site:${r.site_ref}`, hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details: r })) });
  const before = d.dashboard(); assert.equal(before.security_score_coverage_cap, null);
  ing(F(), 'a'); const v = d.coverageGaps();
  assert.deepEqual([v.sites[0].site_ref, v.overall.assets, v.overall.coverage_index, v.overall.score_cap], ['fixture-branch', 7, 57, 700]);
  const dash = d.dashboard(); assert.ok(dash.security_score <= 700); assert.equal(dash.security_score_coverage_cap.cap, 700); assert.ok(dash.security_score_uncapped >= dash.security_score);
  assert.match(v.claim_ar, /لا تُعرض درجة عالية فوق أدلة ضعيفة/);
});
