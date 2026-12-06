import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { assessLegacyIsolation } from '../lib/legacy-isolation.js';

const F = () => JSON.parse(fs.readFileSync(new URL('./fixtures/legacy/legacy.json', import.meta.url), 'utf8'));
const NOW = Date.parse('2026-12-01T00:00:00Z');

test('CG-231 a legacy asset gets six compensating measures and a residual risk that is never green', () => {
  const { compatibility, controls } = F();
  const full = assessLegacyIsolation({ compatibility, controls, appUserMode: 'enforced' }, NOW);
  assert.deepEqual([full.legacy_reasons, full.residual_risk, full.missing_or_unknown, full.green_status_allowed], [['support-end-of-support', 'agent-unsupported'], 'reduced-not-eliminated', [], false]);
  assert.match(full.residual_statement, /do not remove it/); assert.ok(full.measures.every(m => m.state === 'in-place' && m.proposal === null));
  const noAllow = assessLegacyIsolation({ compatibility, controls, appUserMode: 'audit' }, NOW);
  assert.deepEqual([noAllow.residual_risk, noAllow.partial, noAllow.measures.find(m => m.measure === 'allowlist').proposal_ar.length > 0], ['medium', ['allowlist'], true]);
  const bare = assessLegacyIsolation({ compatibility }, NOW);
  assert.deepEqual([bare.residual_risk, bare.missing_or_unknown.length], ['high', 6]);
  const overdue = assessLegacyIsolation({ compatibility, controls: { ...controls, migration: { ...controls.migration, due_at: '2026-06-01T00:00:00.000Z' } }, appUserMode: 'enforced' }, NOW);
  assert.deepEqual([overdue.roadmap_overdue, overdue.residual_risk, overdue.missing_or_unknown], [true, 'medium', ['replacement_roadmap']]);
  const open = assessLegacyIsolation({ compatibility, controls: { ...controls, network_segmentation: { ...controls.network_segmentation, status: 'not-enforced' } }, appUserMode: 'enforced' }, NOW);
  assert.equal(open.residual_risk, 'high');
  assert.equal(assessLegacyIsolation({ compatibility: { ...compatibility, support_state: 'vendor-supported', agent: { status: 'available', reason: 'ok' } } }, NOW), null);
});

test('CG-231 the domain lists legacy and agentless assets from compatibility, lifecycle, controls and app control evidence', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date(NOW).toISOString());
  const src = d.createSource('a', { name: 'Legacy', stale_seconds: 86400 }), { compatibility, controls } = F();
  const asset = id => ({ external_id: id, hostname: id, os_family: 'windows', device_type: 'server', addresses: [] }), at = new Date(NOW).toISOString();
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [
    { event_id: 'l1', kind: 'asset.compatibility', observed_at: at, asset: asset('fixture-legacy-1'), details: compatibility },
    { event_id: 'l2', kind: 'asset.compensating_controls', observed_at: at, asset: asset('fixture-legacy-1'), details: controls },
    { event_id: 'l3', kind: 'asset.compatibility', observed_at: at, asset: asset('fixture-legacy-2'), details: { ...compatibility, profile: 'legacy-network-device' } },
    { event_id: 'l4', kind: 'asset.compatibility', observed_at: at, asset: asset('fixture-modern'), details: { ...compatibility, support_state: 'vendor-supported', agent: { status: 'available', reason: 'Synthetic agent' } } }] });
  const v = d.legacyIsolation(); assert.deepEqual([v.counts.legacy_assets, v.counts.high, v.counts.medium], [2, 1, 1]);
  assert.equal(v.items[0].asset.hostname, 'fixture-legacy-2'); assert.equal(v.green_status_allowed, false); assert.match(v.claim_ar, /لا يُعرض الأصل أبدًا كملتزم أو أخضر/);
});
