import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { ThreatIntelligence, MAX_VALIDITY_DAYS } from '../lib/threat-intelligence.js';

const NOW = Date.parse('2026-11-20T10:00:00.000Z'), day = 86400000, iso = ms => new Date(ms).toISOString();
function fixture(t) {
  const s = new Store(':memory:'); t.after(() => s.close()); let now = NOW; const clock = () => now;
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'admin-1', 'admin-1', 'fixture-not-a-password-hash', 'admin', iso(NOW));
  const ti = new ThreatIntelligence(s, { clock }), d = new Domain(s, { clock });
  const add = (over = {}) => ti.add('admin-1', { type: 'ipv4', value: '93.184.216.34', source_name: 'Verified CERT', source_ref: 'https://cert.example/a/247', published_at: iso(NOW - day), observed_at: iso(NOW - 2 * day), expires_at: iso(NOW + 400 * day), confidence: 90, redistribution_rights: 'permitted', source_verified: true, ...over });
  return { s, ti, d, add, advance: ms => { now += ms; } };
}

test('CG-247 each indicator keeps its observation time and a validity bounded by a per-type maximum', t => {
  const { ti, add, advance } = fixture(t);
  const x = add();
  assert.deepEqual([x.observed_at, x.validity_capped, x.effective_expires_at, x.current], [iso(NOW - 2 * day), true, iso(NOW - 2 * day + MAX_VALIDITY_DAYS.ipv4 * day), true]);
  assert.throws(() => add({ observed_at: iso(NOW) }), /indicator_observed_after_publication/);
  const h = add({ type: 'sha256', value: 'a'.repeat(64), expires_at: iso(NOW + 30 * day) });
  assert.equal(h.validity_capped, false, 'a shorter feed expiry is kept');
  const legacy = add({ type: 'domain', value: 'legacy.example', observed_at: null });
  assert.equal(legacy.observed_at, null); assert.equal(legacy.effective_expires_at, iso(NOW - day + MAX_VALIDITY_DAYS.domain * day), 'without observation the publication date anchors validity');
  advance(29 * day); assert.equal(ti.get(x.id).current, false, 'the address no longer counts after 30 days from observation, although the feed said 400');
  const v = ti.hygiene(); assert.deepEqual([v.counts.indicators, v.counts.expired, v.counts.observation_time_missing, v.counts.validity_capped, v.policy.auto_block], [3, 1, 1, 2, false]);
});

test('CG-247 a block is weighed against false positives and one feed is never enough', t => {
  const { s, ti, d, add } = fixture(t);
  const one = add();
  let a = ti.blockAssessment(one.id);
  assert.deepEqual([a.recommendation, a.false_positive_risk, a.auto_block_allowed, a.action_created], ['monitor-and-investigate', 'high', false, false]);
  assert.match(a.factors.find(f => f.factor === 'corroboration').detail, /^1 independent/);
  add({ source_name: 'Second verified CERT', source_ref: 'https://cert2.example/b/247' });
  a = ti.blockAssessment(one.id); assert.deepEqual([a.recommendation, a.false_positive_risk], ['eligible-for-block-proposal', 'low']);
  assert.match(a.next_step, /independent approval/);
  // Our own assets already talk to it: blocking would cut them off.
  const src = d.createSource('admin-1', { name: 'Synthetic flows', stale_seconds: 3600 });
  d.ingest('admin-1', src.id, { schema_version: 'cg.telemetry/1', events: Array.from({ length: 5 }, (_, i) => ({ event_id: `f-${i}`, kind: 'asset.observed', observed_at: iso(NOW - 3600000), asset: { external_id: `ws-${i}`, hostname: `WS-${i}`, os_family: 'windows', device_type: 'workstation', addresses: ['93.184.216.34'] } })) });
  a = ti.blockAssessment(one.id); assert.equal(a.factors.find(f => f.factor === 'local-prevalence').risk, 'high'); assert.equal(a.recommendation, 'monitor-and-investigate');
  for (const [over, factor] of [[{ value: '10.1.2.3' }, 'reserved-address'], [{ type: 'domain', value: 'cdn.login.microsoft.com' }, 'shared-infrastructure']]) {
    const x = add(over); add({ ...over, source_name: 'Second verified CERT', source_ref: 'https://cert2.example/b/247' });
    const r = ti.blockAssessment(x.id); assert.equal(r.recommendation, 'do-not-block', factor); assert.ok(r.factors.some(f => f.factor === factor && f.risk === 'blocking'), factor);
  }
  const weak = add({ value: '93.184.216.35', source_verified: false, confidence: 40 }); assert.equal(ti.blockAssessment(weak.id).recommendation, 'monitor-and-investigate');
  assert.equal(s.get('SELECT COUNT(*) n FROM actions').n, 0, 'no assessment creates an action');
  assert.match(ti.hygiene().claim_ar, /لا يمنع شيئًا/);
});
