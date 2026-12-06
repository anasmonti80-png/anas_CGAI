import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { shapes, buildQueue, STATEMENT } from '../lib/unknown-behavior.js';

const NOW = Date.parse('2026-12-01T12:00:00.000Z'), day = n => new Date(NOW - n * 86400000).toISOString();

test('CG-252 behavior shapes group repeated activity, and a process tree gives one shape per process with its parent', () => {
  assert.deepEqual(shapes('auth.failed', { protocol: 'ssh', account: 'root', source_ip: '198.51.100.1' }), ['protocol=ssh account=root']);
  assert.deepEqual(shapes('endpoint.process_causality', { processes: [{ process_id: '1', image_path: 'C:\\Windows\\explorer.exe', signer: { status: 'valid' } }, { process_id: '2', parent_process_id: '1', image_path: 'C:\\Users\\a\\x.EXE', signer: { status: 'unsigned' } }] }),
    ['image=explorer.exe parent=- signer=valid', 'image=x.exe parent=explorer.exe signer=unsigned']);
  assert.deepEqual(shapes('asset.observed', {}), [], 'posture and inventory kinds are not behavior');
  const row = (id, asset, at, account, alerted = false) => ({ event_id: id, asset_id: asset, kind: 'auth.failed', observed_at: at, details: { protocol: 'ssh', account }, alerted });
  const q = buildQueue([row('b1', 'A', day(20), 'root'), row('w1', 'A', day(1), 'root'), row('w2', 'A', day(1), 'deploy'), row('w3', 'A', day(2), 'deploy'), row('w4', 'A', day(1), 'svc', true), row('n1', 'B', day(1), 'deploy'), row('old', 'A', day(60), 'ancient')], { now: NOW });
  assert.deepEqual(q.items.map(i => [i.asset_id, i.shape, i.events, i.baseline, i.other_assets_with_shape]).sort(), [['A', 'protocol=ssh account=deploy', 2, 'available', 1], ['B', 'protocol=ssh account=deploy', 1, 'insufficient', 1]]);
  assert.ok(q.items.every(i => i.classification === 'behavioral-anomaly' && i.confidence === 'low' && i.raises_alert === false && i.enrichment_requests.length >= 2));
  assert.ok(!/malicious|attack|compromis|threat actor/i.test(STATEMENT.en) && /not a known threat/.test(STATEMENT.en));
});

test('CG-252 unmatched new activity is queued without an alert, alerted activity is not, and a person reviews each entry', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => NOW });
  for (const [u, role] of [['analyst', 'analyst'], ['admin1', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, day(100));
  const src = d.createSource('admin1', { name: 'Auth', stale_seconds: 86400 }), asset = { external_id: 'srv', hostname: 'srv', os_family: 'linux', device_type: 'server', addresses: [] };
  const ev = (id, at, account) => ({ event_id: id, kind: 'auth.failed', observed_at: at, asset, details: { account, source_ip: '198.51.100.8', protocol: 'ssh' } });
  d.ingest('admin1', src.id, { schema_version: 'cg.telemetry/1', events: [ev('b1', day(20), 'root'), ev('w1', day(1), 'root'), ev('w2', day(1), 'backup-svc'), ...Array.from({ length: 5 }, (_, i) => ev(`s${i}`, new Date(NOW - 3600000 + i * 1000).toISOString(), 'oracle'))] });
  const alertsBefore = s.get('SELECT COUNT(*) n FROM alerts').n;
  const q = d.unknownBehaviorQueue();
  assert.deepEqual(q.items.map(i => i.shape), ['protocol=ssh account=backup-svc'], 'root is in the baseline and oracle raised an alert');
  assert.deepEqual([q.items[0].asset.hostname, q.items[0].review, q.counts.awaiting_review, q.policy.raises_alert], ['srv', null, 1, false]);
  assert.equal(s.get('SELECT COUNT(*) n FROM alerts').n, alertsBefore, 'the queue never raises an alert');
  const key = q.items[0].key;
  assert.throws(() => d.reviewUnknownBehavior('ai-analyst', key, { status: 'expected-benign', rationale: 'x' }), /unknown_behavior_review_requires_a_person/);
  assert.throws(() => d.reviewUnknownBehavior('analyst', key, { status: 'confirmed-threat', rationale: 'x' }), /invalid_unknown_behavior_status/);
  assert.throws(() => d.reviewUnknownBehavior('analyst', 'f'.repeat(24), { status: 'expected-benign', rationale: 'x' }), /unknown_behavior_entry_not_in_queue/);
  d.reviewUnknownBehavior('analyst', key, { status: 'enrichment-requested', rationale: 'Asked the database team about backup-svc' });
  assert.equal(d.unknownBehaviorQueue().counts.enrichment_requested, 1);
  d.reviewUnknownBehavior('analyst', key, { status: 'expected-benign', rationale: 'New backup job confirmed by its owner' });
  const after = d.unknownBehaviorQueue(); assert.deepEqual([after.counts.open, after.counts.expected_benign], [0, 1]);
  assert.equal(s.get("SELECT COUNT(*) n FROM audit WHERE action='unknown_behavior.reviewed'").n, 2);
});
