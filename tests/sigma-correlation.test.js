import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain, evidenceKinds } from '../lib/domain.js';
import { evaluate } from '../lib/correlation-rules.js';
import { translateCorrelation, SUPPORT, SIGMA_SPEC } from '../lib/sigma-correlation.js';

const kinds = [...evidenceKinds, 'visibility.loss'];
const at = (m, s = 0) => new Date(Date.UTC(2026, 10, 1, 8, m, s)).toISOString();
const fail = (m, ip, account = 'svc') => ({ kind: 'auth.failed', observed_at: at(m), details: { account, source_ip: ip, protocol: 'ssh' } });
const ok = (m, ip) => ({ kind: 'remote.authenticated', observed_at: at(m), details: { session_id: `s${m}`, protocol: 'ssh', source_a: { hostname: null, ip, account: 'svc' }, target_b: { hostname: 'srv', ip: '192.0.2.10', account: 'svc' }, relay: false, evidence_type: 'authentication_log' } });
const base = [
  { name: 'ssh_fail', logsource: { product: 'cyberguard', category: 'auth.failed' }, detection: { sel: { protocol: 'ssh' }, condition: 'sel' } },
  { name: 'ssh_ok', logsource: { product: 'cyberguard', category: 'remote.authenticated' }, detection: { sel: { protocol: 'ssh' }, condition: 'sel' } },
];
const corr = (correlation, extra = {}) => ({ title: 'SSH failures and success from one address', level: 'high', tags: ['attack.t1110'], correlation, ...extra });
const run = (c, events) => evaluate(translateCorrelation(corr(c), base, kinds), events).length;

test('CG-248 Sigma event_count and value_count keep their meaning per group-by value and timespan', () => {
  const ec = { type: 'event_count', rules: ['ssh_fail'], 'group-by': ['source_ip'], timespan: '5m', condition: { gte: 3 } };
  assert.equal(run(ec, [fail(0, 'a'), fail(2, 'a'), fail(4, 'a')]), 1, 'three in four minutes');
  assert.equal(run(ec, [fail(0, 'a'), fail(2, 'b'), fail(4, 'a')]), 0, 'groups never combine');
  assert.equal(run(ec, [fail(0, 'a'), fail(5, 'a'), fail(10, 'a')]), 0, 'outside the timespan');
  assert.equal(run({ ...ec, condition: { gt: 2 } }, [fail(0, 'a'), fail(1, 'a'), fail(2, 'a')]), 1, 'gt 2 is the same as gte 3');
  assert.equal(run({ ...ec, condition: { gt: 3 } }, [fail(0, 'a'), fail(1, 'a'), fail(2, 'a')]), 0);
  const vc = { type: 'value_count', rules: ['ssh_fail'], 'group-by': ['source_ip'], timespan: '10m', condition: { gte: 3, field: 'account' } };
  assert.equal(run(vc, [fail(0, 'a', 'u1'), fail(1, 'a', 'u2'), fail(2, 'a', 'u3')]), 1, 'three distinct accounts');
  assert.equal(run(vc, [fail(0, 'a', 'u1'), fail(1, 'a', 'u1'), fail(2, 'a', 'u1'), fail(3, 'a', 'u2')]), 0, 'repeats of one account are not distinct');
});

test('CG-248 Sigma temporal and temporal_ordered join different rules on the same group, with aliases for differing field names', () => {
  const t = { type: 'temporal', rules: ['ssh_fail', 'ssh_ok'], 'group-by': ['ip'], timespan: '10m', aliases: { ip: { ssh_fail: 'source_ip', ssh_ok: 'source_a.ip' } } };
  assert.equal(run(t, [fail(0, 'a'), ok(3, 'a')]), 1);
  assert.equal(run(t, [ok(0, 'a'), fail(3, 'a')]), 1, 'temporal accepts any order');
  assert.equal(run(t, [fail(0, 'a'), ok(3, 'b')]), 0, 'different address');
  assert.equal(run(t, [fail(0, 'a'), ok(30, 'a')]), 0, 'outside the timespan');
  const o = { ...t, type: 'temporal_ordered' };
  assert.equal(run(o, [fail(0, 'a'), ok(3, 'a')]), 1);
  assert.equal(run(o, [ok(0, 'a'), fail(3, 'a')]), 0, 'temporal_ordered requires the rules order');
  const d = translateCorrelation(corr(o), base, kinds);
  assert.deepEqual([d.ordered, d.window_seconds, d.stages.map(s => s.key), d.technique_ids, d.severity, d.sigma.spec], [true, 600, ['source_ip', 'source_a.ip'], ['T1110'], 'high', '2.1.0']);
});

test('CG-248 Sigma features without the same semantics are refused with the reason, never approximated', () => {
  const ec = { type: 'event_count', rules: ['ssh_fail'], 'group-by': ['source_ip'], timespan: '5m', condition: { gte: 3 } };
  for (const [c, re] of [[{ ...ec, type: 'value_sum', condition: { gte: 3, field: 'x' } }, /type value_sum/], [{ ...ec, condition: { lt: 3 } }, /condition lt/], [{ ...ec, condition: { neq: 3 } }, /condition neq/],
    [{ ...ec, 'group-by': ['source_ip', 'account'] }, /several fields/], [{ ...ec, 'group-by': [] }, /no group-by/], [{ ...ec, timespan: '2d' }, /above 1 day/], [{ ...ec, rules: ['other_correlation'] }, /chaining is not supported/]])
    assert.throws(() => translateCorrelation(corr(c), base, kinds), re);
  assert.throws(() => translateCorrelation(corr(ec), [{ ...base[0], logsource: { product: 'windows', category: 'process_creation' } }], kinds), /logsource_must_be_cyberguard/);
  assert.throws(() => translateCorrelation(corr(ec), [{ ...base[0], detection: { a: { protocol: 'ssh' }, b: { account: 'x' }, condition: 'a or b' } }], kinds), /sigma_not_supported/);
  assert.throws(() => translateCorrelation(corr(ec), [{ ...base[0], detection: { sel: { 'protocol|re': 'ss.' }, condition: 'sel' } }], kinds), /modifier re/);
  assert.deepEqual([SIGMA_SPEC.version, SIGMA_SPEC.release_date], ['2.1.0', '2025-08-02']);
  assert.ok(SUPPORT.filter(x => x.status === 'not-supported').length >= 5);
});

test('CG-248 an imported Sigma correlation becomes a draft that needs passing samples and a second approver, and joins on a process', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, { clock: () => Date.parse('2026-11-20T10:00:00.000Z') });
  for (const id of ['analyst-1', 'admin-2']) s.run('INSERT INTO users VALUES (?,?,?,?,?)', id, id, 'fixture-not-a-password-hash', id.startsWith('admin') ? 'admin' : 'analyst', '2026-11-20T10:00:00.000Z');
  const chg = (m, pid, action) => ({ kind: 'change.sensitive', observed_at: at(m), details: { category: 'service', action, process_id: pid } });
  const rules = [{ name: 'svc_created', logsource: { product: 'cyberguard', category: 'change.sensitive' }, detection: { sel: { category: 'service', action: 'created' }, condition: 'sel' } },
    { name: 'svc_modified', logsource: { product: 'cyberguard', category: 'change.sensitive' }, detection: { sel: { category: 'service', action: 'modified' }, condition: 'sel' } }];
  const correlation = { title: 'One process creates then modifies a service', title_ar: 'عملية واحدة تنشئ خدمة ثم تعدّلها', level: 'high', correlation: { type: 'temporal_ordered', rules: ['svc_created', 'svc_modified'], 'group-by': ['process_id'], timespan: '15m' } };
  const samples = { malicious: [[chg(0, 'p1', 'created'), chg(2, 'p1', 'modified')]], benign: [[chg(0, 'p1', 'created'), chg(2, 'p2', 'modified')], [chg(0, 'p1', 'modified'), chg(2, 'p1', 'created')]] };
  const preview = d.importSigmaCorrelation('analyst-1', { correlation, rules, samples }, { preview: true });
  assert.equal(preview.translated.stages[0].key, 'process_id'); assert.equal(s.get('SELECT COUNT(*) n FROM correlation_rules').n, 0, 'preview stores nothing');
  assert.throws(() => d.importSigmaCorrelation('analyst-1', { correlation: { ...correlation, title: 'LockBit service tampering' }, rules, samples }), /detection_rule_must_not_name_an_actor/);
  const r = d.importSigmaCorrelation('analyst-1', { correlation, rules, samples });
  assert.deepEqual([r.rule.status, r.rule.test.passed, r.sigma.type], ['draft', true, 'temporal_ordered']);
  assert.throws(() => d.correlationRules.approve('analyst-1', r.rule.row_id), /correlation_rule_needs_second_approver/);
  assert.equal(d.correlationRules.approve('admin-2', r.rule.row_id).status, 'active');
  const v = d.sequenceCorrelation(); const mine = v.rules.find(x => x.id === r.rule.id);
  assert.deepEqual([mine.status, mine.ordered, mine.stages.map(x => x.join), mine.events_joined], ['active', true, ['process', 'process'], true]);
  assert.equal(v.counts.multi_event, v.counts.correlation_rules); assert.equal(s.get("SELECT COUNT(*) n FROM audit WHERE action='correlation.sigma_imported'").n, 1);
});
