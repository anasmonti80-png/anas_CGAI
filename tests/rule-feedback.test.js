import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { assessProposal, summarize } from '../lib/rule-feedback.js';

function fixture(t) {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  for (const [u, role] of [['a1', 'analyst'], ['a2', 'analyst'], ['admin1', 'admin'], ['admin2', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, new Date().toISOString());
  const src = d.createSource('admin1', { name: 'Auth', stale_seconds: 86400 });
  const burst = (host, account) => d.ingest('admin1', src.id, { schema_version: 'cg.telemetry/1', events: Array.from({ length: 5 }, (_, i) => ({ event_id: `${host}-${account}-${i}`, kind: 'auth.failed', observed_at: new Date(Date.now() - 60000 + i * 1000).toISOString(), asset: { external_id: host, hostname: host, os_family: 'linux', device_type: 'server', addresses: [] }, details: { account, source_ip: '198.51.100.9', protocol: 'ssh' } })) });
  for (const [h, a] of [['srv1', 'root'], ['srv1', 'oracle'], ['srv2', 'root'], ['srv3', 'root']]) burst(h, a);
  const alerts = s.all("SELECT a.id,a.asset_id,s.external_id host FROM alerts a JOIN assets s ON s.id=a.asset_id WHERE a.rule_id='CG-AUTH-FAILURES-5-IN-5M' ORDER BY s.external_id,a.first_seen");
  return { s, d, alerts };
}

test('CG-253 four dispositions with history; unknown needs a note, leaves the alert open and is not a judgement', t => {
  const { s, d, alerts } = fixture(t), [x] = alerts;
  assert.throws(() => d.dispositionAlert('a1', x.id, { disposition: 'unknown' }), /unknown_disposition_requires_note/);
  d.dispositionAlert('a1', x.id, { disposition: 'unknown', note: 'Owner unreachable' });
  assert.equal(s.get('SELECT status FROM alerts WHERE id=?', x.id).status, 'open', 'unknown keeps the alert open');
  d.dispositionAlert('a2', x.id, { disposition: 'false-positive', note: 'Health check' });
  assert.equal(s.get('SELECT status FROM alerts WHERE id=?', x.id).status, 'resolved');
  assert.deepEqual(s.all('SELECT disposition,previous,decided_by FROM alert_disposition_history WHERE alert_id=? ORDER BY id', x.id).map(r => [r.disposition, r.previous, r.decided_by]), [['unknown', null, 'a1'], ['false-positive', 'unknown', 'a2']]);
  d.dispositionAlert('a1', alerts[1].id, { disposition: 'unknown', note: 'Waiting for logs' });
  const q = d.qualityMetrics({ days: 30 }).by_rule.find(r => r.rule_id === 'CG-AUTH-FAILURES-5-IN-5M');
  assert.deepEqual([q.false_positive, q.unknown, q.benign_true_positive], [1, 1, 0], 'unknown is never counted as benign or as a judgement');
  const f = d.ruleFeedback(); assert.deepEqual([f.counts.unknown, f.counts.false_positive, f.counts.history], [1, 1, 3]);
});

test('CG-253 one analyst can never drive a global rule change; a global proposal needs false positives from two analysts on two assets and a second administrator', t => {
  const { s, d, alerts } = fixture(t), rule = 'CG-AUTH-FAILURES-5-IN-5M', [s1a, s1b, s2, s3] = alerts;
  for (const a of [s1a, s1b, s2]) d.dispositionAlert('a1', a.id, { disposition: 'false-positive', note: 'Scanner' });
  const global = ids => ({ rule_id: rule, scope: 'global', action: 'threshold-review', rationale: 'Monitoring scanner trips the rule everywhere', alert_ids: ids });
  assert.throws(() => d.proposeRuleTuning('a1', global([s1a.id, s1b.id, s2.id])), /global_rule_change_needs_3_false_positives_from_2_analysts_on_2_assets/, 'three replies by one analyst');
  assert.throws(() => d.proposeRuleTuning('a1', global([s3.id])), /rule_tuning_cited_alerts_must_be_dispositioned/);
  d.dispositionAlert('a2', s3.id, { disposition: 'false-positive', note: 'Same scanner' });
  const p = d.proposeRuleTuning('a1', global([s1a.id, s2.id, s3.id]));
  assert.deepEqual([p.status, p.evidence.analysts, p.evidence.assets], ['proposed', 2, 3]);
  assert.throws(() => d.decideRuleTuning('a2', p.id, { decision: 'approved', note: 'x' }), /rule_tuning_decision_requires_admin/);
  const own = d.proposeRuleTuning('admin1', global([s1a.id, s2.id, s3.id])); assert.throws(() => d.decideRuleTuning('admin1', own.id, { decision: 'approved', note: 'x' }), /rule_tuning_needs_second_person/);
  assert.equal(d.decideRuleTuning('admin2', p.id, { decision: 'approved', note: 'Implement as signed tuning' }).status, 'approved');
  assert.equal(s.get("SELECT COUNT(*) n FROM alerts WHERE rule_id=?", rule).n, 4, 'approval changes no alert and no rule by itself');
  assert.ok(d.ruleFeedback().rules.find(r => r.rule_id === rule).global_change_eligible);
});

test('CG-253 an asset-scoped proposal needs benign or false-positive evidence on that asset only', t => {
  const { d, alerts } = fixture(t), rule = 'CG-AUTH-FAILURES-5-IN-5M', [s1a, , s2] = alerts;
  d.dispositionAlert('a1', s1a.id, { disposition: 'benign-true-positive', note: 'Backup job retries' }); d.dispositionAlert('a1', s2.id, { disposition: 'true-positive', note: 'Real guessing' });
  const asset = (asset_id, ids, action = 'exception-for-asset') => ({ rule_id: rule, scope: 'asset', asset_id, action, rationale: 'Backup retries on this server', alert_ids: ids });
  assert.equal(d.proposeRuleTuning('a1', asset(s1a.asset_id, [s1a.id])).scope, 'asset');
  assert.throws(() => d.proposeRuleTuning('a1', asset(s2.asset_id, [s2.id])), /asset_rule_change_needs_benign_or_false_positive_evidence_on_that_asset/);
  assert.throws(() => d.proposeRuleTuning('a1', asset(s1a.asset_id, [s1a.id, s2.id])), /asset_rule_change_needs_benign_or_false_positive_evidence_on_that_asset/, 'evidence from another asset');
  assert.throws(() => d.proposeRuleTuning('a1', { ...asset(null, [s1a.id]), scope: 'global' }), /rule_tuning_exception_is_asset_scoped/);
  assert.throws(() => assessProposal({ rule_id: 'R', scope: 'asset', asset_id: 'x', action: 'logic-review', rationale: 'x', alert_ids: ['1'] }, [{ alert_id: '1', rule_id: 'OTHER', asset_id: 'x', disposition: 'false-positive', decided_by: 'a' }]), /rule_tuning_cited_alerts_must_be_of_the_rule/);
  assert.deepEqual(summarize([{ rule_id: 'R', asset_id: 'x', disposition: 'unknown', decided_by: 'a' }])[0].false_positive_rate, null);
});

test('CG-253 false positives from one analyst never suspend a published detection; a second analyst is needed', async t => {
  const fs = await import('node:fs'), os = await import('node:os'), path = await import('node:path'), { Hypotheses } = await import('../lib/hypotheses.js'), { RuleSigner } = await import('../lib/rule-signing.js'), { evidenceKinds } = await import('../lib/domain.js');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg253-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const s = new Store(':memory:'); t.after(() => s.close()); const clock = { now: Date.now() - 4 * 3600000 }, c = () => clock.now;
  for (const [u, role] of [['a1', 'analyst'], ['a2', 'analyst'], ['admin', 'admin']]) s.run('INSERT INTO users VALUES (?,?,?,?,?)', u, u, 'fixture-not-a-password-hash', role, new Date(clock.now).toISOString());
  const d = new Domain(s, { clock: c }), hyp = new Hypotheses(s, { clock: c, domain: d, evidenceKinds, signer: new RuleSigner(dir) }); d.hypothesisEngine = hyp;
  const prod = d.createSource('admin', { name: 'Production auth', stale_seconds: 86400 }), lab = d.createSource('admin', { name: 'Lab replay', stale_seconds: 86400 }); let n = 0;
  const send = (src, host) => d.ingest('admin', src.id, { schema_version: 'cg.telemetry/1', events: [{ event_id: `e${n++}`, kind: 'auth.failed', observed_at: new Date(clock.now).toISOString(), asset: { external_id: host, hostname: host, os_family: 'linux', device_type: 'server', addresses: [] }, details: { account: 'root', source_ip: '198.51.100.50', protocol: 'ssh' } }] });
  send(lab, 'lab1');
  const h = hyp.create('a1', { title: 'Root SSH failures', source_type: 'internal-observation', source_ref: 'SOC-253', technique_ids: ['T1110'], severity: 'medium', rationale: 'Direct root login attempts', logic: { kind: 'auth.failed', match: 'all', conditions: [{ field: 'account', operator: 'equals', value: 'root' }] }, environment_tuning: { false_positive_budget_percent: 20, max_alerts_per_day: 100 } });
  hyp.test('a1', h.id, { samples: [{ details: { account: 'root' }, expect: 'match' }, { details: { account: 'deploy' }, expect: 'no-match' }], manual_review: true, lab_source_id: lab.id });
  hyp.decide('admin', h.id, 'approve', null, { canary_hours: 1 }); clock.now += 3600001; assert.equal(hyp.promote('admin', h.id).lifecycle_stage, 'published');
  for (const host of ['p1', 'p2', 'p3', 'p4', 'p5']) send(prod, host);
  const ids = s.all("SELECT id FROM alerts WHERE rule_id='CG-HYP-0001'").map(r => r.id); assert.equal(ids.length, 5);
  for (const id of ids) d.dispositionAlert('a1', id, { disposition: 'false-positive', note: 'Looks like a scanner' });
  send(prod, 'p6'); assert.equal(hyp.get(h.id).lifecycle_stage, 'published', 'five replies from one analyst do not suspend it');
  d.dispositionAlert('a2', ids[0], { disposition: 'false-positive', note: 'Confirmed scanner' }); send(prod, 'p7');
  assert.equal(hyp.get(h.id).lifecycle_stage, 'suspended'); assert.match(s.get("SELECT details FROM audit WHERE action='hypothesis.auto_rolled_back'").details, /from 2 analysts/);
});
