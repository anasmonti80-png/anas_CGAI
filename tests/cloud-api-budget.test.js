import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { normalizeApiBudgetPlan, assessApiBudgetPlan, checkApiCall } from '../lib/cloud-api-budget.js';

const PLAN = () => JSON.parse(fs.readFileSync(new URL('./fixtures/cloud-budget/aws-plan.json', import.meta.url), 'utf8'));
const assess = d => assessApiBudgetPlan(normalizeApiBudgetPlan(d));

test('CG-216 computes query rate per quota scope, quota use, monthly calls, stored data and cost from declared figures only', () => {
  const a = assess(PLAN());
  assert.equal(a.targets, 4); assert.equal(a.broad, true);
  const lookup = a.apis.find(x => x.api === 'cloudtrail:LookupEvents');
  assert.equal(lookup.calls_per_second_per_quota_scope, 0.033); assert.equal(lookup.quota_state, 'within-quota');
  assert.equal(lookup.monthly_calls, Math.round(10 / 300 * 30 * 86400 * 4));
  assert.equal(a.storage.stored_gb, Math.round(200000 * 1200 * 90 / 1024 ** 3 * 4 * 1000) / 1000);
  assert.ok(a.cost_complete && a.monthly_cost < 50); assert.equal(a.collection_allowed, true); assert.deepEqual(a.blocked_reasons, []);
  assert.equal(a.execution_allowed, false);
  const shared = PLAN(); shared.apis[0].quota.scope = 'principal'; shared.apis[0].calls_per_poll = 200; shared.apis[0].poll_seconds = 60;
  const s = assess(shared); assert.equal(s.apis[0].quota_state, 'exceeds-quota', 'one principal quota is shared by every account and Region'); assert.ok(s.blocked_reasons.includes('quota-exceeded'));
});

test('CG-216 refuses broad collection without authorization or cost plan, over budget, static or write credentials, and wildcard scope', () => {
  const noPlan = PLAN(); noPlan.cost_plan = null; noPlan.scope.authorization_ref = null;
  assert.deepEqual(assess(noPlan).blocked_reasons, ['broad-scope-without-authorization', 'broad-scope-without-cost-plan']);
  const single = PLAN(); single.cost_plan = null; single.scope.authorization_ref = null; single.scope.accounts = ['111122223333']; single.scope.regions = ['us-east-1'];
  assert.equal(assess(single).collection_allowed, true, 'one account in one Region needs no cost plan');
  const noPrice = PLAN(); noPrice.events.price_per_gb_month = null; assert.ok(assess(noPrice).blocked_reasons.includes('cost-not-computable'), 'prices are never assumed');
  const over = PLAN(); over.cost_plan.monthly_budget = 1; assert.ok(assess(over).blocked_reasons.includes('over-budget'));
  const key = PLAN(); key.credential.kind = 'static-key'; key.credential.read_only = false; assert.deepEqual(assess(key).blocked_reasons, ['static-credential', 'credential-not-read-only']);
  const wild = PLAN(); wild.scope.regions = ['*']; assert.throws(() => normalizeApiBudgetPlan(wild), /api_budget_wildcard_scope_refused/);
  const bad = PLAN(); bad.scope.accounts = ['1234']; assert.throws(() => normalizeApiBudgetPlan(bad), /invalid_api_budget_account/);
  const dup = PLAN(); dup.apis[1].api = dup.apis[0].api; assert.throws(() => normalizeApiBudgetPlan(dup), /duplicate_api_budget_api/);
});

test('CG-216 collector pre-call check allows only listed accounts, Regions and APIs of an allowed plan, through the domain', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const d = new Domain(s, {});
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'a', 'a', 'fixture-not-a-password-hash', 'admin', new Date().toISOString());
  const src = d.createSource('a', { name: 'Cloud plan', stale_seconds: 86400 }), asset = { external_id: 'aws-plan', hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] };
  const blocked = PLAN(); blocked.plan_ref = 'blocked-plan'; blocked.cost_plan = null;
  d.ingest('a', src.id, { schema_version: 'cg.telemetry/1', events: [PLAN(), blocked].map((details, i) => ({ event_id: `plan-${i}`, kind: 'cloud.api_budget_plan', observed_at: new Date().toISOString(), asset, details })) });
  const v = d.cloudApiBudget(); assert.deepEqual([v.counts.allowed, v.counts.blocked], [1, 1]); assert.equal(v.plans[0].plan_ref, 'blocked-plan');
  assert.match(v.claim_ar, /لا تُفترض حصص أو أسعار/);
  const ok = d.cloudApiBudgetCheck({ plan: 'aws-monitoring-plan-fixture', account: '111122223333', region: 'eu-west-1', api: 'cloudtrail:LookupEvents' });
  assert.equal(ok.allowed, true); assert.equal(ok.min_interval_seconds, 30); assert.equal(ok.execution_allowed, false);
  assert.equal(d.cloudApiBudgetCheck({ plan: 'aws-monitoring-plan-fixture', account: '111122223333', region: 'ap-south-1', api: 'cloudtrail:LookupEvents' }).reason, 'region-outside-plan');
  assert.equal(d.cloudApiBudgetCheck({ plan: 'aws-monitoring-plan-fixture', account: '999999999999', region: 'us-east-1', api: 'cloudtrail:LookupEvents' }).reason, 'account-outside-plan');
  assert.equal(d.cloudApiBudgetCheck({ plan: 'aws-monitoring-plan-fixture', account: '111122223333', region: 'us-east-1', api: 'ec2:DescribeInstances' }).reason, 'api-outside-plan');
  assert.equal(d.cloudApiBudgetCheck({ plan: 'blocked-plan', account: '111122223333', region: 'us-east-1', api: 'cloudtrail:LookupEvents' }).reason, 'plan-blocked');
  assert.equal(d.cloudApiBudgetCheck({}).reason, 'no-plan'); assert.equal(checkApiCall(null, {}).allowed, false);
});
