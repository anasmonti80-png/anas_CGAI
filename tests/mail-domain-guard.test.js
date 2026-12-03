import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeMailGuard, assessMailGuard } from '../lib/email-security.js';
import { mailGuardFixture } from './helpers/mail-guard-fixture.js';

const at = new Date().toISOString();
const assess = report => assessMailGuard(normalizeMailGuard(report, at), { now: Date.parse(at) });

test('CG-200 recommends staged review of quarantine then reject for reviewed aligned senders', () => {
  const report = mailGuardFixture(at);
  assert.equal(assess(report).next, 'review-quarantine');
  report.dns.policy = 'quarantine';
  assert.equal(assess(report).next, 'review-evidence');
  assert.ok(assess(report).gaps.includes('aggregate-review'));
  report.aggregate.policy = 'quarantine';
  assert.equal(assess(report).next, 'review-reject');
  assert.equal(assess(report).configuration_changed, false);
});

test('CG-200 partial aggregate reports, TLS gaps and unknown or unaligned senders prevent escalation', () => {
  const report = mailGuardFixture(at);
  report.dns.policy = 'quarantine';
  report.aggregate.coverage = 'partial';
  report.tls.status = 'unknown';
  report.senders[0].aligned -= 1;
  report.senders.push({ ...report.senders[0], sender_sha256: '3'.repeat(64), ownership: 'unknown' });
  const assessment = assess(report);
  assert.equal(assessment.next, 'review-evidence');
  assert.deepEqual(assessment.gaps, ['tls-review', 'aggregate-review', 'alignment-review', 'sender-review']);
});

test('CG-200 rejects raw message metadata and duplicates and does not recommend on stale data', () => {
  const report = mailGuardFixture(at);
  report.senders.push(report.senders[0]);
  assert.throws(() => normalizeMailGuard(report, at), /duplicate_sender/);
  report.senders.pop();
  const stale = assessMailGuard(normalizeMailGuard(report, at), { stale: true, now: Date.parse(at) });
  assert.equal(stale.next, 'review-evidence');
  assert.ok(stale.gaps.includes('stale-evidence'));
  report.senders[0].mailbox = 'fixture@example.test';
  assert.throws(() => normalizeMailGuard(report, at), /unknown_mail_guard_sender_field/);
});
