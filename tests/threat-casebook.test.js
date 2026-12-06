import test from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { incidentStudies } from '../lib/incident-studies.js';
import { advisoryDate, buildCasebook, buildEntry, reviewState, CASEBOOK_ROOT } from '../lib/threat-casebook.js';

test('CG-246 every casebook entry is numbered with scenario, evidence tree, dated sources, stage order, question, approved actions and tested rules', () => {
  assert.deepEqual([advisoryDate({ ref: 'AA21-131A' }).published_at, advisoryDate({ ref: 'AA20-352A' }).published_at, advisoryDate({ ref: 'AA24-038A' }).published_at], ['2021-05-11', '2020-12-17', '2024-02-07']);
  assert.equal(advisoryDate({ ref: 'Alert', url: 'https://www.cisa.gov/news-events/alerts/2017/05/12/x' }).published_at, '2017-05-12');
  assert.equal(advisoryDate({ ref: 'Guidance', url: 'https://www.cisa.gov/news-events/news/x' }).published_at, null, 'no date is invented for a living page');
  const book = buildCasebook(CASEBOOK_ROOT);
  assert.deepEqual(book.map(e => e.number), incidentStudies.map((_, i) => `TCB-${String(i + 1).padStart(3, '0')}`));
  for (const e of book) {
    assert.ok(e.scenario[0] && e.scenario[1] && e.verification_question[0].startsWith('Do we see') && e.verification_question[1].startsWith('هل نرى'), e.number);
    assert.deepEqual(e.stages.map(s => s.order), e.stages.map((_, i) => i + 1));
    assert.ok(e.stages.every(s => s.evidence.length && s.rules.length && s.actions.every(a => a.in_catalog && a.rollback)), e.number);
    assert.deepEqual([e.test_status, e.integrity], ['tested', { unmapped_rules: [], unknown_actions: [] }], e.number);
    assert.match(e.content_sha256, /^[a-f0-9]{64}$/);
  }
});

test('CG-246 the version follows the content hash: a changed entry is no longer covered by its review, and old reviews go stale', () => {
  const now = Date.parse('2026-11-20T10:00:00.000Z'), e1 = buildEntry(incidentStudies[0], 0, CASEBOOK_ROOT);
  assert.equal(reviewState(e1, [], now).status, 'never-reviewed');
  const r1 = { content_sha256: e1.content_sha256, reviewed_at: '2026-11-01T00:00:00.000Z', reviewed_by: 'a', note: 'ok' };
  assert.deepEqual([reviewState(e1, [r1], now).status, reviewState(e1, [r1], now).version], ['reviewed-current', 1]);
  const e2 = buildEntry({ ...incidentStudies[0], summary: ['Changed summary', 'ملخص متغير'] }, 0, CASEBOOK_ROOT);
  assert.notEqual(e2.content_sha256, e1.content_sha256);
  assert.deepEqual([reviewState(e2, [r1], now).status, reviewState(e2, [r1], now).version], ['changed-since-review', 2]);
  const r2 = { ...r1, content_sha256: e2.content_sha256, reviewed_at: '2026-11-10T00:00:00.000Z' };
  assert.deepEqual([reviewState(e2, [r2, r1], now).status, reviewState(e2, [r2, r1], now).version], ['reviewed-current', 2]);
  assert.equal(reviewState(e1, [{ ...r1, reviewed_at: '2025-11-01T00:00:00.000Z' }], now).status, 'review-stale');
});

test('CG-246 a person reviews the exact current version of an entry and the review is audited', t => {
  const s = new Store(':memory:'); t.after(() => s.close()); const now = Date.parse('2026-11-20T10:00:00.000Z'); const d = new Domain(s, { clock: () => now });
  s.run('INSERT INTO users VALUES (?,?,?,?,?)', 'analyst-1', 'analyst-1', 'fixture-not-a-password-hash', 'analyst', new Date(now).toISOString());
  const v0 = d.threatCasebook(); assert.deepEqual([v0.counts.entries, v0.counts.never_reviewed, v0.counts.integrity_issues], [incidentStudies.length, incidentStudies.length, 0]);
  const e = v0.entries[0];
  assert.throws(() => d.reviewCasebookEntry('analyst-1', e.number, { note: 'Checked against the advisory', content_sha256: 'f'.repeat(64) }), /casebook_entry_changed_reload_before_review/);
  assert.throws(() => d.reviewCasebookEntry('nobody', e.number, { note: 'x', content_sha256: e.content_sha256 }), /casebook_review_requires_a_person/);
  assert.throws(() => d.reviewCasebookEntry('analyst-1', 'TCB-999', { note: 'x', content_sha256: e.content_sha256 }), /casebook_entry_not_found/);
  const r = d.reviewCasebookEntry('analyst-1', e.number, { note: 'Checked against the advisory', content_sha256: e.content_sha256 });
  assert.deepEqual([r.review.status, r.review.last_reviewed_by, r.review.last_reviewed_at, r.review.version], ['reviewed-current', 'analyst-1', new Date(now).toISOString(), 1]);
  assert.equal(s.get("SELECT COUNT(*) n FROM audit WHERE action='casebook.entry_reviewed' AND target=?", e.number).n, 1);
  assert.equal(d.threatCasebook().counts.reviewed_current, 1);
});
