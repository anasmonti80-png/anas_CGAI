// CG-246 Versioned threat casebook. Every documented incident study (CG-064) becomes a numbered casebook entry with
// the scenario name, an evidence tree (stage -> evidence kinds -> detection rules -> typed response actions), the
// sources with their publication dates, the documented order of the stages, a verification question built from the
// stages, the approved response action types, the test status of each rule and the date of the last human review.
// The version of an entry is the SHA-256 of its content: when the content changes, the previous review no longer
// covers it. Advisory dates come from the source itself (CISA AA identifiers encode year and day of year, alert URLs
// carry the date); a living guidance page has no fixed date and is reported as such.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { incidentStudies, tacticNames } from './incident-studies.js';
import { mappingFor } from './attack-mapping.js';
import { responseActionCatalog } from './response-actions.js';

export const REVIEW_MAX_DAYS = 365;
export const CASEBOOK_ROOT = path.resolve(import.meta.dirname, '..');

// CISA advisory identifiers AAyy-dddX encode the release date: year 20yy, day ddd of that year.
export function advisoryDate(source) {
  const m = /^AA(\d{2})-(\d{3})[A-Z]$/.exec(source.ref || '');
  if (m) { const d = new Date(Date.UTC(2000 + Number(m[1]), 0, 1)); d.setUTCDate(Number(m[2])); return { published_at: d.toISOString().slice(0, 10), basis: 'advisory identifier (year and day of year)' }; }
  const u = /\/(\d{4})\/(\d{2})\/(\d{2})\//.exec(source.url || '');
  if (u) return { published_at: `${u[1]}-${u[2]}-${u[3]}`, basis: 'date in the official alert URL' };
  return { published_at: null, basis: 'living guidance page without a fixed publication date' };
}

const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}` : JSON.stringify(v);
export const contentHash = entry => crypto.createHash('sha256').update(canonical(entry)).digest('hex');

// Whether the named success test exists in the repository under exactly that title.
function testExists(root, ref) {
  const m = /^(tests\/[\w./-]+\.test\.js): (.+)$/.exec(ref || ''); if (!m || !root) return false;
  const p = path.join(root, m[1]); if (!fs.existsSync(p)) return false;
  const src = fs.readFileSync(p, 'utf8'); return [...src.matchAll(/\btest\((['"`])((?:\\.|(?!\1)[^\\])*)\1/g)].some(x => x[2].replace(/\\(.)/g, '$1') === m[2]);
}

export function buildEntry(study, index, root) {
  const stages = study.stages.map((s, i) => ({ order: i + 1, tactic: s.tactic, tactic_name: tacticNames[s.tactic] || [s.tactic, s.tactic], techniques: s.techniques, what: s.what,
    evidence: s.evidence.map(kind => ({ kind, rules: s.rules.filter(r => mappingFor(r)?.sensor_kinds.includes(kind)) })),
    rules: s.rules.map(r => { const m = mappingFor(r); return { rule: r, mapped: !!m, success_test: m?.test || null, test_present: !!m?.test && testExists(root, m.test) }; }),
    actions: s.response.map(a => ({ type: a, in_catalog: !!responseActionCatalog[a], risk: responseActionCatalog[a]?.risk || null, rollback: responseActionCatalog[a]?.inverse || null, approval: 'independent approval through the action gateway' })),
    prevention: s.prevention }));
  const rules = stages.flatMap(s => s.rules), tested = rules.filter(r => r.test_present).length;
  const question = [`Do we see ${stages.map(s => s.what[0].charAt(0).toLowerCase() + s.what[0].slice(1)).join(', then ')} on the same asset or account?`,
    `هل نرى ${stages.map(s => s.what[1]).join('، ثم ')} على الأصل أو الحساب نفسه؟`];
  const content = { study: study.id, scenario: study.title, year: study.year, sector: study.sector, summary: study.summary, sources: [{ ...study.source, ...advisoryDate(study.source) }], stages, verification_question: question };
  return { number: `TCB-${String(index + 1).padStart(3, '0')}`, ...content, content_sha256: contentHash(content),
    test_status: !rules.length ? 'untested' : tested === rules.length ? 'tested' : tested ? 'partially-tested' : 'untested', rules_with_tests: tested, rules_total: rules.length,
    integrity: { unmapped_rules: rules.filter(r => !r.mapped).map(r => r.rule), unknown_actions: stages.flatMap(s => s.actions).filter(a => !a.in_catalog).map(a => a.type) } };
}

export const buildCasebook = (root, studies = incidentStudies) => studies.map((s, i) => buildEntry(s, i, root));

// Review state from the stored reviews of one entry (newest first).
export function reviewState(entry, reviews, now) {
  const hashes = [...new Set([...reviews].reverse().map(r => r.content_sha256))], last = reviews[0] || null;
  const version = hashes.includes(entry.content_sha256) ? hashes.indexOf(entry.content_sha256) + 1 : hashes.length + 1;
  const ageDays = last ? Math.floor((now - Date.parse(last.reviewed_at)) / 86400000) : null;
  const status = !last ? 'never-reviewed' : last.content_sha256 !== entry.content_sha256 ? 'changed-since-review' : ageDays > REVIEW_MAX_DAYS ? 'review-stale' : 'reviewed-current';
  return { version, status, last_reviewed_at: last?.reviewed_at || null, last_reviewed_by: last?.reviewed_by || null, last_review_note: last?.note || null, review_age_days: ageDays, reviews: reviews.length };
}
