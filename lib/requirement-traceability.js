// CG-180: read-only requirement-to-evidence projection. Unknown is explicit,
// never a fabricated cost, source review, priority, connector or passing test.
import fs from 'node:fs';
import path from 'node:path';

const read = (root, name, fallback) => {
  const file = path.join(root, name);
  return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : fallback;
};
const date = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(value));
const unique = xs => [...new Set(xs.filter(Boolean))];
export const TRACE_STATES = ['reviewed', 'verified', 'deferred', 'unsupported', 'not-reviewed'];
const OUTSIDE = new Set(['IT-Twin', 'IT-Twin-boundary', 'Tickets-boundary']);
const META = 'docs/engineering/REQUIREMENT_METADATA.json';
export function traceability(root, rows) {
  const register = read(root, 'docs/research/register.json', { entries: [] });
  const metadata = read(root, META, { entries: {} }).entries;
  const batches = ['001_300', '301_600'].map(n => read(root, 'docs/engineering/REVIEW_BATCH_' + n + '.json', null)).filter(Boolean);
  const ids = new Set(rows.map(r => r.id));
  if (ids.size !== rows.length) throw new Error('Duplicate requirement IDs');
  for (const id of Object.keys(metadata)) if (!ids.has(id)) throw new Error('Unknown requirement metadata: ' + id);
  return rows.map(r => {
    const m = metadata[r.id] || {};
    const linked = register.entries.filter(e => e.requirements?.includes(r.id));
    const triage = batches.find(b => b.ranges.some(x => r.number >= x.start && r.number <= x.end));
    const sourceReviewed = date(m.source_reviewed_at) ? m.source_reviewed_at : date(triage?.reviewed_at) ? triage.reviewed_at : null;
    const verified = r.status === 'acceptance-verified' && r.test_result === 'passed-acceptance' && !!r.last_verified && !!r.test_id?.length && !!r.evidence?.length;
    const state = verified ? 'verified' : r.status === 'deferred' ? 'deferred' : r.status === 'unsupported' || OUTSIDE.has(r.current_scope) ? 'unsupported' :
      r.review_status && r.review_status !== 'needs-semantic-review' ? 'reviewed' : 'not-reviewed';
    const priorities = unique(linked.filter(e => e.decision === 'accepted').map(e => e.priority)).filter(x => ['P1','P2','P3'].includes(x)).sort();
    const priority = ['P1','P2','P3'].includes(m.priority) ? { value:m.priority, basis:META } : priorities.length ? {value:priorities[0],basis:'linked accepted research (highest priority)'} : {value:null,basis:'not documented'};
    const documentedConnector = typeof m.connector_api === 'string' && !!m.connector_api.trim();
    const connector = { status:documentedConnector ? 'documented' : r.connector_or_engine ? 'documented-engine' : 'unknown',
      name:documentedConnector ? m.connector_api : r.connector_or_engine || null, component_refs:unique(r.code_reference || []) };
    const cost = m.operating_cost && ['documented','not-applicable'].includes(m.operating_cost.status) && typeof m.operating_cost.basis === 'string' && m.operating_cost.basis.trim()
      ? m.operating_cost : { status:'unknown', basis:null };
    const question = typeof m.security_question === 'string' && m.security_question.trim() ? {text:m.security_question, origin:'reviewed-metadata'} :
      {text:'ما الدليل القابل للتحقق على استيفاء المتطلب التالي؟ / What verifiable evidence satisfies this requirement? ' + r.raw_requirement, origin:'derived-from-verbatim'};
    const gaps = [];
    if (!sourceReviewed) gaps.push('source-review-date');
    if (!documentedConnector && !r.connector_or_engine) gaps.push('connector-api');
    if (cost.status === 'unknown') gaps.push('operating-cost');
    if (!priority.value) gaps.push('priority');
    if (!verified) gaps.push('acceptance-evidence');
    return { ...r, traceability: {
      state, security_question:question,
      source:{path:'01_SOURCE/Research_and_Requirements_v2.9.md', line:r.source_line, sha256:r.source_sha256, reviewed_at:sourceReviewed, review_basis:date(m.source_reviewed_at)?META:sourceReviewed?triage.batch_id:null},
      research:linked.map(e=>({id:e.id,title:e.title,url:e.url,source_date:e.source_date,reviewed_at:e.reviewed_at,verification:e.verification,decision:e.decision,priority:e.priority,evidence:unique(e.evidence_files||[]),restrictions:e.risks})),
      connector_api:connector, verification:{status:r.test_result, at:r.last_verified, tests:unique(r.test_id||[]), evidence:unique(r.evidence||[]), platform:r.platform_coverage||{}, full_acceptance:verified},
      operating_cost:cost, priority, restrictions:r.restrictions||[], metadata_gaps:gaps
    }};
  });
}
export function traceabilitySummary(rows) {
  const states=Object.fromEntries(TRACE_STATES.map(s=>[s,0]));
  let incomplete=0;
  for(const r of rows){states[r.traceability.state]++;if(r.traceability.metadata_gaps.length)incomplete++;}
  return {states,tracked:rows.length,metadata_incomplete:incomplete,production_validated:false};
}
