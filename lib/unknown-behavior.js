// CG-252 Unknown threat behavior queue. Activity that no current rule matched, and that is new for the asset, is
// queued as a behavioral anomaly with low confidence and a request for enrichment and investigation. It is never
// presented as a known or unknown threat, never raises an alert and never changes a severity. A behavior is the shape
// of an activity event (for example the protocol and account of an authentication failure, the category, action and
// object of a sensitive change, or the image, parent image and signer of a process), so repeated activity groups into
// one entry. "New" means the shape was seen on the asset in the queue window and not in the baseline before it; an
// asset whose evidence of that kind starts inside the window has no baseline and is reported as such.
import crypto from 'node:crypto';
import { fail, object, text, choice } from './common.js';

export const QUEUE_DAYS = 7, BASELINE_DAYS = 30;
const base = p => String(p || '').split(/[\\/]/).pop().toLowerCase() || null;
const v = x => (x === undefined || x === null || x === '' ? '-' : String(x).slice(0, 200));
export const PROFILED_KINDS = ['auth.failed', 'remote.authenticated', 'change.sensitive', 'endpoint.defense_tamper', 'endpoint.process_causality'];

// Behavior shapes in one event (a process tree gives one per process).
export function shapes(kind, d = {}) {
  if (kind === 'auth.failed') return [`protocol=${v(d.protocol)} account=${v(d.account)}`];
  if (kind === 'remote.authenticated') return [`protocol=${v(d.protocol)} from=${v(d.source_a?.ip)} account=${v(d.target_b?.account)}`];
  if (kind === 'change.sensitive') return [`category=${v(d.category)} action=${v(d.action)} object=${v(d.object_ref)}`];
  if (kind === 'endpoint.defense_tamper') return [`control=${v(d.control?.type)}/${v(d.control?.name)} action=${v(d.change?.action)} method=${v(d.change?.method)}`];
  if (kind === 'endpoint.process_causality') { const byId = new Map((d.processes || []).map(p => [p.process_id, p])); return (d.processes || []).map(p => `image=${v(base(p.image_path))} parent=${v(base(byId.get(p.parent_process_id)?.image_path))} signer=${v(p.signer?.status)}`); }
  return [];
}
export const entryKey = (assetId, kind, shape) => crypto.createHash('sha256').update(`${assetId}|${kind}|${shape}`).digest('hex').slice(0, 24);

const ENRICH = {
  'auth.failed': ['Ask the account owner whether these attempts are theirs', 'Check whether the source is a known scanner or service', 'Compare with sign-in activity for the same account'],
  'remote.authenticated': ['Confirm the session with the asset owner or an access ticket', 'Look up the source address in threat intelligence with its source context (CG-112)', 'Compare with the remote-access policy for this asset'],
  'change.sensitive': ['Match the change with an approved change ticket', 'Ask the asset owner whether the change was expected', 'Compare with the same object on peer assets'],
  'endpoint.defense_tamper': ['Confirm with the endpoint team whether the protection change was planned', 'Check the actor and process against administrator activity'],
  'endpoint.process_causality': ['Check the image hash and signer with the software inventory', 'Ask the asset owner whether this program is expected', 'Compare with peer assets that run the same software'],
};
export const STATEMENT = { en: 'Behavior not matched by any current rule and new for this asset. Low confidence: this is not a known threat. Enrichment and investigation are requested.', ar: 'سلوك لا تطابقه أي قاعدة حالية وجديد على هذا الأصل. ثقة منخفضة: ليس تهديدًا معروفًا. يُطلب إثراء وتحقيق.' };

// rows: [{event_id, asset_id, kind, observed_at, details, alerted}] for the profiled kinds since the baseline start.
export function buildQueue(rows, { now, queueDays = QUEUE_DAYS, baselineDays = BASELINE_DAYS }) {
  const qStart = new Date(now - queueDays * 86400000).toISOString(), bStart = new Date(now - (queueDays + baselineDays) * 86400000).toISOString();
  const baseline = new Set(), firstOfKind = new Map(), groups = new Map(), everywhere = new Map();
  for (const r of rows) {
    if (r.observed_at < bStart) continue; const ak = `${r.asset_id}|${r.kind}`; if (!firstOfKind.has(ak) || r.observed_at < firstOfKind.get(ak)) firstOfKind.set(ak, r.observed_at);
    for (const s of new Set(shapes(r.kind, r.details))) {
      const sk = `${r.kind}|${s}`; if (!everywhere.has(sk)) everywhere.set(sk, new Set()); everywhere.get(sk).add(r.asset_id);
      if (r.observed_at < qStart) { baseline.add(`${r.asset_id}|${sk}`); continue; }
      const k = `${r.asset_id}|${sk}`, g = groups.get(k) || { asset_id: r.asset_id, kind: r.kind, shape: s, first_seen: r.observed_at, last_seen: r.observed_at, events: 0, alerted_events: 0, sample_event_ids: [] };
      g.events++; if (r.alerted) g.alerted_events++; if (g.sample_event_ids.length < 5) g.sample_event_ids.push(r.event_id);
      if (r.observed_at < g.first_seen) g.first_seen = r.observed_at; if (r.observed_at > g.last_seen) g.last_seen = r.observed_at; groups.set(k, g);
    }
  }
  const items = [...groups.entries()].filter(([k, g]) => !baseline.has(k) && g.alerted_events === 0).map(([, g]) => ({ key: entryKey(g.asset_id, g.kind, g.shape), ...g,
    classification: 'behavioral-anomaly', confidence: 'low', raises_alert: false,
    baseline: firstOfKind.get(`${g.asset_id}|${g.kind}`) >= qStart ? 'insufficient' : 'available', other_assets_with_shape: everywhere.get(`${g.kind}|${g.shape}`).size - 1,
    enrichment_requests: ENRICH[g.kind], statement: STATEMENT.en, statement_ar: STATEMENT.ar }));
  return { window: { queue_from: qStart, baseline_from: bStart, to: new Date(now).toISOString() }, items: items.sort((a, b) => b.last_seen.localeCompare(a.last_seen)) };
}

export function normalizeReview(input) {
  object(input, ['status', 'rationale'], 'unknown_behavior_review');
  return { status: choice(input.status, ['enrichment-requested', 'expected-benign', 'needs-detection-rule'], 'unknown_behavior_status'), rationale: text(input.rationale, 'unknown_behavior_rationale', 2000) };
}
