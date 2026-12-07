// CG-245 Behavior over actor names. Detection must rest on what happened (event kinds, actions, sequences, counts and
// fields that describe behavior), not on the name of an APT group or ransomware family, and not only on fast-changing
// indicators such as a file hash, an IP address or a domain. Indicators stay useful as context (CG-112 threat
// intelligence, CG-247 feed hygiene) but a detection rule whose every condition is an indicator, or that names an actor,
// is refused. Attribution is a separate, analyst-owned assessment on a case: it records the candidate actor, a
// confidence, the sources and the case evidence, and it never creates, suppresses or re-scores an alert.
import { fail, object, text, choice } from './common.js';

// Names that identify an actor or a malware/ransomware family rather than a behavior. Kept deliberately broad.
export const ACTOR_NAMES = /\b(APT ?\d{1,3}|FIN\d{1,2}|UNC\d{2,5}|TA\d{3,4}|DEV-\d{3,4}|Storm-\d{3,4}|Lazarus|Kimsuky|Andariel|Fancy Bear|Cozy Bear|Sofacy|Turla|Sandworm|Gamaredon|Equation Group|(?:Volt|Salt|Flax|Silk|Linen|Violet|Brass) Typhoon|Midnight Blizzard|Forest Blizzard|Seashell Blizzard|Charming Kitten|MuddyWater|OilRig|Scattered Spider|LAPSUS\$?|Wizard Spider|Evil Corp|LockBit|Conti|BlackCat|ALPHV|Ryuk|REvil|Sodinokibi|Akira|Black ?Basta|Cl0p|Clop|Rhysida|BlackSuit|DarkSide|Emotet|TrickBot|QakBot|Qbot|IcedID|Cobalt Strike)\b/i;
const INDICATOR_FIELD = /(^|[._])(sha256|sha1|md5|imphash|hash|file_hash|ip|ip_address|source_ip|destination_ip|remote_ip|client_ip|domain|fqdn|url|hostname_requested|query)$/i;
const LITERAL = new Set(['equals', 'in', 'starts-with', 'ends-with', 'contains']);

export const actorNamesIn = value => { const out = new Set(); const walk = v => { if (typeof v === 'string') { const m = v.match(new RegExp(ACTOR_NAMES.source, 'gi')); if (m) m.forEach(x => out.add(x)); } else if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === 'object') Object.values(v).forEach(walk); }; walk(value); return [...out]; };

// One condition: behavior, a volatile indicator, or an actor name.
export function conditionBasis(c) {
  if (actorNamesIn(c.value).length) return 'actor-name';
  if (INDICATOR_FIELD.test(c.field) && LITERAL.has(c.operator)) return 'volatile-indicator';
  return 'behavior';
}

// A stage or a single-kind rule: the event kind is itself behavior; it is indicator-only when every condition is an
// indicator (or an actor name) so that the rule would match one specific value rather than an action.
export function logicBasis({ conditions = [] }) {
  const bases = conditions.map(conditionBasis);
  if (bases.includes('actor-name')) return 'actor-name';
  return conditions.length && bases.every(b => b === 'volatile-indicator') ? 'indicator-only' : 'behavior';
}

// A whole rule (correlation rule with stages, or a hypothesis with one logic block) and its title text.
export function ruleBasis({ title = '', title_ar = '', description = '', stages, logic }) {
  const parts = stages ? stages.map(logicBasis) : logic ? [logicBasis(logic)] : [];
  const names = actorNamesIn([title, title_ar, description, ...(stages || []).flatMap(s => s.conditions || []).map(c => c.value), ...(logic?.conditions || []).map(c => c.value)]);
  const indicators = [...(stages || []).flatMap(s => s.conditions || []), ...(logic?.conditions || [])].filter(c => conditionBasis(c) === 'volatile-indicator').map(c => `${c.field} ${c.operator}`);
  const basis = names.length ? 'actor-name' : parts.length && parts.every(p => p === 'indicator-only') ? 'indicator-only' : 'behavior';
  return { basis, actor_names: names, indicator_conditions: indicators };
}

export function assertBehaviorRule(def) {
  const r = ruleBasis(def);
  fail(r.basis !== 'actor-name', 400, 'detection_rule_must_not_name_an_actor');
  fail(r.basis !== 'indicator-only', 400, 'detection_rule_must_describe_behavior_not_only_indicators');
  return r;
}

export function normalizeAttribution(input) {
  object(input, ['actor_name', 'actor_type', 'confidence', 'rationale', 'sources', 'evidence_event_ids'], 'attribution');
  fail(Array.isArray(input.sources) && input.sources.length >= 1 && input.sources.length <= 10, 400, 'attribution_requires_sources');
  fail(Array.isArray(input.evidence_event_ids) && input.evidence_event_ids.length >= 1 && input.evidence_event_ids.length <= 100 && input.evidence_event_ids.every(x => typeof x === 'string'), 400, 'attribution_requires_case_evidence');
  return { actor_name: text(input.actor_name, 'attribution_actor_name', 120), actor_type: choice(input.actor_type, ['state-sponsored-group', 'criminal-group', 'ransomware-family', 'malware-family', 'insider', 'unknown'], 'attribution_actor_type'),
    confidence: choice(input.confidence, ['low', 'moderate', 'high'], 'attribution_confidence'), rationale: text(input.rationale, 'attribution_rationale', 2000),
    sources: input.sources.map((s, i) => { object(s, ['ref', 'published_at'], `attribution_source_${i}`); const ref = text(s.ref, `attribution_source_${i}_ref`, 500); fail(/^https:\/\/\S+$/.test(ref) || /^[A-Z][A-Z0-9-]{2,40}$/.test(ref), 400, `attribution_source_${i}_must_be_https_or_report_id`); const at = s.published_at ?? null; fail(at === null || !Number.isNaN(Date.parse(at)), 400, `invalid_attribution_source_${i}_date`); return { ref, published_at: at }; }),
    evidence_event_ids: input.evidence_event_ids };
}
