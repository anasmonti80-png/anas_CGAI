// CG-244 Evidence-first incident classifier. A case is classified only from reviewable evidence: every classification
// carries its confidence level (CG-166) and a scored confidence with the factors behind it, the justifications with the
// events that support each one, every indicator with the source of each sighting, and the alternative hypotheses that
// could explain the same evidence. Hypotheses come from a fixed catalog per detection family and are ruled out or
// supported only by a person with a rationale and case evidence. "Confirmed compromise" is never stated unless a second
// administrator confirmed it (CG-166) after every alternative hypothesis was ruled out.
import { fail, object, text, choice } from './common.js';
import { LEVELS, LEVEL_TEXT } from './incident-confidence.js';

const H = (id, en, ar, check) => ({ id, en, ar, discriminating_evidence: check });
export const HYPOTHESES = [
  { match: /AUTH|SIGNIN|SPRAY|BRUTE|MFA|IDENT|PASSWORD/i, family: 'identity', items: [
    H('user-error', 'A legitimate user mistyped or forgot the password.', 'مستخدم شرعي أخطأ في كلمة المرور أو نسيها.', 'Contact the account owner and compare source address and device with their usual ones.'),
    H('misconfigured-service', 'A service or scheduled task is using an outdated credential.', 'خدمة أو مهمة مجدولة تستخدم بيانات اعتماد قديمة.', 'Look for a fixed interval and a known server as the source.'),
    H('authorized-test', 'An authorized security test or scanner produced the attempts.', 'اختبار أمني أو ماسح مصرح به أنتج المحاولات.', 'Check the validation plans and scanner inventory for this window and source.')] },
  { match: /RAN|RANSOM|ENCRYPT|WIPE|SHADOW/i, family: 'ransomware', items: [
    H('legitimate-bulk-change', 'Backup, archiving, migration or a software update changed many files.', 'نسخ احتياطي أو أرشفة أو ترحيل أو تحديث برنامج غيّر ملفات كثيرة.', 'Match the process and time with the backup and change calendars.'),
    H('authorized-encryption', 'An approved encryption or data-protection tool ran.', 'أداة تشفير أو حماية بيانات معتمدة شُغّلت.', 'Confirm the signed process and the change ticket.'),
    H('sensor-error', 'The sensor misreported or duplicated file events.', 'المستشعر أبلغ خطأً أو كرر أحداث الملفات.', 'Compare with a second sensor or file-system snapshot.')] },
  { match: /REMOTE|RDP|SSH|VNC|ANYDESK|TEAMVIEWER/i, family: 'remote-access', items: [
    H('authorized-admin', 'An authorized administrator or vendor support session.', 'جلسة مسؤول مصرح له أو دعم مورد.', 'Check the access request, ticket and the administrator identity.'),
    H('monitoring-tool', 'A monitoring or inventory tool opened the connection.', 'أداة مراقبة أو جرد فتحت الاتصال.', 'Match the source with the monitoring inventory.')] },
  { match: /FW|FIREWALL|NET|DNS|NAC|PORT|LATERAL|EXPOS/i, family: 'network', items: [
    H('planned-change', 'A planned network or firewall change.', 'تغيير شبكة أو جدار ناري مخطط.', 'Match with the change window and approved change.'),
    H('scanner-or-monitoring', 'An internal scanner or monitoring system produced the traffic.', 'ماسح داخلي أو نظام مراقبة أنتج الحركة.', 'Match the source with the scanner and monitoring inventory.')] },
];
const DEFAULT = [
  H('benign-activity', 'Legitimate activity that matches the rule pattern.', 'نشاط شرعي يطابق نمط القاعدة.', 'Ask the asset owner and compare with normal behaviour of this asset.'),
  H('misconfiguration', 'A misconfiguration rather than an attacker.', 'خطأ في الإعداد وليس مهاجمًا.', 'Review recent configuration changes on the asset.'),
  H('sensor-error', 'A sensor or parsing error.', 'خطأ في المستشعر أو في التحليل.', 'Confirm the raw event at the source.'),
];

export function hypothesesFor(ruleIds) {
  const out = new Map();
  for (const r of ruleIds) { const fams = HYPOTHESES.filter(h => h.match.test(r)); for (const h of fams.length ? fams.flatMap(f => f.items.map(i => ({ ...i, family: f.family }))) : DEFAULT.map(i => ({ ...i, family: 'general' }))) if (!out.has(h.id)) out.set(h.id, h); }
  return [...out.values()];
}

const IP = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]{3,39}$/i, HASH = /^[a-f0-9]{64}$|^[a-f0-9]{40}$|^[a-f0-9]{32}$/i, DOMAIN = /^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;
const IND_KEYS = { ip: /(^|_)(ip|address|source_ip|destination_ip|remote_ip|client_ip)$/i, account: /(^|_)(account|user|username|principal|upn)$/i, domain: /(^|_)(domain|hostname_requested|query|fqdn)$/i, hash: /(^|_)(sha256|sha1|md5|hash)$/i };

// Indicators found in event details, each with every sighting's source.
export function indicatorsOf(events) {
  const map = new Map(), add = (type, value, e) => { const k = `${type}:${value}`; const x = map.get(k) || { type, value, sources: [] }; if (!x.sources.some(s => s.event_id === e.id)) x.sources.push({ event_id: e.id, source_id: e.source_id, source_name: e.source_name || null, kind: e.kind, observed_at: e.observed_at, sanitized_sha256: e.sanitized_sha256 }); map.set(k, x); };
  const walk = (v, key, e) => { if (typeof v === 'string') { const s = v.trim(); if (!s || s.length > 300 || s.startsWith('[REDACTED')) return;
      if (IND_KEYS.hash.test(key) && HASH.test(s)) add('hash', s.toLowerCase(), e); else if (IND_KEYS.ip.test(key) && IP.test(s) && /[.:]/.test(s)) add('ip', s, e); else if (IND_KEYS.account.test(key)) add('account', s, e); else if (IND_KEYS.domain.test(key) && DOMAIN.test(s)) add('domain', s.toLowerCase(), e); }
    else if (Array.isArray(v)) v.forEach(x => walk(x, key, e)); else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, k, e); };
  for (const e of events) walk(e.details, '', e);
  return [...map.values()].sort((a, b) => b.sources.length - a.sources.length || a.type.localeCompare(b.type) || a.value.localeCompare(b.value)).slice(0, 200);
}

export function classify({ caseRow, level, record, alerts, events, dispositions, decisions }) {
  const evById = new Map(events.map(e => [e.id, e])), ref = id => { const e = evById.get(id); return e ? { event_id: e.id, kind: e.kind, source_id: e.source_id, source_name: e.source_name || null, observed_at: e.observed_at, sanitized_sha256: e.sanitized_sha256 } : null; };
  const justifications = alerts.map(a => ({ statement: `Rule ${a.rule_id} matched ${a.evidence_ids.length} event(s): ${a.title}`, statement_ar: `القاعدة ${a.rule_id} طابقت ${a.evidence_ids.length} حدثًا`, alert_id: a.id, evidence: a.evidence_ids.map(ref).filter(Boolean) }));
  for (const d of dispositions) justifications.push({ statement: `An analyst dispositioned alert ${d.alert_id} as ${d.disposition}: ${d.note}`, statement_ar: `صنّف محلل التنبيه ${d.alert_id} بأنه ${d.disposition}`, alert_id: d.alert_id, decided_by: d.decided_by, evidence: (alerts.find(a => a.id === d.alert_id)?.evidence_ids || []).map(ref).filter(Boolean) });
  if (record?.verification_rationale) justifications.push({ statement: `Verified by ${record.verified_by}: ${record.verification_rationale}`, statement_ar: `تحقق منه ${record.verified_by}`, evidence: record.evidence_event_ids.map(ref).filter(Boolean) });
  if (record?.level === 'confirmed-compromise') justifications.push({ statement: `Compromise (${record.compromise_type}) confirmed by ${record.confirmed_by}: ${record.confirmation_rationale}`, statement_ar: `أكد ${record.confirmed_by} الاختراق (${record.compromise_type})`, evidence: record.compromise_evidence_refs.map(r => ({ forensic_ref: r })) });
  const hyps = hypothesesFor(alerts.map(a => a.rule_id)).map(h => { const d = decisions.find(x => x.hypothesis_id === h.id); return { ...h, status: d?.status || 'open', rationale: d?.rationale || null, decided_by: d?.decided_by || null, decided_at: d?.decided_at || null, evidence: d ? JSON.parse(d.evidence_event_ids).map(ref).filter(Boolean) : [] }; });
  const sources = new Set(events.map(e => e.source_id)), tp = dispositions.filter(d => d.disposition === 'true-positive').length, fp = dispositions.filter(d => ['false-positive', 'benign-true-positive'].includes(d.disposition)).length;
  const ruledOut = hyps.filter(h => h.status === 'ruled-out').length, supported = hyps.filter(h => h.status === 'supported').length, rules = new Set(alerts.map(a => a.rule_id)).size;
  const factors = [['independent-sources', Math.min(sources.size, 3) * 8], ['corroborating-rules', Math.min(rules, 3) * 6], ['true-positive-dispositions', Math.min(tp, 2) * 10], ['analyst-verification', LEVELS.indexOf(level) >= 2 ? 15 : 0], ['alternatives-ruled-out', hyps.length ? Math.round(ruledOut / hyps.length * 25) : 0], ['benign-dispositions', -Math.min(fp, 2) * 15], ['alternative-supported', -supported * 20]];
  const score = Math.max(0, Math.min(100, 10 + factors.reduce((s, [, v]) => s + v, 0)));
  const unsupported = justifications.filter(j => !j.evidence.length).length;
  const ready = level === 'verified-security-incident' && hyps.every(h => h.status === 'ruled-out') && !unsupported;
  return { case_id: caseRow.id, title: caseRow.title, level, level_text: LEVEL_TEXT[level], confidence: { score, band: score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low', factors: factors.map(([factor, points]) => ({ factor, points })) },
    justifications, indicators: indicatorsOf(events), alternative_hypotheses: hyps,
    open_alternatives: hyps.filter(h => h.status === 'open').map(h => h.id), justifications_without_evidence: unsupported,
    compromise_confirmation_ready: ready, compromise_stated: level === 'confirmed-compromise',
    statement: level === 'confirmed-compromise' ? `Confirmed compromise (${record.compromise_type}) by a second administrator with forensic evidence.` : `${LEVEL_TEXT[level].en} Compromise is not confirmed.`,
    statement_ar: level === 'confirmed-compromise' ? `اختراق مؤكد (${record.compromise_type}) أكده مسؤول ثانٍ بأدلة جنائية.` : `${LEVEL_TEXT[level].ar} الاختراق غير مؤكد.` };
}

export function normalizeHypothesisDecision(input) {
  object(input, ['hypothesis_id', 'status', 'rationale', 'evidence_event_ids'], 'hypothesis_decision');
  fail(Array.isArray(input.evidence_event_ids) && input.evidence_event_ids.length >= 1 && input.evidence_event_ids.length <= 100 && input.evidence_event_ids.every(x => typeof x === 'string'), 400, 'hypothesis_decision_requires_evidence');
  return { hypothesis_id: text(input.hypothesis_id, 'hypothesis_id', 60), status: choice(input.status, ['ruled-out', 'supported'], 'hypothesis_status'), rationale: text(input.rationale, 'hypothesis_rationale', 2000), evidence_event_ids: input.evidence_event_ids };
}
