// CG-254 Threat source integrity. Advisories, vendor and research reports, GitHub pages and language-model output are
// untrusted inputs. Each one enters a review zone: its source is classified (government, standards body, vendor,
// community or model-generated) and checked (HTTPS, look-alike or punycode host, address literal), its publication
// date is required and checked (not in the future, consistent with an advisory identifier or a dated URL, stale after
// two years) and its text is scanned for prompt injection (CG-121) and kept only as sanitized data. A different person
// reviews it. A plain-HTTP, address-literal or punycode source cannot be accepted; a look-alike host, a claimed
// government source on another host or a date that disagrees with its identifier needs the reviewer's acknowledgement.
// Model output can be accepted only with an accepted non-model source that corroborates it, and material carrying
// high-severity injection findings only when the reviewer acknowledges them. Accepted material is a reference,
// never an instruction.
import { createHash } from 'node:crypto';
import { fail, object, text, choice } from './common.js';
import { detect, sanitize } from './prompt-guard.js';
import { advisoryDate } from './threat-casebook.js';

export const SOURCE_TYPES = ['government-advisory', 'vendor-report', 'research-report', 'github', 'llm-output', 'other'];
export const KNOWN = [
  ['government', ['cisa.gov', 'ic3.gov', 'nsa.gov', 'fbi.gov', 'cyber.gov.au', 'ncsc.gov.uk', 'cyber.gc.ca', 'ncsc.govt.nz', 'csa.gov.sg', 'bsi.bund.de', 'cert.ssi.gouv.fr', 'nca.gov.sa', 'enisa.europa.eu']],
  ['standards', ['attack.mitre.org', 'cve.org', 'cwe.mitre.org', 'd3fend.mitre.org', 'atlas.mitre.org', 'nvd.nist.gov', 'csrc.nist.gov', 'nist.gov', 'first.org', 'owasp.org', 'cisecurity.org']],
  ['vendor', ['microsoft.com', 'cisco.com', 'paloaltonetworks.com', 'fortinet.com', 'google.com', 'aws.amazon.com', 'crowdstrike.com', 'mandiant.com', 'sophos.com', 'kaspersky.com', 'eset.com', 'trendmicro.com']],
  ['community', ['github.com', 'raw.githubusercontent.com', 'gitlab.com', 'medium.com']],
];
const BRANDS = ['cisa', 'mitre', 'nist', 'microsoft', 'cisco', 'ncsc', 'github', 'fortinet', 'paloalto', 'crowdstrike', 'mandiant'];
const under = (host, d) => host === d || host.endsWith(`.${d}`);

export function classifySource(url, sourceType) {
  let u; try { u = new URL(url); } catch { fail(false, 400, 'source_url_invalid'); }
  const host = u.hostname.toLowerCase(), flags = [];
  if (u.protocol !== 'https:') flags.push('not-https');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[')) flags.push('address-literal-host');
  if (host.split('.').some(l => l.startsWith('xn--'))) flags.push('punycode-host');
  const hit = KNOWN.find(([, ds]) => ds.some(d => under(host, d)));
  let category = sourceType === 'llm-output' ? 'model-generated' : hit ? hit[0] : 'unlisted';
  if (!hit && BRANDS.some(b => host.replace(/[0-9]/g, m => ({ 0: 'o', 1: 'i', 3: 'e', 5: 's' })[m] || m).includes(b))) flags.push('look-alike-host');
  if (sourceType === 'government-advisory' && category !== 'government') flags.push('claimed-government-source-not-government-host');
  return { host, category, flags };
}

export function checkDate(publishedAt, { now, url, advisoryId }) {
  const s = String(publishedAt || ''); fail(/^\d{4}-\d{2}-\d{2}$/.test(s) && Number.isFinite(Date.parse(s)), 400, 'source_publication_date_required');
  const t = Date.parse(`${s}T00:00:00Z`), flags = [];
  fail(t <= now + 86400000, 400, 'source_publication_date_in_future'); fail(t >= Date.UTC(1995, 0, 1), 400, 'source_publication_date_implausible');
  const derived = advisoryDate({ ref: advisoryId || '', url: url || '' });
  if (derived.published_at && Math.abs(Date.parse(`${derived.published_at}T00:00:00Z`) - t) > 86400000) flags.push(`date-mismatch-with-${derived.basis.startsWith('advisory') ? 'advisory-identifier' : 'url'}:${derived.published_at}`);
  const ageDays = Math.floor((now - t) / 86400000); if (ageDays > 730) flags.push('stale-over-two-years');
  return { published_at: s, age_days: ageDays, derived: derived.published_at ? derived : null, flags };
}

export function intake(input, { now }) {
  object(input, ['source_type', 'url', 'title', 'publisher', 'advisory_id', 'published_at', 'content', 'model'], 'source_intake');
  const source_type = choice(input.source_type, SOURCE_TYPES, 'source_type'), url = text(input.url, 'source_url', 2000), title = text(input.title, 'source_title', 300);
  fail(typeof input.content === 'string' && input.content.trim().length >= 1 && input.content.length <= 200000, 400, 'source_content_required_up_to_200000_characters');
  if (source_type === 'llm-output') text(input.model, 'source_model', 100);
  const advisory_id = input.advisory_id ? text(input.advisory_id, 'source_advisory_id', 40) : null;
  const src = classifySource(url, source_type), date = checkDate(input.published_at, { now, url, advisoryId: advisory_id }), findings = detect(input.content);
  const blocking = src.flags.filter(f => ['not-https', 'address-literal-host', 'punycode-host'].includes(f)), warnings = [...src.flags, ...date.flags].filter(f => !blocking.includes(f) && f !== 'stale-over-two-years');
  return { source_type, url, host: src.host, category: src.category, title: sanitize(title).slice(0, 300), publisher: input.publisher ? sanitize(text(input.publisher, 'source_publisher', 200)) : null, advisory_id, model: source_type === 'llm-output' ? sanitize(input.model) : null,
    published_at: date.published_at, age_days: date.age_days, derived_date: date.derived, flags: [...src.flags, ...date.flags], blocking_flags: blocking, warning_flags: warnings,
    injection_findings: findings, injection_high: findings.some(f => f.severity === 'high'), content_sha256: createHash('sha256').update(input.content).digest('hex'), content_length: input.content.length, content_excerpt: sanitize(input.content) };
}

export function normalizeReview(input) {
  object(input, ['decision', 'note', 'injection_acknowledged', 'flags_acknowledged', 'corroborating_ids'], 'source_review');
  return { decision: choice(input.decision, ['accepted', 'rejected'], 'source_review_decision'), note: text(input.note, 'source_review_note', 2000), injection_acknowledged: input.injection_acknowledged === true, flags_acknowledged: input.flags_acknowledged === true,
    corroborating_ids: Array.isArray(input.corroborating_ids) ? input.corroborating_ids.filter(x => Number.isInteger(x)).slice(0, 10) : [] };
}
