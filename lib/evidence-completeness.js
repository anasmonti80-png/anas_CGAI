// CG-249 Threat evidence completeness score. For a case, shows which of the six signal domains (endpoint, identity,
// network, cloud, email, backup) delivered evidence around the case and which are missing, against the domains its
// detections need to be judged. A weak suspicion is never promoted while required logs are missing: verification or
// compromise confirmation of a case whose classified confidence is low (CG-244) is refused until the missing domains
// deliver evidence. A stronger case may still be promoted, and the missing domains are recorded with the decision.
// Reference: CISA and ASD "Best practices for event logging and threat detection" (2024-08-21): visibility depends on
// collecting and centralizing logs from each of these sources; absent logs are a limit, not evidence of absence.
import { fail } from './common.js';

export const DOMAINS = ['endpoint', 'identity', 'network', 'cloud', 'email', 'backup'];
const MATCH = {
  endpoint: k => k.startsWith('endpoint.') || ['agent.inventory_report', 'change.sensitive', 'file.triage', 'protection.observed', 'linux.security_posture', 'mdm.device_posture', 'software.inventory'].includes(k),
  identity: k => k.startsWith('identity.') || k === 'auth.failed',
  network: k => k.startsWith('network.') || k.startsWith('remote.') || k.startsWith('discovery.') || k.startsWith('wireless.') || ['firewall.ruleset', 'log.batch', 'nac.policy'].includes(k),
  cloud: k => k.startsWith('cloud.') || k.startsWith('k8s.') || k.startsWith('container.'),
  email: k => k.startsWith('email.'),
  backup: k => k.startsWith('resilience.backup_') || ['resilience.restore_readiness', 'resilience.recovery_drill', 'resilience.integrity_proof'].includes(k),
};
export const domainOf = kind => DOMAINS.find(d => MATCH[d](String(kind))) || null;
// Domains bound to the case's assets; the others (directory, tenant, mail) are judged across the organization.
export const ASSET_BOUND = ['endpoint', 'network', 'backup'];

// The first matching family decides (EMAIL-PHISHING-EXPOSURE is an email detection, not a network one).
const NEEDS = [
  [/MAIL|PHISH|SPF|DMARC|DKIM/i, 'email', ['email', 'identity', 'endpoint']],
  [/CLOUD|AWS|AZURE|GCP|K8S|IAM/i, 'cloud', ['cloud', 'identity']],
  [/RAN|RANSOM|ENCRYPT|WIPE|SHADOW|BACKUP/i, 'ransomware', ['endpoint', 'backup', 'network']],
  [/AUTH|SIGNIN|SPRAY|BRUTE|MFA|IDENT|PASSWORD/i, 'identity', ['identity', 'endpoint', 'network']],
  [/REMOTE|RDP|SSH|VNC|ANYDESK|TEAMVIEWER/i, 'remote-access', ['endpoint', 'identity', 'network']],
  [/FW|FIREWALL|NET|DNS|NAC|PORT|LATERAL|EXPOS/i, 'network', ['network', 'endpoint']],
];
export function requiredDomains(ruleIds) {
  const fams = [], need = new Set();
  for (const r of ruleIds) { const hit = NEEDS.filter(([re]) => re.test(r)).slice(0, 1); for (const [, f, ds] of hit.length ? hit : [[null, 'general', ['endpoint', 'identity', 'network']]]) { if (!fams.includes(f)) fams.push(f); ds.forEach(d => need.add(d)); } }
  if (!ruleIds.length) ['endpoint', 'identity', 'network'].forEach(d => need.add(d));
  return { families: fams, domains: DOMAINS.filter(d => need.has(d)) };
}

// rows: [{kind, events, sources, last_at, scope:'asset'|'organization'}] observed inside the case window.
export function assess({ ruleIds, rows, window }) {
  const { families, domains: required } = requiredDomains(ruleIds);
  const domains = DOMAINS.map(d => {
    const mine = rows.filter(r => domainOf(r.kind) === d && (ASSET_BOUND.includes(d) ? r.scope === 'asset' : r.scope === 'organization'));
    const events = mine.reduce((n, r) => n + r.events, 0), req = required.includes(d);
    return { domain: d, required: req, scope: ASSET_BOUND.includes(d) ? 'case-assets' : 'organization', status: events ? 'available' : req ? 'missing' : 'not-collected', events, sources: Math.max(0, ...mine.map(r => r.sources)), kinds: mine.map(r => r.kind).sort(), last_at: mine.map(r => r.last_at).sort().at(-1) || null };
  });
  const have = domains.filter(d => d.required && d.status === 'available').length, missing = domains.filter(d => d.status === 'missing').map(d => d.domain);
  return { window, families, required_domains: required, domains, score: required.length ? Math.round(have / required.length * 100) : 100, missing_required: missing, complete: !missing.length,
    available_domains: domains.filter(d => d.status === 'available').length };
}

// A low classified confidence with missing required logs is a weak suspicion and is never promoted.
export function assertPromotable(completeness, confidence) {
  const weak = confidence.band === 'low';
  fail(completeness.complete || !weak, 409, `weak_suspicion_with_incomplete_logs:${completeness.missing_required.join(',')}`);
  return { weak, complete: completeness.complete, missing_required: completeness.missing_required, score: completeness.score, confidence_score: confidence.score };
}
