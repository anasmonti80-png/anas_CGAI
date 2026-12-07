// CG-251 ATT&CK detection schema migration. From ATT&CK v18 the detection model is Detection Strategies (DETxxxx) that
// detect techniques, each with Analytics (ANxxxx) per platform that reference Data Components (DCxxxx) through log
// sources (name and channel) and list the elements to tune; Data Sources are all deprecated (38 of 38 in v20.0) and Data
// Components no longer reference them. This parser reads either model from a STIX bundle: the Detection Strategy model
// whenever the bundle has it, and the older Data Component "detects" model only for bundles that predate it, flagged as
// legacy. Deprecated Data Sources are never used as the basis. Revoked and deprecated objects are skipped.
import { fail } from './common.js';

const ext = o => (o.external_references || []).find(r => r.source_name === 'mitre-attack')?.external_id || null;
const live = o => o && !o.revoked && !o.x_mitre_deprecated;

export function parseDetectionModel(objects, { techniques: only } = {}) {
  fail(Array.isArray(objects) && objects.length, 400, 'attack_bundle_requires_objects');
  const byId = new Map(objects.map(o => [o.id, o])), want = only ? new Set(only) : null, out = new Map(), warnings = [];
  const techId = new Map(objects.filter(o => o.type === 'attack-pattern' && live(o) && ext(o)).map(o => [o.id, ext(o)]));
  const strategies = objects.filter(o => o.type === 'x-mitre-detection-strategy' && live(o));
  const sources = objects.filter(o => o.type === 'x-mitre-data-source'), deprecatedSources = sources.filter(o => o.x_mitre_deprecated || o.revoked).length;
  const rels = objects.filter(o => o.type === 'relationship' && o.relationship_type === 'detects' && live(o));
  const add = (t, key, item) => { if (want && !want.has(t)) return; const x = out.get(t) || { technique: t, strategies: [], legacy_data_components: [] }; x[key].push(item); out.set(t, x); };
  const dc = ref => { const d = byId.get(ref); return d && live(d) ? { id: ext(d), name: d.name } : null; };
  let schema;
  if (strategies.length) {
    schema = 'detection-strategies';
    const detects = new Map(); for (const r of rels) if (r.source_ref.startsWith('x-mitre-detection-strategy--') && techId.has(r.target_ref)) detects.set(r.source_ref, [...(detects.get(r.source_ref) || []), techId.get(r.target_ref)]);
    for (const s of strategies) {
      const analytics = (s.x_mitre_analytic_refs || []).map(a => byId.get(a)).filter(live).map(a => ({ id: ext(a), platforms: a.x_mitre_platforms || [],
        log_sources: (a.x_mitre_log_source_references || []).map(l => ({ data_component: dc(l.x_mitre_data_component_ref), name: l.name, channel: l.channel })).filter(l => l.data_component),
        mutable_elements: (a.x_mitre_mutable_elements || []).map(m => m.field) })).sort((a, b) => a.id.localeCompare(b.id));
      for (const t of detects.get(s.id) || []) add(t, 'strategies', { id: ext(s), name: s.name, version: s.x_mitre_version || null, analytics });
    }
    if (rels.some(r => r.source_ref.startsWith('x-mitre-data-component--'))) warnings.push('legacy_data_component_detects_ignored_detection_strategies_present');
  } else {
    schema = 'legacy-data-components';
    warnings.push('legacy_model_only_no_detection_strategies');
    for (const r of rels) if (r.source_ref.startsWith('x-mitre-data-component--') && techId.has(r.target_ref)) { const d = byId.get(r.source_ref); if (!live(d)) continue; const src = byId.get(d.x_mitre_data_source_ref);
      add(techId.get(r.target_ref), 'legacy_data_components', { id: ext(d), name: d.name, data_source: src ? { id: ext(src), name: src.name, deprecated: !live(src) } : null }); }
  }
  if (sources.length && deprecatedSources === sources.length) warnings.push('data_sources_deprecated_not_used_as_basis');
  for (const x of out.values()) { x.strategies.sort((a, b) => a.id.localeCompare(b.id)); x.legacy_data_components.sort((a, b) => a.name.localeCompare(b.name)); }
  return { schema, spec_versions: [...new Set(objects.map(o => o.x_mitre_attack_spec_version).filter(Boolean))].sort(), data_sources: { total: sources.length, deprecated: deprecatedSources }, warnings,
    techniques: [...out.values()].sort((a, b) => a.technique.localeCompare(b.technique)) };
}

// Which CyberGuard evidence kinds carry each ATT&CK Data Component. Engineering judgement from the CyberGuard telemetry
// schemas (for example change.sensitive categories registry, file, service, software, firewall, account, policy), not a
// MITRE mapping; a component that is not listed is reported as not collected.
export const DC_KINDS = {
  DC0002: { name: 'User Account Authentication', kinds: ['auth.failed', 'identity.signin_activity', 'remote.authenticated'] },
  DC0067: { name: 'Logon Session Creation', kinds: ['remote.authenticated', 'remote.active', 'identity.signin_activity'] },
  DC0088: { name: 'Logon Session Metadata', kinds: ['remote.active', 'remote.ended'] },
  DC0032: { name: 'Process Creation', kinds: ['endpoint.process_causality'] },
  DC0064: { name: 'Command Execution', kinds: ['endpoint.process_causality'] },
  DC0029: { name: 'Script Execution', kinds: ['endpoint.process_causality'] },
  DC0033: { name: 'Process Termination', kinds: ['endpoint.defense_tamper'] },
  DC0060: { name: 'Service Creation', kinds: ['change.sensitive'] },
  DC0065: { name: 'Service Modification', kinds: ['change.sensitive'] },
  DC0063: { name: 'Windows Registry Key Modification', kinds: ['change.sensitive'] },
  DC0061: { name: 'File Modification', kinds: ['change.sensitive', 'endpoint.ransomware_signals'] },
  DC0039: { name: 'File Creation', kinds: ['change.sensitive', 'file.triage'] },
  DC0040: { name: 'File Deletion', kinds: ['change.sensitive', 'endpoint.ransomware_signals'] },
  DC0051: { name: 'Firewall Rule Modification', kinds: ['change.sensitive', 'firewall.ruleset'] },
  DC0043: { name: 'Firewall Disable', kinds: ['change.sensitive', 'firewall.ruleset'] },
  DC0018: { name: 'Host Status', kinds: ['endpoint.defense_tamper', 'endpoint.tamper_resilience', 'protection.observed'] },
  DC0078: { name: 'Network Traffic Flow', kinds: ['log.batch'] },
  DC0082: { name: 'Network Connection Creation', kinds: ['remote.attempt', 'log.batch'] },
  DC0038: { name: 'Application Log Content', kinds: ['log.batch'] },
  DC0096: { name: 'Passive DNS', kinds: ['network.protective_dns', 'network.dns_integrity'] },
  DC0066: { name: 'Active Directory Object Modification', kinds: ['identity.directory_audit', 'identity.key_credential_change'] },
  DC0071: { name: 'Active Directory Object Access', kinds: ['identity.directory_replication'] },
  DC0094: { name: 'Group Modification', kinds: ['identity.directory_audit', 'identity.privileged_access'] },
};
export const dcKinds = id => DC_KINDS[id]?.kinds || [];

// For each CyberGuard rule: the ATT&CK detection strategies for its techniques and whether CyberGuard collects the
// data components their analytics need; the rule's own sensor kinds show which of those it actually reads.
export function ruleCoverage(mappings, model) {
  const byTech = new Map(model.techniques.map(t => [t.technique, t]));
  return mappings.map(m => {
    const techs = m.techniques.map(t => ({ technique: t, strategies: (byTech.get(t)?.strategies || []).map(s => ({ id: s.id, name: s.name, analytics: s.analytics.length, platforms: [...new Set(s.analytics.flatMap(a => a.platforms))].sort() })), has_model: byTech.has(t) }));
    const dcs = new Map(); for (const t of m.techniques) for (const s of byTech.get(t)?.strategies || []) for (const a of s.analytics) for (const l of a.log_sources) dcs.set(l.data_component.id, l.data_component.name);
    const components = [...dcs].map(([id, name]) => { const k = dcKinds(id); return { id, name, cyberguard_kinds: k, collected: k.length > 0, read_by_rule: k.some(x => m.sensor_kinds.includes(x)) }; }).sort((a, b) => a.id.localeCompare(b.id));
    return { rule: m.rule, use_case: m.use_case, use_case_ar: m.use_case_ar, attack_basis: m.attack_basis || 'catalog', techniques: techs, data_components: components,
      status: !techs.some(t => t.strategies.length) ? 'no-detection-strategy' : components.some(c => c.read_by_rule) ? 'rule-reads-a-required-component' : components.some(c => c.collected) ? 'component-collected-not-read-by-rule' : 'components-not-collected' };
  });
}
