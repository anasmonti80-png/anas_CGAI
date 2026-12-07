#!/usr/bin/env node
// CG-250 Builds the ATT&CK change set CyberGuard reviews before upgrading or retiring detection mappings. Reads two
// MITRE ATT&CK Enterprise STIX 2.1 bundles downloaded from github.com/mitre/cti (tags ATT&CK-v<version>) and writes
// only what concerns the techniques and tactics CyberGuard maps: revoked (with the revoking technique, its name and
// tactics), deprecated, renamed and version changes, renamed or added tactics, and the detection data model counts.
// Nothing is downloaded here; pass local files.
// usage: node scripts/attack-change-set.js <old.json> <old-version> <old-date> <new.json> <new-version> <new-date> <out.json>
import fs from 'node:fs';
import crypto from 'node:crypto';
import { MAPPINGS, TECHNIQUES, TACTICS } from '../lib/attack-mapping.js';

const [oldPath, oldVer, oldDate, newPath, newVer, newDate, out] = process.argv.slice(2);
if (!out) { console.error('usage: attack-change-set.js <old.json> <old-version> <old-date> <new.json> <new-version> <new-date> <out.json>'); process.exit(2); }
const load = p => { const raw = fs.readFileSync(p), objects = JSON.parse(raw).objects, ext = o => (o.external_references || []).find(r => r.source_name === 'mitre-attack')?.external_id;
  const byStix = new Map(objects.map(o => [o.id, o])), tech = new Map(), tactics = new Map(), revokedBy = new Map(), types = {};
  for (const o of objects) { types[o.type] = (types[o.type] || 0) + 1; if (o.type === 'attack-pattern' && ext(o)) tech.set(ext(o), o); if (o.type === 'x-mitre-tactic') tactics.set(ext(o), o); if (o.type === 'relationship' && o.relationship_type === 'revoked-by') revokedBy.set(o.source_ref, o.target_ref); }
  const shortToTa = new Map([...tactics].map(([id, o]) => [o.x_mitre_shortname, id]));
  return { sha256: crypto.createHash('sha256').update(raw).digest('hex'), ext, byStix, tech, tactics, revokedBy, types, shortToTa, dataSources: objects.filter(o => o.type === 'x-mitre-data-source') };
};
const A = load(oldPath), B = load(newPath), status = o => o.revoked ? 'revoked' : o.x_mitre_deprecated ? 'deprecated' : 'active';
const tacticsOf = (b, o) => [...new Set((o.kill_chain_phases || []).filter(k => k.kill_chain_name === 'mitre-attack').map(k => b.shortToTa.get(k.phase_name)).filter(Boolean))];
const ids = [...new Set([...Object.keys(TECHNIQUES), ...MAPPINGS.flatMap(m => m.techniques)])].filter(t => /^T1\d{3}(\.\d{3})?$/.test(t) && B.tech.has(t)).sort();
const techniques = ids.map(id => { const n = B.tech.get(id), o = A.tech.get(id), row = { id, status: status(n), name: n.name, version: n.x_mitre_version || null, previous: o ? { status: status(o), name: o.name, version: o.x_mitre_version || null } : null };
  if (n.revoked) { const t = B.byStix.get(B.revokedBy.get(n.id)); row.revoked_by = t ? { id: B.ext(t), name: t.name, tactics: tacticsOf(B, t), status: status(t) } : null; } else row.tactics = tacticsOf(B, n);
  return row; }).filter(r => r.status !== 'active' || !r.previous || r.previous.status !== 'active' || r.previous.name !== r.name);
const tactics = [...B.tactics].map(([id, o]) => ({ id, name: o.name, previous_name: A.tactics.get(id)?.name || null })).filter(t => t.previous_name !== t.name).sort((a, b) => a.id.localeCompare(b.id));
const result = { schema_version: 'cg.attack-change-set/1', domain: 'enterprise-attack',
  from: { version: oldVer, released: oldDate, source: `https://github.com/mitre/cti/tree/ATT%26CK-v${oldVer}/enterprise-attack/enterprise-attack.json`, sha256: A.sha256 },
  to: { version: newVer, released: newDate, source: `https://github.com/mitre/cti/tree/ATT%26CK-v${newVer}/enterprise-attack/enterprise-attack.json`, sha256: B.sha256 },
  mapped_techniques_checked: ids.length, techniques, tactics, cyberguard_tactics_checked: Object.keys(TACTICS).filter(t => B.tactics.has(t)).length,
  data_model: { from: { techniques: A.types['attack-pattern'] || 0, data_sources: A.dataSources.length, data_sources_deprecated: A.dataSources.filter(d => d.x_mitre_deprecated).length, data_components: A.types['x-mitre-data-component'] || 0, detection_strategies: A.types['x-mitre-detection-strategy'] || 0, analytics: A.types['x-mitre-analytic'] || 0 },
    to: { techniques: B.types['attack-pattern'] || 0, data_sources: B.dataSources.length, data_sources_deprecated: B.dataSources.filter(d => d.x_mitre_deprecated).length, data_components: B.types['x-mitre-data-component'] || 0, detection_strategies: B.types['x-mitre-detection-strategy'] || 0, analytics: B.types['x-mitre-analytic'] || 0 } } };
fs.writeFileSync(out, JSON.stringify(result, null, 1) + '\n');
console.log(JSON.stringify({ techniques: techniques.length, tactics: tactics.length, out }));
