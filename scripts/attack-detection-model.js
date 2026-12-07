#!/usr/bin/env node
// CG-251 Extracts the ATT&CK detection model (Detection Strategies, Analytics, Data Components and log sources) for the
// techniques CyberGuard maps, and for their replacements in the ATT&CK change set, from a local MITRE ATT&CK
// Enterprise STIX 2.1 bundle (github.com/mitre/cti tag ATT&CK-v<version>). Nothing is downloaded here.
// usage: node scripts/attack-detection-model.js <bundle.json> <version> <release-date> <out.json>
import fs from 'node:fs';
import crypto from 'node:crypto';
import { MAPPINGS, TECHNIQUES } from '../lib/attack-mapping.js';
import { loadChangeSet } from '../lib/knowledge-freshness.js';
import { parseDetectionModel } from '../lib/attack-detection-model.js';

const [bundle, version, released, out] = process.argv.slice(2);
if (!out) { console.error('usage: attack-detection-model.js <bundle.json> <version> <release-date> <out.json>'); process.exit(2); }
const raw = fs.readFileSync(bundle), objects = JSON.parse(raw).objects, cs = loadChangeSet();
const techniques = [...new Set([...Object.keys(TECHNIQUES), ...MAPPINGS.flatMap(m => m.techniques), ...cs.techniques.flatMap(t => t.revoked_by ? [t.revoked_by.id] : [])])].filter(t => /^T1\d{3}(\.\d{3})?$/.test(t));
const model = parseDetectionModel(objects, { techniques });
const ext = o => (o.external_references || []).find(r => r.source_name === 'mitre-attack')?.external_id;
const data_components = Object.fromEntries(objects.filter(o => o.type === 'x-mitre-data-component' && !o.revoked && !o.x_mitre_deprecated).map(o => [ext(o), o.name]).sort());
const result = { schema_version: 'cg.attack-detection-model/1', domain: 'enterprise-attack', attack: { version, released, source: `https://github.com/mitre/cti/tree/ATT%26CK-v${version}/enterprise-attack/enterprise-attack.json`, sha256: crypto.createHash('sha256').update(raw).digest('hex') },
  techniques_requested: techniques.length, data_components, ...model };
fs.writeFileSync(out, JSON.stringify(result) + '\n');
console.log(JSON.stringify({ schema: model.schema, techniques: model.techniques.length, strategies: model.techniques.reduce((n, t) => n + t.strategies.length, 0), warnings: model.warnings, bytes: fs.statSync(out).size }));
