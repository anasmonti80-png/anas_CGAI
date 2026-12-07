// CG-211 Convert a saved Prowler OSS JSON-OCSF report into cg.telemetry/1 cloud.finding events, offline.
// node scripts/prowler-to-telemetry.js --input prowler-output.ocsf.json --declaration scan-declaration.json --output out.json
// The declaration states the provider, the single account/subscription/project scanned, the Prowler version, and the
// temporary read-only credential window (role or policy names only). Nothing here calls a cloud API or stores a credential.
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { MAX_INGEST_BYTES } from '../lib/common.js';
import { validateDeclaration, prowlerFindings } from '../lib/prowler-adapter.js';

const args = process.argv.slice(2);
const arg = name => { const i = args.indexOf(name), v = i < 0 ? null : args[i + 1]; if (!v || v.startsWith('--')) throw Error('prowler_argument_required'); return v; };
const read = p => { if (fs.statSync(p).size > MAX_INGEST_BYTES) throw Error('prowler_input_too_large'); return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^﻿/, '')); };
try {
  const declaration = validateDeclaration(read(arg('--declaration')));
  const findings = prowlerFindings(read(arg('--input')), declaration);
  const asset = { external_id: `${declaration.provider}:${declaration.account_id}`, hostname: `${declaration.provider.toUpperCase()} ${declaration.account_id}`,
    os_family: 'unknown', device_type: 'unknown', addresses: [] };
  const observed_at = new Date().toISOString();
  const events = findings.map(details => ({ event_id: `prowler-${randomUUID()}`, kind: 'cloud.finding', observed_at, asset, details }));
  const content = JSON.stringify({ schema_version: 'cg.telemetry/1', events });
  if (Buffer.byteLength(content) > MAX_INGEST_BYTES) throw Error('prowler_output_too_large');
  fs.writeFileSync(arg('--output'), content, { mode: 0o600, flag: 'wx' });
  console.log(JSON.stringify({ findings: findings.length, active: findings.filter(f => f.status === 'active').length, provider: declaration.provider }));
} catch (error) {
  const code = error.code ?? error.message;
  console.error('Prowler import refused:', /^(invalid_|unknown_)?prowler_/.test(code) ? code : 'invalid_input_or_output');
  process.exitCode = 2;
}
