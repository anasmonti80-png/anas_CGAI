// CG-218 Convert a saved Trivy JSON report into a cg.telemetry/1 devsecops.trivy_scan event, offline.
// node scripts/trivy-to-telemetry.js --input trivy.json --declaration trivy-declaration.json --output out.json
// The declaration names the artifact, the authorization, the Trivy version and binary digest, the scanners run, whether
// secret scanning is in scope, and the vulnerability database date. Secret matches and code lines are dropped.
import fs from 'node:fs';
import { MAX_INGEST_BYTES } from '../lib/common.js';
import { validateTrivyDeclaration, trivyToScan } from '../lib/trivy-adapter.js';

const args = process.argv.slice(2);
const arg = name => { const i = args.indexOf(name), v = i < 0 ? null : args[i + 1]; if (!v || v.startsWith('--')) throw Error('trivy_argument_required'); return v; };
const read = p => { if (fs.statSync(p).size > 50 * MAX_INGEST_BYTES) throw Error('trivy_input_too_large'); return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^﻿/, '')); };
try {
  const declaration = validateTrivyDeclaration(read(arg('--declaration')));
  const details = trivyToScan(read(arg('--input')), declaration);
  const asset = { external_id: `artifact:${declaration.artifact_ref}`, hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] };
  const content = JSON.stringify({ schema_version: 'cg.telemetry/1', events: [{ event_id: `trivy-${declaration.scan_ref}`, kind: 'devsecops.trivy_scan', observed_at: declaration.scanned_at, asset, details }] });
  if (Buffer.byteLength(content) > MAX_INGEST_BYTES) throw Error('trivy_output_too_large');
  fs.writeFileSync(arg('--output'), content, { mode: 0o600, flag: 'wx' });
  console.log(JSON.stringify({ vulnerabilities: details.vulnerabilities.length, credential_findings: details.credential_findings.length, misconfigurations: details.misconfigurations.length }));
} catch (error) {
  const code = error.code ?? error.message;
  console.error('Trivy import refused:', /^(invalid_|unknown_)?trivy_/.test(code) ? code : 'invalid_input_or_output');
  process.exitCode = 2;
}
