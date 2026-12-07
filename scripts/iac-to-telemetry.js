// CG-217 Convert a saved Checkov JSON report into a cg.telemetry/1 devsecops.iac_scan event, offline.
// node scripts/iac-to-telemetry.js --input checkov.json --declaration iac-declaration.json --output out.json
// The declaration names the repository, the exact commit, the Checkov version and which severities block a merge.
// Code blocks from the report are dropped. Nothing here deploys, fixes or calls a cloud API.
import fs from 'node:fs';
import { MAX_INGEST_BYTES } from '../lib/common.js';
import { validateIacDeclaration, checkovToIacScan } from '../lib/iac-gate.js';

const args = process.argv.slice(2);
const arg = name => { const i = args.indexOf(name), v = i < 0 ? null : args[i + 1]; if (!v || v.startsWith('--')) throw Error('iac_argument_required'); return v; };
const read = p => { if (fs.statSync(p).size > 20 * MAX_INGEST_BYTES) throw Error('iac_input_too_large'); return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^﻿/, '')); };
try {
  const declaration = validateIacDeclaration(read(arg('--declaration')));
  const details = checkovToIacScan(read(arg('--input')), declaration);
  const asset = { external_id: `repository:${declaration.repository_ref}`, hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] };
  const content = JSON.stringify({ schema_version: 'cg.telemetry/1', events: [{ event_id: `iac-${declaration.commit_sha}`, kind: 'devsecops.iac_scan', observed_at: declaration.scanned_at, asset, details }] });
  if (Buffer.byteLength(content) > MAX_INGEST_BYTES) throw Error('iac_output_too_large');
  fs.writeFileSync(arg('--output'), content, { mode: 0o600, flag: 'wx' });
  console.log(JSON.stringify({ violations: details.violations.length, frameworks: details.frameworks.map(f => f.framework) }));
} catch (error) {
  const code = error.code ?? error.message;
  console.error('Checkov import refused:', /^(invalid_|unknown_)?iac_/.test(code) ? code : 'invalid_input_or_output');
  process.exitCode = 2;
}
