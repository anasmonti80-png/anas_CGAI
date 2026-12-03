import fs from 'node:fs';
import { MAX_INGEST_BYTES } from '../lib/common.js';
import { prepareDnsIntegrity } from '../lib/dns-integrity.js';

const args = process.argv.slice(2);
function arg(name) {
  const index = args.indexOf(name);
  if (index < 0 || !args[index + 1] || args[index + 1].startsWith('--')) throw Error('dns_integrity_missing_argument');
  return args[index + 1];
}

try {
  const input = arg('--input');
  const output = arg('--output');
  const observed_at = new Date().toISOString();
  if (fs.statSync(input).size > MAX_INGEST_BYTES) throw Error('dns_integrity_input_too_large');
  const metadata = JSON.parse(fs.readFileSync(input, 'utf8').replace(/^\uFEFF/, ''));
  const details = prepareDnsIntegrity({ scopeRef: arg('--scope-ref'), authorizationRef: arg('--authorization-ref'), metadata, observedAt: observed_at });
  const id = 'dns-integrity:' + details.scope_sha256;
  const event = {
    event_id: id + ':' + observed_at, kind: 'network.dns_integrity', observed_at,
    asset: { external_id: id, hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] },
    details
  };
  const content = JSON.stringify({ schema_version: 'cg.telemetry/1', events: [event] });
  if (Buffer.byteLength(content) > MAX_INGEST_BYTES) throw Error('dns_integrity_output_too_large');
  fs.writeFileSync(output, content, { flag: 'wx', mode: 0o600 });
} catch (error) {
  const known = /^(dns_integrity_|invalid_dns_integrity_|duplicate_dns_integrity_)/;
  const code = error.code ?? error.message;
  console.error('DNS integrity import refused:', known.test(code) ? code : 'invalid_export_or_output');
  process.exitCode = 2;
}
