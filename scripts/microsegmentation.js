import fs from 'node:fs';
import { MAX_INGEST_BYTES } from '../lib/common.js';
import { normalizeMicrosegmentation } from '../lib/microsegmentation.js';

const args = process.argv.slice(2);
const arg = name => {
  const index = args.indexOf(name), value = index < 0 ? null : args[index + 1];
  if (!value || value.startsWith('--')) throw Error('microsegmentation_argument_required');
  return value;
};
try {
  const input = arg('--input'), output = arg('--output');
  if (fs.statSync(input).size > MAX_INGEST_BYTES) throw Error('microsegmentation_input_too_large');
  const observed_at = new Date().toISOString();
  const details = normalizeMicrosegmentation(JSON.parse(fs.readFileSync(input, 'utf8').replace(/^\uFEFF/, '')), observed_at);
  const external_id = 'microsegmentation:' + details.scope_sha256;
  const event = { kind: 'network.microsegmentation', event_id: external_id + ':' + observed_at, observed_at,
    asset: { external_id, hostname: null, os_family: 'unknown', device_type: 'unknown', addresses: [] }, details };
  const content = JSON.stringify({ schema_version: 'cg.telemetry/1', events: [event] });
  if (Buffer.byteLength(content) > MAX_INGEST_BYTES) throw Error('microsegmentation_output_too_large');
  fs.writeFileSync(output, content, { mode: 0o600, flag: 'wx' });
} catch (error) {
  const code = error.code ?? error.message;
  console.error('Microsegmentation import refused:', /^(invalid_|unknown_|duplicate_)?microsegmentation_/.test(code) ? code : 'invalid_input_or_output');
  process.exitCode = 2;
}
