// CG-181 disposable-runner Defender lab check. Reads the real agent report collected after the lab turned on
// real-time protection and cloud protection, plus the lab and EICAR results, and computes the same coverage the
// product shows. It prints which CG-181 controls have positive evidence and which are still missing. It never
// claims the MDE part: a GitHub runner is not onboarded to Defender for Endpoint or joined to Entra.
// Usage: node scripts/ci/check-defender-lab.js <agent.json> <lab.json> <eicar.json> <out.json>
import fs from 'node:fs';
import { normalizeWindowsProtection, protectionCoverage } from '../../lib/windows-protection.js';

const read = f => JSON.parse(fs.readFileSync(f, 'utf8').replace(/^﻿/, ''));
const [agentFile, labFile, eicarFile, outFile] = process.argv.slice(2);
if (!outFile) throw new Error('usage: check-defender-lab.js agent.json lab.json eicar.json out.json');
const agent = read(agentFile), lab = read(labFile), eicar = read(eicarFile);
const event = agent.events.find(e => e.kind === 'agent.inventory_report');
if (!event?.details?.windows_protection) throw new Error('agent report has no windows_protection section');
const now = Date.now();
const wp = normalizeWindowsProtection(event.details.windows_protection, event.observed_at, now);
const c = protectionCoverage({ windows_protection: wp }, { now });
const checks = {
  antivirus_active_normal_mode: c.antivirus.state === 'reported-on',
  realtime_on: c.realtime.state === 'reported-on',
  signatures_current: c.signatures.state === 'reported-current',
  maps_on_and_connection_validated: c.cloud.state === 'connectivity-validated',
  eicar_detected_by_defender: eicar.detected === true,
  eicar_file_removed: eicar.file_still_present === false,
};
const result = {
  requirement: 'CG-181', environment: 'GitHub-hosted disposable windows-latest runner (destroyed after the job)',
  collected_at: event.observed_at, lab_steps: lab.steps,
  before: { realtime: lab.before?.RealTimeProtectionEnabled, maps: lab.before?.MAPSReporting, mode: lab.before?.AMRunningMode },
  after: { realtime: lab.after?.RealTimeProtectionEnabled, maps: lab.after?.MAPSReporting, mode: lab.after?.AMRunningMode, tamper_protected: lab.after?.IsTamperProtected },
  coverage: { antivirus: c.antivirus, realtime: c.realtime, signatures: c.signatures, cloud: c.cloud, edr: { state: c.edr.state, sense_service: c.edr.detail.sense_service, onboarding_state: c.edr.detail.onboarding_state } },
  eicar: { exclusions_covering_test_folder: eicar.exclusions_covering_test_folder ?? null, exclusions_lifted_during_test: eicar.exclusions_lifted_during_test ?? null, exclusion_path_count: eicar.exclusion_path_count ?? null, write_error: eicar.write_error ?? null, detected: eicar.detected, threat_name: eicar.threat_name, action_success: eicar.action_success, file_still_present: eicar.file_still_present, removed_after_seconds: eicar.removed_after_seconds ?? null, threat_status_id: eicar.threat_status_id ?? null, cleaning_action_id: eicar.cleaning_action_id ?? null, remediation_time: eicar.remediation_time ?? null, detection_time: eicar.detection_time },
  checks, defender_av_part_positive: Object.values(checks).every(Boolean),
  mde_part: 'not-covered-here: needs an onboarded device, SENSE running, Entra join and a Machines API export',
};
fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2));
for (const [k, v] of Object.entries(checks)) console.log(`${v ? 'POSITIVE' : 'MISSING '} ${k}`);
