// CI check: ingest real collector output files into a disposable store and fail if any is rejected
// or larger than the HTTP ingest limit (the API would answer 413 for it).
// Usage: node scripts/ci-collector-check.js <file.json> [more.json ...]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../lib/store.js';
import { Domain } from '../lib/domain.js';
import { MAX_INGEST_BYTES } from '../lib/common.js';
import { normalizeWindowsExport } from '../lib/windows-events.js';

const files = process.argv.slice(2);
if (!files.length) throw new Error('No collector output files given.');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-ci-collector-'));
const store = new Store(path.join(dir, 'ci.sqlite'));
const domain = new Domain(store);
store.run('INSERT INTO users VALUES (?,?,?,?,?)', 'ci-admin', 'ci-admin', 'ci-not-a-password-hash', 'admin', new Date().toISOString());
const source = domain.createSource('ci-admin', { name: 'CI REAL COLLECTOR RUN', stale_seconds: 86400 });
let failed = 0;
for (const file of files) {
  try {
    const bytes = fs.statSync(file).size;
    if (bytes > MAX_INGEST_BYTES) throw new Error(`file is ${bytes} bytes; the ingest API accepts at most ${MAX_INGEST_BYTES}`);
    const batch = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, ''));
    // cg.windows-export/1 files go through the same normalizer the HTTP endpoint uses. That parser keeps only
    // remote-interactive (RDP, type 10) logons and failed logons; a host without them yields
    // no_supported_windows_events, which is a correct result, so it is reported (with the logon types seen) and
    // not counted as a failure. Any other error (format, provider, fields) still fails the check.
    if (batch.schema_version === 'cg.windows-export/1') {
      try { normalizeWindowsExport(batch); } catch (error) {
        if (error.code !== 'no_supported_windows_events') throw error;
        const types = {}; for (const e of batch.events) { const key = `${e.event_id}/type ${e.data?.LogonType ?? '-'}`; types[key] = (types[key] || 0) + 1; }
        console.log(`PARSED ${path.basename(file)}: ${batch.events.length} record(s) valid, none remote-interactive or failed; logon types seen ${JSON.stringify(types)}`);
        continue;
      }
    }
    const result = batch.schema_version === 'cg.windows-export/1' ? domain.ingest('ci-admin', source.id, normalizeWindowsExport(batch).batch) : domain.ingest('ci-admin', source.id, batch);
    const kinds = batch.schema_version === 'cg.windows-export/1' ? 'windows security events' : [...new Set(batch.events.map(e => e.kind))].join(', ');
    console.log(`ACCEPTED ${path.basename(file)}: ${batch.events.length} event(s) [${kinds}]`, JSON.stringify(result).slice(0, 200));
    for(const event of batch.events.filter(e=>e.kind==='endpoint.tamper_resilience')){
      const row=domain.tamperResilience({limit:100,q:event.asset.external_id}).items.find(r=>r.external_id===event.asset.external_id);
      if(!row||row.platform!==event.details.platform||row.prevention_verified||row.execution_allowed||row.platform==='linux'&&row.reported_block_mode)throw new Error('CG-184 projection/safety boundary missing');
      if(row.platform==='windows'&&row.status==='error')throw new Error('CG-184 Windows read-only status command failed');
      console.log('CG-184 REAL read-only evidence:',JSON.stringify({platform:row.platform,mode:row.effective_mode,status:row.status,sample_status:row.sample.status,blocked_settings:row.sample.blocked_settings,configuration_changes:row.sample.configured_changes,tagged_entries:row.sample.tagged_entries,platform_limit:row.platform_limit,prevention_verified:row.prevention_verified}));
    }
    const windows=batch.events.filter(e=>e.kind==='agent.inventory_report'&&e.details.platform==='windows');
    if(windows.length){
      for(const event of windows){
        if(!event.details.windows_protection)throw new Error('CG-181 Windows protection evidence is missing');
        const row=domain.windowsProtection({limit:100,q:event.asset.external_id}).items.find(r=>r.external_id===event.asset.external_id);
        if(!row||row.visibility!=='reporting'||!row.event_id)throw new Error('CG-181 Windows evidence not projected');
        if(row.antivirus.state==='unknown'||row.realtime.state==='unknown')throw new Error('CG-181 no Windows Defender status evidence on Windows runner');
        if(Object.values(row.firewall).every(c=>c.state==='unknown'))throw new Error('CG-181 no active firewall profile evidence');
        if(Object.values(row.exploit).every(c=>c.state==='unknown'))throw new Error('CG-181 no system exploit mitigation evidence');
        if(row.prevention_verified||row.compromise_proven||row.edr_portal_verified||(row.cloud_connectivity_verified&&row.cloud.detail.connectivity!=='validated'))throw new Error('CG-181 unsupported security claim');
        if(!event.details.windows_protection.asr_policy||row.asr.visibility!=='reporting'||row.asr.execution_allowed)throw new Error('CG-182 ASR source or safety boundary missing');
        console.log('CG-182 REAL Windows ASR read-only evidence:',JSON.stringify({rule_status:row.asr.rule_status,rules:row.asr.rules.length,global_exclusion_status:row.asr.global_exclusion_status,global_exclusions:row.asr.global_exclusions.length,per_rule_exclusion_status:row.asr.per_rule_exclusion_status,per_rule_exclusions:row.asr.per_rule_exclusions.length,audit_status:row.asr.audit_window?.status,events:row.asr.audit_window?.events.length,unassigned_count:row.asr.audit_window?.unassigned_count,execution_allowed:row.asr.execution_allowed}));
        if(!event.details.windows_protection.cfa_policy||row.cfa.visibility!=='reporting'||row.cfa.execution_allowed||row.cfa.backup_replacement)throw new Error('CG-183 CFA source or safety boundary missing');
        console.log('CG-183 REAL Windows CFA read-only evidence:',JSON.stringify({mode:row.cfa.mode,folders_status:row.cfa.folders_status,custom_folders:row.cfa.protected_folders.length,apps_status:row.cfa.apps_status,allowed_apps:row.cfa.allowed_apps.length,audit_status:row.cfa.audit_window?.status,audit:row.cfa.audit_hits,block:row.cfa.block_hits,backup_replacement:row.cfa.backup_replacement,execution_allowed:row.cfa.execution_allowed}));
        if(!event.details.windows_protection.credential_guard||row.credential_guard.visibility!=='reporting'||row.credential_guard.all_identity_abuse_prevented||row.credential_guard.secret_extraction_tested||row.credential_guard.execution_allowed)throw new Error('CG-186 credential guard evidence/safety boundary missing');
        console.log('CG-186 REAL Windows credential guard evidence:',JSON.stringify({status:row.credential_guard.status,state:row.credential_guard.state,vbs:row.credential_guard.vbs,configured:row.credential_guard.configured,running:row.credential_guard.running,hardware:row.credential_guard.hardware,os:row.credential_guard.os,domain_controller:row.credential_guard.domain_controller,license_verified:row.credential_guard.license_verified,all_identity_abuse_prevented:row.credential_guard.all_identity_abuse_prevented}));
        if(!event.details.windows_protection.platform_security||row.platform_security.visibility!=='reporting'||row.platform_security.key_material_collected||row.platform_security.recovery_password_collected||row.platform_security.escrow_verified||row.platform_security.execution_allowed)throw new Error('CG-187 platform security evidence/safety boundary missing');
        console.log('CG-187 REAL Windows platform metadata:',JSON.stringify({secure_boot:row.platform_security.secure_boot,tpm:row.platform_security.tpm,bitlocker:row.platform_security.bitlocker,system_disk_state:row.platform_security.system_disk_state,recovery_material_present:row.platform_security.recovery_material_present,escrow_verified:row.platform_security.escrow_verified,key_material_collected:row.platform_security.key_material_collected}));
        const laps=row.laps_hygiene;
        if(!event.details.windows_protection.laps_hygiene||laps.visibility!=='reporting'||laps.credential_material_collected||laps.directory_escrow_verified||laps.directory_retrieval_verified||laps.execution_allowed||laps.policy===null||laps.event_window===null)throw new Error('CG-191 native LAPS evidence/safety boundary missing');
        if(laps.policy.status==='unavailable'&&laps.event_window.status==='unavailable')throw new Error('CG-191 both read-only LAPS sources unavailable on Windows runner');
        console.log('CG-191 REAL Windows LAPS metadata:',JSON.stringify({policy:laps.policy,event_window:laps.event_window,deployment_state:laps.deployment_state,rotation_state:laps.rotation_state,backup_state:laps.backup_state,cycle_state:laps.cycle_state,directory_escrow_verified:laps.directory_escrow_verified,credential_material_collected:laps.credential_material_collected}));
        console.log('CG-181 REAL Windows read-only evidence:',JSON.stringify({antivirus:row.antivirus,realtime:row.realtime,signatures:row.signatures,cloud:row.cloud,edr:row.edr,firewall:row.firewall,exploit:row.exploit,prevention_verified:row.prevention_verified}));
      }
    }

  } catch (error) {
    failed++;
    console.error(`REJECTED ${path.basename(file)}: ${error.code || error.message}`);
  }
}
const summary = { agents: domain.agentInventory().total, software: domain.softwareVulnerabilities().total, changes: domain.sensitiveChanges().total, discovery: domain.discoverySequences().total, identity: domain.identityDirectories().total, normalized_log_records: domain.normalizedLogs().total };
console.log('Registries after ingest:', JSON.stringify(summary));
store.close(); fs.rmSync(dir, { recursive: true, force: true });
if (failed) process.exit(1);
