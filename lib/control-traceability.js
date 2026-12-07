// CG-235 Control-to-threat traceability. Each row links an ATT&CK technique to a preventive control, the MITRE ATT&CK
// mitigation that justifies it (source reference), the live evidence for that control (CG-233 verified status), the
// latest validation test (CG-236), the remediation when the control is missing and the owner role. A row is tested only
// with a passed validation within 90 days, unsupported when every reporting asset says the platform cannot run it, and
// untested otherwise. The map says what should prevent a technique; it does not claim the technique is prevented.
import { TECHNIQUES } from './attack-mapping.js';
import { CONTROLS } from './protection-status.js';

const M = id => `https://attack.mitre.org/mitigations/${id}/`;
export const POLICY = Object.freeze({ max_test_age_days: 90 });
export const MAP = Object.freeze([
  { technique: 'T1059.001', control: 'app-control', mitigation: 'M1038', remediation: 'Enforce App Control for Business so unsigned or untrusted scripts cannot run.', owner_role: 'endpoint-engineering' },
  { technique: 'T1059.001', control: 'asr', mitigation: 'M1040', remediation: 'Set the ASR rules for obfuscated scripts and script-launched executables to block after an audit period.', owner_role: 'endpoint-engineering' },
  { technique: 'T1204.002', control: 'asr', mitigation: 'M1040', remediation: 'Block executable content from email and Office child processes with ASR.', owner_role: 'endpoint-engineering' },
  { technique: 'T1204.002', control: 'smartscreen', mitigation: 'M1038', remediation: 'Enforce SmartScreen reputation checks for downloaded files.', owner_role: 'endpoint-engineering' },
  { technique: 'T1566.001', control: 'asr', mitigation: 'M1040', remediation: 'Block Office applications from creating child processes and executable content.', owner_role: 'endpoint-engineering' },
  { technique: 'T1486', control: 'controlled-folder-access', mitigation: 'M1040', remediation: 'Enable Controlled Folder Access in block mode for protected folders after an audit period.', owner_role: 'endpoint-engineering' },
  { technique: 'T1486', control: 'edr', mitigation: 'M1040', remediation: 'Keep the EDR sensor running with block mode for ransomware behaviour.', owner_role: 'security-operations' },
  { technique: 'T1490', control: 'tamper-protection', mitigation: 'M1028', remediation: 'Turn on tamper protection so recovery and protection settings cannot be changed locally.', owner_role: 'endpoint-engineering' },
  { technique: 'T1562.001', control: 'tamper-protection', mitigation: 'M1022', remediation: 'Turn on tamper protection and restrict who can change security tool settings.', owner_role: 'endpoint-engineering' },
  { technique: 'T1003', control: 'credential-guard', mitigation: 'M1043', remediation: 'Enable Credential Guard on supported hardware so secrets are isolated from the OS.', owner_role: 'identity-engineering' },
  { technique: 'T1021.002', control: 'host-firewall', mitigation: 'M1037', remediation: 'Block inbound SMB from workstations to workstations with the host firewall.', owner_role: 'network-engineering' },
  { technique: 'T1190', control: 'waf', mitigation: 'M1050', remediation: 'Put the public application behind a WAF in blocking mode with a tested rule set.', owner_role: 'application-owner' },
  { technique: 'T1190', control: 'ips', mitigation: 'M1031', remediation: 'Enable IPS signatures for the exposed services in prevention mode after tuning.', owner_role: 'network-engineering' },
].map(r => ({ ...r, source_ref: M(r.mitigation) })));
for (const r of MAP) { if (!TECHNIQUES[r.technique]) throw new Error(`unknown technique ${r.technique}`); if (!CONTROLS.includes(r.control)) throw new Error(`unknown control ${r.control}`); }

// statuses: verified controls from CG-233 (flat list of {control,state}); tests: [{control, technique|null, result, at, evidence_ref}].
export function traceRows(statuses, tests, now = Date.now()) {
  return MAP.map(r => {
    const s = statuses.filter(x => x.control === r.control), count = st => s.filter(x => x.state === st).length;
    const evidence = { assets_reporting: s.length, enforced: count('enforced'), audited: count('audited'), configured: count('configured'), failed: count('failed'), not_supported: count('not-supported'), unknown: count('unknown') };
    const t = tests.filter(x => x.control === r.control && (!x.technique || x.technique === r.technique)).sort((a, b) => b.at.localeCompare(a.at))[0] || null;
    const fresh = t && (now - Date.parse(t.at)) / 86_400_000 <= POLICY.max_test_age_days;
    const status = s.length && evidence.not_supported === s.length ? 'unsupported' : t && fresh && t.result === 'passed' ? 'tested' : 'untested';
    return { ...r, technique_name: TECHNIQUES[r.technique].name || TECHNIQUES[r.technique], evidence, validation: t && { result: t.result, at: t.at, fresh: Boolean(fresh), evidence_ref: t.evidence_ref }, status,
      gap: status === 'unsupported' ? 'platform-cannot-run-control' : !evidence.enforced ? 'control-not-enforced-anywhere' : status === 'untested' ? (t && !fresh ? 'validation-stale' : t ? `validation-${t.result}` : 'never-validated') : null };
  });
}
