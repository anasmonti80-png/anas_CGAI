// CG-226 Ransomware early signals correlation. A per-host window of signals from file integrity monitoring (Wazuh FIM),
// Microsoft Defender Controlled Folder Access, the EDR or Windows events is grouped into four behaviours: mass file change
// (encryption), recovery inhibition (shadow copy or backup catalog deletion, backup service stops), defense evasion
// (protection disabled, security service stops) and lateral movement. The combination is classified, never a single
// signal alone, and the proposed response depends on analyst verification and on the host's operational role: no
// containment is proposed before verification, critical infrastructure gets targeted measures instead of isolation,
// and fleet-wide isolation is never proposed. CyberGuard executes nothing; the approval gateway decides.
import { fail, object, choice, text, timestamp } from './common.js';

export const POLICY = Object.freeze({ max_window_minutes: 240, mass_change_min_files: 200, lateral_min_targets: 3 });
const SOURCES = ['wazuh-fim', 'defender-cfa', 'defender-av', 'edr', 'sysmon', 'windows-event'];
const CRITICAL_ROLES = ['domain-controller', 'dns-server', 'hypervisor', 'backup-server', 'core-network', 'ot-controller'];
const ROLES = [...CRITICAL_ROLES, 'server', 'workstation', 'file-server'];
const SPEC = {
  'mass-file-change': ['files_changed', 'renamed_extensions', 'cfa_blocks'],
  'service-stop': ['service_class'],
  'protection-disabled': ['control'],
  'recovery-deletion': ['tool', 'outcome'],
  'lateral-movement': ['method', 'target_count'],
};
const count = (v, n) => (fail(Number.isInteger(v) && v >= 0 && v <= 10_000_000, 400, `invalid_${n}`), v);

function normalizeSignal(s, now) {
  const type = choice(s?.type, Object.keys(SPEC), 'ransomware_signal_type');
  object(s, ['type', 'source', 'at', 'evidence_ref', ...SPEC[type]], 'ransomware_signal');
  const out = { type, source: choice(s.source, SOURCES, 'ransomware_signal_source'), at: timestamp(s.at, 'ransomware_signal_at', now), evidence_ref: text(s.evidence_ref, 'ransomware_signal_evidence', 300) };
  if (type === 'mass-file-change') Object.assign(out, { files_changed: count(s.files_changed, 'ransomware_files_changed'), renamed_extensions: count(s.renamed_extensions, 'ransomware_renamed_extensions'), cfa_blocks: count(s.cfa_blocks, 'ransomware_cfa_blocks') });
  if (type === 'service-stop') out.service_class = choice(s.service_class, ['backup', 'security', 'database', 'other'], 'ransomware_service_class');
  if (type === 'protection-disabled') out.control = choice(s.control, ['realtime-protection', 'tamper-protection', 'controlled-folder-access', 'edr-sensor', 'fim-agent'], 'ransomware_control');
  if (type === 'recovery-deletion') Object.assign(out, { tool: choice(s.tool, ['vssadmin', 'wmic', 'wbadmin', 'bcdedit', 'powershell', 'other'], 'ransomware_recovery_tool'), outcome: choice(s.outcome, ['attempted', 'blocked', 'succeeded'], 'ransomware_recovery_outcome') });
  if (type === 'lateral-movement') Object.assign(out, { method: choice(s.method, ['smb', 'rdp', 'psexec', 'wmi', 'winrm'], 'ransomware_lateral_method'), target_count: count(s.target_count, 'ransomware_lateral_targets') });
  return out;
}

export function normalizeSignalWindow(d, now = Date.now()) {
  object(d, ['host_ref', 'role', 'window', 'signals', 'verification'], 'details');
  const w = object(d.window, ['start', 'end'], 'ransomware_window'), v = object(d.verification, ['state', 'by_ref', 'at'], 'ransomware_verification');
  const window = { start: timestamp(w.start, 'ransomware_window_start', now), end: timestamp(w.end, 'ransomware_window_end', now) };
  const minutes = (Date.parse(window.end) - Date.parse(window.start)) / 60000;
  fail(minutes > 0 && minutes <= POLICY.max_window_minutes, 400, 'invalid_ransomware_window');
  fail(Array.isArray(d.signals) && d.signals.length >= 1 && d.signals.length <= 500, 400, 'invalid_ransomware_signals');
  const signals = d.signals.map(s => normalizeSignal(s, now));
  fail(signals.every(s => s.at >= window.start && s.at <= window.end), 400, 'ransomware_signal_outside_window');
  const state = choice(v.state, ['unverified', 'confirmed', 'false-positive'], 'ransomware_verification_state');
  fail(state === 'unverified' ? v.by_ref === null && v.at === null : true, 400, 'invalid_ransomware_verification');
  return { host_ref: text(d.host_ref, 'ransomware_host', 200), role: choice(d.role, ROLES, 'ransomware_role'), window, signals,
    verification: state === 'unverified' ? { state, by_ref: null, at: null } : { state, by_ref: text(v.by_ref, 'ransomware_verified_by', 200), at: timestamp(v.at, 'ransomware_verified_at', now) } };
}

export function correlateSignals(x) {
  const s = x.signals, has = f => s.some(f);
  const behaviours = {
    encryption: has(g => g.type === 'mass-file-change' && (g.files_changed >= POLICY.mass_change_min_files || g.cfa_blocks > 0)),
    recovery_inhibition: has(g => g.type === 'recovery-deletion' || (g.type === 'service-stop' && g.service_class === 'backup')),
    defense_evasion: has(g => g.type === 'protection-disabled' || (g.type === 'service-stop' && g.service_class === 'security')),
    lateral_movement: has(g => g.type === 'lateral-movement' && g.target_count >= POLICY.lateral_min_targets),
  };
  const present = Object.keys(behaviours).filter(k => behaviours[k]);
  const classification = x.verification.state === 'false-positive' ? 'false-positive'
    : present.length >= 3 || (behaviours.encryption && behaviours.recovery_inhibition) ? 'probable-ransomware'
    : present.length === 2 ? 'suspicious-combination' : present.length === 1 ? 'single-signal' : 'below-threshold';
  const critical = CRITICAL_ROLES.includes(x.role), escalate = ['probable-ransomware', 'suspicious-combination'].includes(classification);
  const proposal = !escalate ? 'monitor'
    : x.verification.state !== 'confirmed' ? 'verify-before-containment'
    : critical ? 'propose-targeted-containment' : classification === 'probable-ransomware' ? 'propose-host-isolation' : 'propose-targeted-containment';
  const severity = classification === 'probable-ransomware' ? 'critical' : classification === 'suspicious-combination' ? 'high' : classification === 'single-signal' ? 'medium' : 'info';
  const recovery_succeeded = s.some(g => g.type === 'recovery-deletion' && g.outcome === 'succeeded');
  return { ...x, behaviours, behaviours_present: present, classification, severity, critical_role: critical, proposal,
    proposal_reason: proposal === 'propose-targeted-containment' && critical ? 'critical-role-isolation-would-break-operations' : null,
    recovery_points_may_be_lost: recovery_succeeded, requires_approval: proposal.startsWith('propose-'), fleet_isolation_allowed: false, execution_allowed: false };
}

export function normalizeSignalWindows(d, now = Date.now()) {
  object(d, ['windows'], 'details');
  fail(Array.isArray(d.windows) && d.windows.length >= 1 && d.windows.length <= 200, 400, 'invalid_ransomware_windows');
  return { windows: d.windows.map(x => normalizeSignalWindow(x, now)) };
}
