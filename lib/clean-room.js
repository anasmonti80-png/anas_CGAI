// CG-227 Clean-room recovery plan. A plan names the recovery VLAN and its isolation from production, an alternate
// management network (out of band, separate identity), the systems to restore in dependency order, the checks each
// system must pass before it may be reconnected to production (malware scan, integrity check, credential and secret
// rotation, patch level), the approvals for reconnection and the reports of trial runs. CyberGuard evaluates the plan
// and proposes; it never reconnects a system or changes a VLAN.
import { fail, object, choice, text, timestamp } from './common.js';

const DAY = 86_400_000;
export const POLICY = Object.freeze({ max_trial_age_days: 365, approval_roles: ['incident-commander', 'system-owner', 'security-lead'] });
const CHECKS = ['malware_scan', 'integrity_check', 'credential_rotation', 'patch_level'];
const STATE = ['passed', 'failed', 'not-done'];

export function normalizeCleanRoomPlan(d, now = Date.now()) {
  object(d, ['plan_ref', 'recovery_vlan', 'management_network', 'systems', 'trials'], 'details');
  const v = object(d.recovery_vlan, ['vlan_id', 'routed_to_production', 'internet_egress', 'evidence_ref'], 'clean_room_vlan');
  const m = object(d.management_network, ['out_of_band', 'identity', 'evidence_ref'], 'clean_room_management');
  fail(Number.isInteger(v.vlan_id) && v.vlan_id >= 1 && v.vlan_id <= 4094, 400, 'invalid_clean_room_vlan_id');
  fail(Array.isArray(d.systems) && d.systems.length >= 1 && d.systems.length <= 500, 400, 'invalid_clean_room_systems');
  fail(Array.isArray(d.trials) && d.trials.length <= 100, 400, 'invalid_clean_room_trials');
  const systems = d.systems.map(s => {
    object(s, ['system_ref', 'depends_on', 'checks', 'approvals'], 'clean_room_system');
    const c = object(s.checks, CHECKS, 'clean_room_checks');
    fail(Array.isArray(s.depends_on) && s.depends_on.length <= 50 && Array.isArray(s.approvals) && s.approvals.length <= 10, 400, 'invalid_clean_room_system');
    return { system_ref: text(s.system_ref, 'clean_room_system_ref', 200), depends_on: s.depends_on.map(x => text(x, 'clean_room_dependency', 200)),
      checks: Object.fromEntries(CHECKS.map(k => [k, choice(c[k], STATE, `clean_room_${k}`)])),
      approvals: s.approvals.map(a => { object(a, ['role', 'by_ref', 'at'], 'clean_room_approval'); return { role: choice(a.role, POLICY.approval_roles, 'clean_room_approval_role'), by_ref: text(a.by_ref, 'clean_room_approver', 200), at: timestamp(a.at, 'clean_room_approval_at', now) }; }) };
  });
  const refs = new Set(systems.map(s => s.system_ref));
  fail(refs.size === systems.length, 400, 'duplicate_clean_room_system');
  fail(systems.every(s => s.depends_on.every(x => refs.has(x) && x !== s.system_ref)), 400, 'unknown_clean_room_dependency');
  return { plan_ref: text(d.plan_ref, 'clean_room_plan_ref', 200),
    recovery_vlan: { vlan_id: v.vlan_id, routed_to_production: v.routed_to_production === true, internet_egress: choice(v.internet_egress, ['none', 'allowlisted', 'open'], 'clean_room_egress'), evidence_ref: text(v.evidence_ref, 'clean_room_vlan_evidence', 300) },
    management_network: { out_of_band: m.out_of_band === true, identity: choice(m.identity, ['separate', 'production-domain'], 'clean_room_identity'), evidence_ref: text(m.evidence_ref, 'clean_room_mgmt_evidence', 300) },
    systems,
    trials: d.trials.map(t => { object(t, ['at', 'result', 'systems_restored', 'evidence_ref'], 'clean_room_trial'); return { at: timestamp(t.at, 'clean_room_trial_at', now), result: choice(t.result, ['passed', 'partial', 'failed'], 'clean_room_trial_result'), systems_restored: (fail(Number.isInteger(t.systems_restored) && t.systems_restored >= 0, 400, 'invalid_clean_room_trial_count'), t.systems_restored), evidence_ref: text(t.evidence_ref, 'clean_room_trial_evidence', 300) }; }) };
}

function order(systems) {
  const by = new Map(systems.map(s => [s.system_ref, s])), seen = new Map(), out = [];
  const visit = r => { if (seen.get(r) === 'done') return true; if (seen.get(r) === 'active') return false; seen.set(r, 'active'); for (const x of by.get(r).depends_on) if (!visit(x)) return false; seen.set(r, 'done'); out.push(r); return true; };
  for (const s of systems) if (!visit(s.system_ref)) return { order: null, cycle: true };
  return { order: out, cycle: false };
}

export function assessCleanRoomPlan(p, now = Date.now()) {
  const gaps = [];
  if (p.recovery_vlan.routed_to_production) gaps.push('recovery-vlan-routed-to-production');
  if (p.recovery_vlan.internet_egress === 'open') gaps.push('recovery-vlan-open-internet-egress');
  if (!p.management_network.out_of_band) gaps.push('no-out-of-band-management');
  if (p.management_network.identity === 'production-domain') gaps.push('management-identity-in-production-domain');
  const lastTrial = [...p.trials].sort((a, b) => b.at.localeCompare(a.at))[0] || null;
  if (!lastTrial) gaps.push('never-trialled'); else if (lastTrial.result !== 'passed') gaps.push(`last-trial-${lastTrial.result}`); else if ((now - Date.parse(lastTrial.at)) / DAY > POLICY.max_trial_age_days) gaps.push('trial-older-than-365-days');
  const { order: sequence, cycle } = order(p.systems);
  if (cycle) gaps.push('dependency-cycle');
  const status = new Map();
  const isolationOk = !p.recovery_vlan.routed_to_production;
  const systems = (sequence || p.systems.map(s => s.system_ref)).map(ref => {
    const s = p.systems.find(x => x.system_ref === ref);
    const failed = CHECKS.filter(k => s.checks[k] === 'failed'), pending = CHECKS.filter(k => s.checks[k] === 'not-done');
    const missing_approvals = POLICY.approval_roles.filter(r => !s.approvals.some(a => a.role === r));
    const blocked_by = s.depends_on.filter(x => status.get(x) !== 'ready-to-reconnect');
    const reconnection = failed.length ? 'checks-failed' : pending.length ? 'checks-pending' : !isolationOk || cycle ? 'plan-unsafe' : blocked_by.length ? 'waiting-on-dependencies' : missing_approvals.length ? 'awaiting-approval' : 'ready-to-reconnect';
    status.set(ref, reconnection);
    return { ...s, failed_checks: failed, pending_checks: pending, missing_approvals, blocked_by, reconnection };
  });
  const plan_state = gaps.some(g => ['recovery-vlan-routed-to-production', 'management-identity-in-production-domain', 'dependency-cycle'].includes(g)) ? 'unsafe' : gaps.length ? 'incomplete' : 'ready';
  return { plan_ref: p.plan_ref, recovery_vlan: p.recovery_vlan, management_network: p.management_network, last_trial: lastTrial, gaps, plan_state, restore_order: sequence, systems, execution_allowed: false };
}
