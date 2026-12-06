// CG-225 Recovery drill evidence. Each drill records the restore point used (time and size), the simulated incident time,
// when the restore started and when the service was usable, the RPO and RTO objectives, and per-check results: VM boot,
// Active Directory restore (for directory roles), encryption key recovery (for encrypted backups) and application
// validation. Drills run only in an isolated lab or clean room: a drill declared on production is refused, and the
// record must state that no sensitive data was copied to CyberGuard (metadata and redacted evidence references only).
import { fail, object, choice, text, timestamp } from './common.js';

const DAY = 86_400_000;
export const POLICY = Object.freeze({ max_drill_age_days: 180 });
const CHECK = ['passed', 'failed', 'not-tested', 'not-applicable'];

export function normalizeDrill(d, now = Date.now()) {
  object(d, ['drill_ref', 'system_ref', 'role', 'backups_encrypted', 'environment', 'restore_point', 'incident_simulated_at', 'restore_started_at', 'service_usable_at', 'objectives', 'checks', 'data_handling', 'evidence_ref'], 'details');
  const environment = choice(d.environment, ['isolated-lab', 'clean-room', 'production'], 'recovery_drill_environment');
  fail(environment !== 'production', 400, 'recovery_drill_on_production_refused');
  const dh = object(d.data_handling, ['sensitive_data_copied_to_platform', 'evidence_kind'], 'recovery_drill_data_handling');
  fail(dh.sensitive_data_copied_to_platform === false, 400, 'recovery_drill_sensitive_data_refused');
  const rp = object(d.restore_point, ['created_at', 'size_bytes'], 'recovery_drill_restore_point'), ob = object(d.objectives, ['rpo_minutes', 'rto_minutes'], 'recovery_drill_objectives');
  const c = object(d.checks, ['vm_boot', 'ad_restore', 'key_recovery', 'app_validation'], 'recovery_drill_checks');
  const ts = (v, n) => timestamp(v, n, now), mins = (v, n) => (fail(Number.isInteger(v) && v >= 1 && v <= 525600, 400, `invalid_${n}`), v);
  const out = { drill_ref: text(d.drill_ref, 'recovery_drill_ref', 200), system_ref: text(d.system_ref, 'recovery_drill_system', 200),
    role: choice(d.role, ['domain-controller', 'database', 'file-server', 'application', 'hypervisor', 'other'], 'recovery_drill_role'), backups_encrypted: d.backups_encrypted === true, environment,
    restore_point: { created_at: ts(rp.created_at, 'recovery_drill_rp_at'), size_bytes: (fail(Number.isInteger(rp.size_bytes) && rp.size_bytes > 0, 400, 'invalid_recovery_drill_size'), rp.size_bytes) },
    incident_simulated_at: ts(d.incident_simulated_at, 'recovery_drill_incident_at'), restore_started_at: ts(d.restore_started_at, 'recovery_drill_started_at'), service_usable_at: d.service_usable_at ? ts(d.service_usable_at, 'recovery_drill_usable_at') : null,
    objectives: { rpo_minutes: mins(ob.rpo_minutes, 'recovery_drill_rpo'), rto_minutes: mins(ob.rto_minutes, 'recovery_drill_rto') },
    checks: Object.fromEntries(['vm_boot', 'ad_restore', 'key_recovery', 'app_validation'].map(k => [k, choice(c[k], CHECK, `recovery_drill_${k}`)])),
    data_handling: { sensitive_data_copied_to_platform: false, evidence_kind: choice(dh.evidence_kind, ['metadata-only', 'redacted-references'], 'recovery_drill_evidence_kind') },
    evidence_ref: text(d.evidence_ref, 'recovery_drill_evidence', 300) };
  fail(Date.parse(out.restore_point.created_at) <= Date.parse(out.incident_simulated_at) && Date.parse(out.incident_simulated_at) <= Date.parse(out.restore_started_at) && (!out.service_usable_at || Date.parse(out.restore_started_at) <= Date.parse(out.service_usable_at)), 400, 'invalid_recovery_drill_timeline');
  return out;
}

export function assessDrill(x, now = Date.now()) {
  const rpo = Math.round((Date.parse(x.incident_simulated_at) - Date.parse(x.restore_point.created_at)) / 60000);
  const rto = x.service_usable_at ? Math.round((Date.parse(x.service_usable_at) - Date.parse(x.incident_simulated_at)) / 60000) : null;
  const required = ['vm_boot', 'app_validation', ...(x.role === 'domain-controller' ? ['ad_restore'] : []), ...(x.backups_encrypted ? ['key_recovery'] : [])];
  const failed = required.filter(k => x.checks[k] === 'failed'), untested = required.filter(k => ['not-tested', 'not-applicable'].includes(x.checks[k]));
  const rpo_met = rpo <= x.objectives.rpo_minutes, rto_met = rto !== null && rto <= x.objectives.rto_minutes;
  const age_days = Math.floor((now - Date.parse(x.restore_started_at)) / DAY);
  const verdict = failed.length ? 'checks-failed' : !x.service_usable_at ? 'service-not-restored' : untested.length ? 'checks-incomplete' : !rpo_met || !rto_met ? 'objectives-missed' : age_days > POLICY.max_drill_age_days ? 'stale' : 'proven';
  return { ...x, achieved: { rpo_minutes: rpo, rto_minutes: rto }, rpo_met, rto_met, required_checks: required, failed_checks: failed, untested_checks: untested, age_days, verdict, execution_allowed: false };
}

export function normalizeDrills(d, now = Date.now()) {
  object(d, ['drills'], 'details');
  fail(Array.isArray(d.drills) && d.drills.length >= 1 && d.drills.length <= 200, 400, 'invalid_recovery_drills');
  const drills = d.drills.map(x => normalizeDrill(x, now));
  fail(new Set(drills.map(x => x.drill_ref)).size === drills.length, 400, 'duplicate_recovery_drill_ref');
  return { drills };
}
