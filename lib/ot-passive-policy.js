// CG-229 OT passive-first policy. Per OT site the policy records how traffic is observed passively (SPAN, network TAP
// or flow export, the industrial protocols decoded), that active vulnerability scanning is blocked, and for every OT
// asset its owner and safety sensitivity. Port shutdown, host shutdown or isolation of a PLC, RTU or SCADA/HMI is
// blocked by default in the response guard (lib/ot-safety.js), even with a safety approval; this module reports
// the policy gaps. Guidance: NIST SP 800-82 Rev. 3.
import { fail, object, choice, text, timestamp } from './common.js';
import { OT_CLASSES, OT_PROTOCOLS, CONTROLLER_CLASSES, CONTROLLER_DEFAULT_BLOCKED } from './ot-safety.js';
const SENSITIVITY = ['safety-critical', 'process-critical', 'monitoring-only'];

export function normalizeOtPolicy(d, now = Date.now()) {
  object(d, ['site_ref', 'reviewed_at', 'monitoring', 'active_scanning', 'assets', 'evidence_ref'], 'details');
  const m = object(d.monitoring, ['method', 'sensor_refs', 'protocols_decoded'], 'ot_policy_monitoring');
  fail(Array.isArray(m.sensor_refs) && m.sensor_refs.length <= 50 && Array.isArray(m.protocols_decoded) && m.protocols_decoded.length <= 20, 400, 'invalid_ot_policy_monitoring');
  fail(Array.isArray(d.assets) && d.assets.length >= 1 && d.assets.length <= 2000, 400, 'invalid_ot_policy_assets');
  const assets = d.assets.map(a => { object(a, ['asset_ref', 'ot_class', 'owner_ref', 'safety_sensitivity'], 'ot_policy_asset');
    return { asset_ref: text(a.asset_ref, 'ot_policy_asset_ref', 200), ot_class: choice(a.ot_class, OT_CLASSES, 'ot_policy_class'), owner_ref: a.owner_ref === null ? null : text(a.owner_ref, 'ot_policy_owner', 200), safety_sensitivity: a.safety_sensitivity === null ? null : choice(a.safety_sensitivity, SENSITIVITY, 'ot_policy_sensitivity') }; });
  fail(new Set(assets.map(a => a.asset_ref)).size === assets.length, 400, 'duplicate_ot_policy_asset');
  return { site_ref: text(d.site_ref, 'ot_policy_site', 200), reviewed_at: timestamp(d.reviewed_at, 'ot_policy_reviewed_at', now),
    monitoring: { method: choice(m.method, ['span', 'tap', 'flow-export', 'none'], 'ot_policy_monitoring_method'), sensor_refs: m.sensor_refs.map(x => text(x, 'ot_policy_sensor', 200)), protocols_decoded: m.protocols_decoded.map(x => choice(x, OT_PROTOCOLS, 'ot_policy_protocol')) },
    active_scanning: choice(d.active_scanning, ['blocked', 'allowed-with-safety-approval', 'allowed'], 'ot_policy_active_scanning'), assets, evidence_ref: text(d.evidence_ref, 'ot_policy_evidence', 300) };
}

export function assessOtPolicy(p, now = Date.now()) {
  const gaps = [];
  if (p.monitoring.method === 'none' || !p.monitoring.sensor_refs.length) gaps.push('no-passive-monitoring');
  else if (p.monitoring.method === 'flow-export') gaps.push('flow-only-no-protocol-visibility');
  if (p.active_scanning === 'allowed') gaps.push('active-scanning-allowed');
  if (p.active_scanning === 'allowed-with-safety-approval') gaps.push('active-scanning-exception-path');
  const noOwner = p.assets.filter(a => !a.owner_ref).map(a => a.asset_ref), noSens = p.assets.filter(a => !a.safety_sensitivity).map(a => a.asset_ref);
  if (noOwner.length) gaps.push('assets-without-owner');
  if (noSens.length) gaps.push('assets-without-safety-sensitivity');
  if ((now - Date.parse(p.reviewed_at)) / 86_400_000 > 365) gaps.push('policy-review-older-than-365-days');
  const controllers = p.assets.filter(a => CONTROLLER_CLASSES.includes(a.ot_class)).map(a => a.asset_ref);
  const state = gaps.includes('active-scanning-allowed') || gaps.includes('no-passive-monitoring') ? 'non-compliant' : gaps.length ? 'gaps' : 'passive-first';
  return { ...p, gaps, state, assets_without_owner: noOwner, assets_without_sensitivity: noSens, controllers, default_blocked_controller_actions: CONTROLLER_DEFAULT_BLOCKED, execution_allowed: false };
}
