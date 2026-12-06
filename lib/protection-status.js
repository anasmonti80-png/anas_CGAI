// CG-233 Protection-verified status model. Every protection control on every asset gets one of six states:
// enforced, audited, configured, failed, unknown or not-supported. A policy or console saying a control is turned on is
// only "configured"; "enforced" needs fresh evidence from the enforcement point itself (a block event, the platform's
// own reported state or a passed test on that asset), and "audited" needs an audit-mode event or state from it. Stale
// or missing enforcement-point evidence never counts as protection.
import { fail, object, choice, text, timestamp } from './common.js';

export const STATES = ['enforced', 'audited', 'configured', 'failed', 'unknown', 'not-supported'];
export const CONTROLS = ['asr', 'controlled-folder-access', 'tamper-protection', 'app-control', 'credential-guard', 'host-firewall', 'network-firewall', 'ips', 'waf', 'edr', 'disk-encryption', 'smartscreen'];
export const POLICY = Object.freeze({ max_evidence_age_days: 7 });
const DAY = 86_400_000;

export function normalizeControlStates(d, now = Date.now()) {
  object(d, ['controls'], 'details');
  fail(Array.isArray(d.controls) && d.controls.length >= 1 && d.controls.length <= 100, 400, 'invalid_protection_controls');
  const controls = d.controls.map(c => {
    object(c, ['control', 'platform_support', 'policy', 'enforcement_point'], 'protection_control');
    const pol = c.policy === null ? null : object(c.policy, ['configured', 'mode', 'source', 'at'], 'protection_policy');
    const ep = c.enforcement_point === null ? null : object(c.enforcement_point, ['evidence', 'result', 'at', 'evidence_ref'], 'protection_enforcement_point');
    return { control: choice(c.control, CONTROLS, 'protection_control'), platform_support: choice(c.platform_support, ['supported', 'not-supported', 'unknown'], 'protection_platform_support'),
      policy: pol && { configured: pol.configured === true, mode: choice(pol.mode, ['block', 'audit', 'off', 'unknown'], 'protection_policy_mode'), source: choice(pol.source, ['intune', 'gpo', 'mdm', 'console', 'local-config', 'other'], 'protection_policy_source'), at: timestamp(pol.at, 'protection_policy_at', now) },
      enforcement_point: ep && { evidence: choice(ep.evidence, ['block-event', 'audit-event', 'platform-state', 'test-result', 'error-report'], 'protection_ep_evidence'), result: choice(ep.result, ['blocking', 'audit-only', 'not-running', 'error'], 'protection_ep_result'), at: timestamp(ep.at, 'protection_ep_at', now), evidence_ref: text(ep.evidence_ref, 'protection_ep_ref', 300) } };
  });
  fail(new Set(controls.map(c => c.control)).size === controls.length, 400, 'duplicate_protection_control');
  return { controls };
}

export function verifyControl(c, now = Date.now()) {
  const ep = c.enforcement_point, fresh = ep && (now - Date.parse(ep.at)) / DAY <= POLICY.max_evidence_age_days;
  let state, reason;
  if (c.platform_support === 'not-supported') [state, reason] = ['not-supported', 'platform-does-not-support-control'];
  else if (ep && fresh && ['not-running', 'error'].includes(ep.result)) [state, reason] = ['failed', `enforcement-point-${ep.result}`];
  else if (ep && fresh && ep.result === 'blocking') [state, reason] = ['enforced', `verified-by-${ep.evidence}`];
  else if (ep && fresh && ep.result === 'audit-only') [state, reason] = ['audited', `verified-by-${ep.evidence}`];
  else if (c.policy?.configured && c.policy.mode !== 'off') [state, reason] = ['configured', ep ? 'enforcement-evidence-stale' : 'no-enforcement-point-evidence'];
  else if (c.policy && (!c.policy.configured || c.policy.mode === 'off')) [state, reason] = ['failed', 'policy-off'];
  else [state, reason] = ['unknown', 'no-policy-or-enforcement-evidence'];
  const mismatch = c.policy?.configured && c.policy.mode === 'block' && state === 'audited' ? 'policy-block-but-point-audits' : c.policy?.mode === 'audit' && state === 'enforced' ? 'policy-audit-but-point-blocks' : null;
  return { ...c, state, reason, mismatch, protection_counted: state === 'enforced', evidence_age_days: ep ? Math.floor((now - Date.parse(ep.at)) / DAY) : null };
}
