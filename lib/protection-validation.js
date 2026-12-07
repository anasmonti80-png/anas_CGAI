// CG-236 Safe protection validation lab. Results of non-destructive tests of ASR, Controlled Folder Access, IDS/IPS,
// firewalls and WAF are imported from an authorized lab or canary host: each run names the safe method (a benign
// vendor test artefact or probe, never live malware or a destructive action), the authorization, what was expected
// (block or audit), whether the enforcement point emitted an event, whether it actually blocked and the performance
// impact. Production runs and destructive methods are refused. CyberGuard runs nothing itself.
import { fail, object, choice, text, timestamp } from './common.js';

export const SAFE_METHODS = Object.freeze({
  asr: ['asr-vendor-test-file', 'asr-audit-mode-observation'],
  'controlled-folder-access': ['cfa-untrusted-writer-test', 'cfa-audit-mode-observation'],
  ips: ['ids-benign-test-signature', 'pcap-replay-in-lab'],
  'host-firewall': ['blocked-port-connect-probe'],
  'network-firewall': ['blocked-port-connect-probe', 'policy-simulation'],
  waf: ['waf-benign-test-payload', 'waf-rule-test-header'],
  'app-control': ['unsigned-test-binary-in-lab'],
  edr: ['edr-vendor-test-detection'],
});
export const POLICY = Object.freeze({ max_latency_increase_pct: 20 });

export function normalizeValidationRuns(d, now = Date.now()) {
  object(d, ['runs'], 'details');
  fail(Array.isArray(d.runs) && d.runs.length >= 1 && d.runs.length <= 200, 400, 'invalid_validation_runs');
  const runs = d.runs.map(r => {
    object(r, ['run_ref', 'control', 'technique', 'environment', 'authorization_ref', 'method', 'destructive', 'expected', 'ran_at', 'observed', 'performance', 'evidence_ref'], 'validation_run');
    const control = choice(r.control, Object.keys(SAFE_METHODS), 'validation_control');
    const environment = choice(r.environment, ['lab', 'canary', 'production'], 'validation_environment');
    fail(environment !== 'production', 400, 'validation_on_production_refused');
    fail(r.destructive === false, 400, 'destructive_validation_refused');
    const o = object(r.observed, ['event_emitted', 'blocked', 'event_ref'], 'validation_observed');
    fail(typeof o.event_emitted === 'boolean' && [true, false, null].includes(o.blocked), 400, 'invalid_validation_observed');
    const p = r.performance === null ? null : object(r.performance, ['baseline_p95_ms', 'during_p95_ms'], 'validation_performance');
    if (p) fail([p.baseline_p95_ms, p.during_p95_ms].every(v => Number.isFinite(v) && v > 0 && v < 600000), 400, 'invalid_validation_performance');
    return { run_ref: text(r.run_ref, 'validation_run_ref', 200), control, technique: r.technique === null ? null : text(r.technique, 'validation_technique', 20), environment,
      authorization_ref: text(r.authorization_ref, 'validation_authorization', 200), method: choice(r.method, SAFE_METHODS[control], 'validation_method'), destructive: false,
      expected: choice(r.expected, ['block', 'audit'], 'validation_expected'), ran_at: timestamp(r.ran_at, 'validation_ran_at', now),
      observed: { event_emitted: o.event_emitted, blocked: o.blocked, event_ref: o.event_ref === null ? null : text(o.event_ref, 'validation_event_ref', 300) },
      performance: p && { baseline_p95_ms: p.baseline_p95_ms, during_p95_ms: p.during_p95_ms }, evidence_ref: text(r.evidence_ref, 'validation_evidence', 300) };
  });
  fail(new Set(runs.map(r => r.run_ref)).size === runs.length, 400, 'duplicate_validation_run');
  return { runs };
}

export function assessValidationRun(r) {
  const { event_emitted: ev, blocked } = r.observed;
  const outcome = blocked === true ? (ev ? 'prevented' : 'blocked-without-event') : ev ? (r.expected === 'audit' ? 'audit-confirmed' : 'detected-not-blocked') : 'missed';
  const result = (r.expected === 'block' && outcome === 'prevented') || (r.expected === 'audit' && outcome === 'audit-confirmed') ? 'passed' : 'failed';
  const latency_increase_pct = r.performance ? Math.round((r.performance.during_p95_ms - r.performance.baseline_p95_ms) / r.performance.baseline_p95_ms * 100) : null;
  return { ...r, outcome, result, latency_increase_pct, performance_flag: latency_increase_pct !== null && latency_increase_pct > POLICY.max_latency_increase_pct ? 'latency-over-budget' : latency_increase_pct === null ? 'not-measured' : 'within-budget', execution_allowed: false };
}
