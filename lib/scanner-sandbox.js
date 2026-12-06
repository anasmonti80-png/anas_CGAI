// CG-222 Scanning tool sandbox. Untrusted files, templates, repositories and container images are analysed only inside
// an isolated, resource-limited sandbox that holds no production management credentials. Each scanner run is recorded
// with the tool and its binary SHA-256, the input digest, the sandbox (runtime, network, filesystem, user, limits), the
// names (never values) of environment variables and the mounted paths, and what was observed (duration, peak memory,
// killed by a limit). A run is compliant only with real isolation, no or allow-listed network, read-only input,
// non-root user, every limit set within policy and no credential-bearing variable or mount. A tool enters CyberGuard
// Core only after enough compliant runs with one binary digest and observed consumption under its limits.
import { fail, object, choice, text, timestamp } from './common.js';

export const POLICY = Object.freeze({ max: { cpu_cores: 4, memory_mb: 4096, timeout_seconds: 3600, pids: 512, disk_mb: 10240 }, min_runs_for_core: 3, max_peak_ratio: 0.8 });
const CRED_VAR = /^(AWS_|AZURE_|ARM_|GOOGLE_APPLICATION_CREDENTIALS|GCLOUD_|CLOUDSDK_|GITHUB_TOKEN|GH_TOKEN|KUBECONFIG|VAULT_|DOCKER_AUTH|NPM_TOKEN)|(_SECRET|_TOKEN|_PASSWORD|_API_KEY|_PRIVATE_KEY)$/i;
const CRED_MOUNT = /(^|\/)(\.aws|\.azure|\.kube|\.ssh|\.docker|\.config\/gcloud|\.gnupg)(\/|$)|docker\.sock$|containerd\.sock$|\/etc\/kubernetes(\/|$)|\/var\/run\/secrets(\/|$)/;

export function normalizeScannerRun(d, now = Date.now()) {
  object(d, ['run_ref', 'tool', 'input', 'sandbox', 'environment', 'observed', 'started_at'], 'details');
  const t = object(d.tool, ['name', 'version', 'binary_sha256'], 'scanner_tool'), i = object(d.input, ['kind', 'sha256', 'trust'], 'scanner_input');
  const sb = object(d.sandbox, ['runtime', 'network', 'egress_hosts', 'filesystem', 'user', 'limits'], 'scanner_sandbox'), l = object(sb.limits, ['cpu_cores', 'memory_mb', 'timeout_seconds', 'pids', 'disk_mb'], 'scanner_limits');
  const env = object(d.environment, ['variable_names', 'mounted_paths'], 'scanner_environment'), o = object(d.observed, ['exit_code', 'duration_seconds', 'peak_memory_mb', 'killed_by_limit'], 'scanner_observed');
  fail(/^[0-9a-f]{64}$/.test(t.binary_sha256) && /^[0-9a-f]{64}$/.test(i.sha256), 400, 'invalid_scanner_digest');
  fail(Array.isArray(env.variable_names) && env.variable_names.length <= 500 && env.variable_names.every(n => typeof n === 'string' && /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(n)), 400, 'invalid_scanner_variable_names');
  fail(Array.isArray(env.mounted_paths) && env.mounted_paths.length <= 100 && env.mounted_paths.every(p => typeof p === 'string' && p.length <= 300), 400, 'invalid_scanner_mounts');
  fail(Array.isArray(sb.egress_hosts) && sb.egress_hosts.length <= 20 && sb.egress_hosts.every(h => typeof h === 'string' && /^[a-z0-9.-]+$/.test(h)), 400, 'invalid_scanner_egress');
  const lim = k => l[k] === null ? null : (fail(typeof l[k] === 'number' && l[k] > 0 && l[k] <= 1e7, 400, `invalid_scanner_limit_${k}`), l[k]);
  const n = (v, k) => (fail(typeof v === 'number' && v >= 0 && v <= 1e7, 400, `invalid_scanner_observed_${k}`), v);
  return { run_ref: text(d.run_ref, 'scanner_run_ref', 200), started_at: timestamp(d.started_at, 'scanner_started_at', now),
    tool: { name: text(t.name, 'scanner_tool_name', 100), version: text(t.version, 'scanner_tool_version', 50), binary_sha256: t.binary_sha256 },
    input: { kind: choice(i.kind, ['file', 'template', 'repository', 'container-image'], 'scanner_input_kind'), sha256: i.sha256, trust: choice(i.trust, ['untrusted', 'internal'], 'scanner_input_trust') },
    sandbox: { runtime: choice(sb.runtime, ['container', 'gvisor', 'firecracker', 'vm', 'none'], 'scanner_runtime'), network: choice(sb.network, ['none', 'egress-allowlist', 'full'], 'scanner_network'), egress_hosts: sb.egress_hosts,
      filesystem: choice(sb.filesystem, ['read-only-input', 'read-write'], 'scanner_filesystem'), user: choice(sb.user, ['non-root', 'root'], 'scanner_user'),
      limits: Object.fromEntries(Object.keys(POLICY.max).map(k => [k, lim(k)])) },
    environment: { variable_names: env.variable_names, mounted_paths: env.mounted_paths },
    observed: { exit_code: Number.isInteger(o.exit_code) ? o.exit_code : null, duration_seconds: n(o.duration_seconds, 'duration'), peak_memory_mb: n(o.peak_memory_mb, 'memory'), killed_by_limit: o.killed_by_limit === true } };
}

export function assessScannerRun(r) {
  const v = [];
  if (r.sandbox.runtime === 'none') v.push('no-isolation');
  if (r.sandbox.network === 'full') v.push('unrestricted-network');
  if (r.sandbox.network === 'egress-allowlist' && !r.sandbox.egress_hosts.length) v.push('empty-egress-allowlist');
  if (r.sandbox.filesystem !== 'read-only-input') v.push('writable-input');
  if (r.sandbox.user === 'root') v.push('runs-as-root');
  for (const [k, max] of Object.entries(POLICY.max)) { const x = r.sandbox.limits[k]; if (x === null) v.push(`no-limit:${k}`); else if (x > max) v.push(`limit-above-policy:${k}`); }
  const credVars = r.environment.variable_names.filter(n => CRED_VAR.test(n)), credMounts = r.environment.mounted_paths.filter(p => CRED_MOUNT.test(p.replace(/\\/g, '/')));
  if (credVars.length) v.push('credential-variables-present'); if (credMounts.length) v.push('credential-mounts-present');
  const over = r.observed.killed_by_limit || (r.sandbox.limits.memory_mb && r.observed.peak_memory_mb > r.sandbox.limits.memory_mb * POLICY.max_peak_ratio) || (r.sandbox.limits.timeout_seconds && r.observed.duration_seconds > r.sandbox.limits.timeout_seconds * POLICY.max_peak_ratio);
  return { ...r, violations: v, credential_variables: credVars, credential_mounts: credMounts, near_or_over_limit: !!over,
    state: v.length ? 'non-compliant' : 'compliant', production_credentials_reachable: credVars.length + credMounts.length > 0, execution_allowed: false };
}

export function coreAdmission(runs) {
  const byTool = new Map(); for (const r of runs) { const k = r.tool.name; if (!byTool.has(k)) byTool.set(k, []); byTool.get(k).push(r); }
  return [...byTool.entries()].map(([tool, rs]) => {
    const digests = [...new Set(rs.map(r => r.tool.binary_sha256))], compliant = rs.filter(r => r.state === 'compliant'), stressed = rs.filter(r => r.near_or_over_limit);
    const reasons = [];
    if (compliant.length < POLICY.min_runs_for_core) reasons.push('not-enough-compliant-runs');
    if (compliant.length < rs.length) reasons.push('non-compliant-runs-present');
    if (digests.length > 1) reasons.push('binary-digest-changed');
    if (stressed.length) reasons.push('consumption-near-or-over-limit');
    return { tool, runs: rs.length, compliant_runs: compliant.length, binary_digests: digests, peak_memory_mb: Math.max(...rs.map(r => r.observed.peak_memory_mb)), max_duration_seconds: Math.max(...rs.map(r => r.observed.duration_seconds)),
      core_admission: reasons.length ? 'not-admitted' : 'admitted-to-core', reasons };
  });
}
