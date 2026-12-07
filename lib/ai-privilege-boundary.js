// CG-239 AI no-privilege-by-default. The AI analyst is separated from every execution interface: it may only read
// redacted evidence, explain it and phrase one specific typed request. Whether anything runs is decided outside the
// AI by the policy engine (bounded catalog and safety guards), a human approval with recent MFA, the typed target
// on the alert's own asset and a time window that expires. The AI never reads raw API secrets: its modules cannot
// import the secret store, connector grants or connectors, cannot open processes or network sockets, and every value
// that reaches it or that it sends back is screened for secret-shaped strings.
import fs from 'node:fs';
import path from 'node:path';

// Secret-shaped values that key-based redaction can miss when they sit inside free text.
const SECRET_PATTERNS = [
  ['private-key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['aws-access-key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['github-token', /\bgh[pousr]_[A-Za-z0-9]{30,}\b/],
  ['slack-token', /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/],
  ['google-api-key', /\bAIza[0-9A-Za-z_\-]{35}\b/],
  ['jwt', /\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b/],
  ['azure-account-key', /\bAccountKey=[A-Za-z0-9+/=]{20,}/i],
  ['bearer-credential', /\b(?:Bearer|Basic)\s+(?!\[REDACTED)[A-Za-z0-9+/_=.\-]{12,}/i],
  ['inline-secret', /\b(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret)\s*[:=]\s*(?!\[REDACTED)["']?[^\s"',;]{6,}/i],
];
const SECRET_KEY = /^(?:password|passwd|secret|client_secret|token|access_token|refresh_token|api_?key|private_?key|authorization|cookie)$/i;

export function secretFindings(value, at = '$', out = []) {
  if (out.length >= 50) return out;
  if (typeof value === 'string') { for (const [type, re] of SECRET_PATTERNS) if (re.test(value)) { out.push({ path: at, type }); break; } }
  else if (Array.isArray(value)) value.forEach((v, i) => secretFindings(v, `${at}[${i}]`, out));
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) {
    if (SECRET_KEY.test(k) && typeof v === 'string' && v && !/^\[REDACTED/.test(v)) out.push({ path: `${at}.${k}`, type: 'secret-field' });
    else secretFindings(v, `${at}.${k}`, out);
  }
  return out;
}

export function redactSecretValues(value) {
  if (typeof value === 'string') return SECRET_PATTERNS.some(([, re]) => re.test(value)) ? '[REDACTED SECRET-SHAPED VALUE]' : value;
  if (Array.isArray(value)) return value.map(redactSecretValues);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, SECRET_KEY.test(k) && typeof v === 'string' && v && !/^\[REDACTED/.test(v) ? '[REDACTED]' : redactSecretValues(v)]));
  return value;
}

export const AI_MODULES = ['lib/ai-analyst.js', 'lib/ai-action-gateway.js', 'lib/ai-model-policy.js', 'lib/prompt-guard.js', 'lib/ai-privilege-boundary.js'];
// Modules and built-ins that hold secrets or reach an execution interface; none may be reachable from the AI modules.
export const FORBIDDEN_MODULES = ['lib/secret-store.js', 'lib/connector-grants.js', 'lib/domain.js', 'lib/evidence-vault.js', 'lib/connectors/'];
export const FORBIDDEN_BUILTINS = ['node:child_process', 'child_process', 'node:http', 'node:https', 'http', 'https', 'node:dgram', 'node:worker_threads', 'node:vm'];

const importsOf = src => [...src.matchAll(/^\s*import\s+(?:[^'"]*?\sfrom\s+)?['"]([^'"]+)['"]/gm), ...src.matchAll(/\bimport\(\s*['"]([^'"]+)['"]\s*\)/g)].map(m => m[1]);

// Static check of the real source: the transitive import closure of the AI modules, and direct network or process use.
export function importBoundary(root) {
  const seen = new Map(), queue = [...AI_MODULES], violations = [];
  while (queue.length) {
    const rel = queue.shift(); if (seen.has(rel)) continue;
    const file = path.join(root, rel); if (!fs.existsSync(file)) { violations.push({ module: rel, reason: 'missing-module' }); seen.set(rel, []); continue; }
    const src = fs.readFileSync(file, 'utf8'), deps = importsOf(src); seen.set(rel, deps);
    if (/\bfetch\s*\(|\bnew\s+WebSocket\b|\bXMLHttpRequest\b/.test(src)) violations.push({ module: rel, reason: 'network-call' });
    if (/\beval\s*\(|\bnew\s+Function\s*\(/.test(src)) violations.push({ module: rel, reason: 'dynamic-code' });
    for (const d of deps) {
      if (FORBIDDEN_BUILTINS.includes(d)) { violations.push({ module: rel, import: d, reason: 'forbidden-builtin' }); continue; }
      if (!d.startsWith('.')) continue;
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(rel), d));
      if (FORBIDDEN_MODULES.some(f => f.endsWith('/') ? target.startsWith(f) : target === f)) violations.push({ module: rel, import: target, reason: 'forbidden-module' });
      else queue.push(target);
    }
  }
  return { ai_modules: AI_MODULES, reachable_modules: [...seen.keys()].sort(), forbidden_modules: FORBIDDEN_MODULES, forbidden_builtins: FORBIDDEN_BUILTINS, violations, isolated: violations.length === 0 };
}

export const AI_BOUNDARY = Object.freeze({
  ai_may: ['read-redacted-evidence', 'explain-evidence', 'phrase-typed-request'],
  ai_may_not: ['execute', 'approve', 'promote-own-proposal', 'read-raw-secret', 'call-connector', 'change-policy', 'raise-confidence-level'],
  authorization: [
    { check: 'policy-engine', detail: 'Action must be in the bounded response catalog and the AI allowlist; rollout, OT, impact-graph, isolation-path and control-plane guards run at preview.', code: ['lib/ai-action-gateway.js#screenAiProposal', 'lib/domain.js#previewResponseAction'] },
    { check: 'human-approval', detail: 'A human analyst or administrator promotes the proposal; the request then needs an independent approver with recent MFA and safety approval where the catalog requires it.', code: ['lib/domain.js#promoteAiProposal', 'lib/domain.js#requireRecentMfa'] },
    { check: 'target', detail: 'Typed target validated per action and limited to the asset of the alert being explained; targets taken only from instruction-bearing evidence are refused.', code: ['lib/response-actions.js#validateResponseTarget', 'lib/domain.js#aiProposeAction'] },
    { check: 'time-window', detail: 'Every request expires: ttl between 60 and 3600 seconds, after which it cannot be approved or executed.', code: ['lib/domain.js#previewAction'] },
  ],
});

// Each authorization check must point at code that exists, so the manifest cannot drift from the implementation.
export function verifyBoundaryManifest(root) {
  const missing = [];
  for (const a of AI_BOUNDARY.authorization) for (const ref of a.code) {
    const [rel, fn] = ref.split('#'), file = path.join(root, rel), src = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
    if (!new RegExp(`(?:function\\s+${fn}\\s*\\(|^\\s*${fn}\\s*\\()`, 'm').test(src)) missing.push(ref);
  }
  return { verified: missing.length === 0, missing };
}
