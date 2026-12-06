// CG-219 Supply-chain incident response for the tools CyberGuard and its pipelines depend on. A dated, sourced registry
// of tool compromises (first entry: the Trivy ecosystem compromise, GHSA-69fq-xp46-6x23 / CVE-2026-33634, published
// 2026-03-21) is matched against an offline inventory of tool uses: pipeline, tool, how it is referenced (mutable tag or
// version, commit SHA, image digest), signature and provenance verification, when it ran, how many credentials the run
// could reach, and when those were rotated. A use is potentially exposed when an affected reference ran inside the
// compromise window, or when its run time is unknown. Exposure requires rotating every reachable credential after the
// window and an audit for the published indicators; the record never holds credential values. Controls derived from
// the incident (pin actions to commit SHAs, images by digest, verify signatures and provenance, rotate atomically) are
// checked for every use, compromised or not. Nothing is rotated, blocked or changed by CyberGuard.
import { fail, object, choice, text, timestamp } from './common.js';

const T = s => Date.parse(s);
export const ADVISORIES = Object.freeze([{
  id: 'GHSA-69fq-xp46-6x23', cve: 'CVE-2026-33634', published: '2026-03-21', severity: 'critical', cwe: 'CWE-506',
  url: 'https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23',
  title: 'Trivy ecosystem supply chain compromise (binary, images, trivy-action, setup-trivy)', title_ar: 'اختراق سلسلة توريد منظومة Trivy (الملف التنفيذي والصور وtrivy-action وsetup-trivy)',
  components: [
    { tool: 'aquasecurity/trivy', kinds: ['binary', 'image'], affected: ref => ref === '0.69.4' || ref === 'v0.69.4' || ref === 'latest', safe: ['0.69.2', '0.69.3'],
      window: ['2026-03-19T18:22:00Z', '2026-03-19T21:42:00Z'] },
    { tool: 'aquasecurity/trivy', kinds: ['image'], registry: 'docker.io', affected: ref => ['0.69.5', '0.69.6', 'latest'].includes(ref), safe: ['0.69.3'],
      window: ['2026-03-22T15:43:00Z', '2026-03-23T01:40:00Z'] },
    { tool: 'aquasecurity/trivy-action', kinds: ['action'], affected: ref => /^0\.(?:\d|[12]\d|3[0-4])\.\d+$/.test(ref) || ref === 'master' || ref === 'main', safe: ['0.35.0'],
      window: ['2026-03-19T17:43:00Z', '2026-03-20T05:40:00Z'] },
    { tool: 'aquasecurity/setup-trivy', kinds: ['action'], affected: ref => /^v?0\.2\.[0-6]$/.test(ref) || ref === 'main', safe: ['v0.2.6 (re-created)'],
      window: ['2026-03-19T17:43:00Z', '2026-03-19T21:44:00Z'] }],
  indicators: { domains: ['scan.aquasecurtiy.org'], ips: ['45.148.10.212'], github_repository_pattern: 'tpcp-docs-*' },
  behaviour: 'Injected code read CI runner memory and swept local files for SSH keys, cloud, Kubernetes, Docker and database credentials, encrypted them and sent them out; as a fallback it created a public tpcp-docs-* repository with the data.',
  behaviour_ar: 'قرأت الشيفرة المحقونة ذاكرة مشغّل CI ومسحت الملفات المحلية بحثًا عن مفاتيح SSH وبيانات اعتماد السحابة وKubernetes وDocker وقواعد البيانات، وشفّرتها وأرسلتها للخارج؛ وكبديل أنشأت مستودعًا عامًا باسم tpcp-docs-* يحمل البيانات.'
}]);

export const CONTROLS = [
  { id: 'pin-actions-by-sha', en: 'Pin every CI action to a full commit SHA, not a tag: 76 of 77 trivy-action tags were force-pushed.', ar: 'ثبّت كل إجراء CI على SHA كامل للالتزام لا على وسم: أُعيد دفع 76 من 77 وسمًا في trivy-action قسرًا.' },
  { id: 'pin-images-by-digest', en: 'Pin container images by digest; images pinned by digest were not affected.', ar: 'ثبّت صور الحاويات بالبصمة (digest)؛ الصور المثبتة بالبصمة لم تتأثر.' },
  { id: 'verify-signatures', en: 'Verify binaries and images with cosign against the expected GitHub Actions identity before use.', ar: 'تحقق من الملفات التنفيذية والصور بـ cosign مقابل هوية GitHub Actions المتوقعة قبل الاستخدام.' },
  { id: 'verify-provenance', en: 'Require build provenance; a release built with validation skipped must not be trusted.', ar: 'اشترط إثبات منشأ البناء؛ ولا يُوثق بإصدار بُني مع تخطي التحقق.' },
  { id: 'rotate-atomically', en: 'Rotate every credential a compromised run could reach, all at once and after the window: partial rotation after the earlier disclosure enabled the second attack.', ar: 'دوّر كل بيانات اعتماد كان يمكن للتشغيل المخترق الوصول إليها، دفعة واحدة وبعد نافذة الاختراق: التدوير الجزئي بعد الإفصاح السابق مكّن الهجوم الثاني.' }];

const SHA = /^[0-9a-f]{40}$/, DIGEST = /^sha256:[0-9a-f]{64}$/;
export function normalizeToolUsage(d, now = Date.now()) {
  object(d, ['inventory_ref', 'collected_at', 'uses'], 'details');
  fail(Array.isArray(d.uses) && d.uses.length >= 1 && d.uses.length <= 5000, 400, 'invalid_tool_usage_uses');
  const uses = d.uses.map((u, i) => {
    object(u, ['pipeline_ref', 'tool', 'kind', 'reference', 'commit_sha', 'image_digest', 'registry', 'signature', 'provenance', 'first_run_at', 'last_run_at', 'credentials_reachable', 'rotation', 'indicator_audit'], `tool_use_${i}`);
    fail(u.commit_sha === null || u.commit_sha === undefined || SHA.test(u.commit_sha), 400, 'invalid_tool_use_commit_sha');
    fail(u.image_digest === null || u.image_digest === undefined || DIGEST.test(u.image_digest), 400, 'invalid_tool_use_digest');
    fail(Number.isInteger(u.credentials_reachable) && u.credentials_reachable >= 0 && u.credentials_reachable <= 100000, 400, 'invalid_tool_use_credentials_reachable');
    const first = u.first_run_at ? timestamp(u.first_run_at, 'tool_use_first_run', now) : null, last = u.last_run_at ? timestamp(u.last_run_at, 'tool_use_last_run', now) : null;
    fail(!first || !last || first <= last, 400, 'invalid_tool_use_run_window');
    let rotation = null;
    if (u.rotation) { const r = object(u.rotation, ['completed_at', 'rotated', 'evidence_ref'], 'tool_use_rotation');
      fail(Number.isInteger(r.rotated) && r.rotated >= 0, 400, 'invalid_tool_use_rotated');
      rotation = { completed_at: timestamp(r.completed_at, 'tool_use_rotation_at', now), rotated: r.rotated, evidence_ref: text(r.evidence_ref, 'tool_use_rotation_evidence', 300) }; }
    let indicator_audit = null;
    if (u.indicator_audit) { const a = object(u.indicator_audit, ['result', 'checked_at', 'evidence_ref'], 'tool_use_indicator_audit');
      indicator_audit = { result: choice(a.result, ['no-indicators-found', 'indicators-found'], 'tool_use_indicator_result'), checked_at: timestamp(a.checked_at, 'tool_use_indicator_at', now), evidence_ref: text(a.evidence_ref, 'tool_use_indicator_evidence', 300) }; }
    return { pipeline_ref: text(u.pipeline_ref, 'tool_use_pipeline', 200), tool: text(u.tool, 'tool_use_tool', 200), kind: choice(u.kind, ['binary', 'image', 'action'], 'tool_use_kind'),
      reference: text(u.reference, 'tool_use_reference', 100, true), commit_sha: u.commit_sha || null, image_digest: u.image_digest || null, registry: text(u.registry, 'tool_use_registry', 100, true),
      signature: choice(u.signature, ['cosign-verified', 'not-verified', 'unknown'], 'tool_use_signature'), provenance: choice(u.provenance, ['verified', 'none', 'unknown'], 'tool_use_provenance'),
      first_run_at: first, last_run_at: last, credentials_reachable: u.credentials_reachable, rotation, indicator_audit };
  });
  return { inventory_ref: text(d.inventory_ref, 'tool_usage_inventory', 200), collected_at: timestamp(d.collected_at, 'tool_usage_collected_at', now), uses };
}

export function assessToolUse(u) {
  const pinning = u.kind === 'action' ? (u.commit_sha ? 'pinned-commit' : 'mutable-tag') : u.image_digest ? 'pinned-digest' : u.commit_sha ? 'built-from-source' : 'mutable-tag';
  const matches = [];
  for (const adv of ADVISORIES) for (const c of adv.components) {
    if (c.tool !== u.tool || !c.kinds.includes(u.kind) || (c.registry && u.registry && c.registry !== u.registry)) continue;
    if (pinning !== 'mutable-tag' || !c.affected(u.reference || 'latest')) continue;
    const [ws, we] = c.window.map(T), overlap = u.first_run_at && u.last_run_at ? T(u.first_run_at) <= we && T(u.last_run_at) >= ws : null;
    if (overlap === false) continue;
    matches.push({ advisory: adv.id, cve: adv.cve, window: c.window, safe: c.safe, run_time: overlap === null ? 'unknown' : 'inside-window', window_end: c.window[1] });
  }
  const exposed = matches.length > 0, end = exposed ? Math.max(...matches.map(m => T(m.window_end))) : null;
  const rotation_state = !exposed ? 'not-required' : u.credentials_reachable === 0 ? 'no-credentials-reachable' : !u.rotation ? 'rotation-required' :
    T(u.rotation.completed_at) <= end ? 'rotated-before-window-end' : u.rotation.rotated < u.credentials_reachable ? 'rotation-partial' : 'rotation-complete';
  const audit_state = !exposed ? 'not-required' : !u.indicator_audit ? 'indicator-audit-required' : u.indicator_audit.result;
  const gaps = [];
  if (pinning === 'mutable-tag') gaps.push(u.kind === 'action' ? 'pin-actions-by-sha' : 'pin-images-by-digest');
  if (u.signature !== 'cosign-verified') gaps.push('verify-signatures');
  if (u.provenance !== 'verified') gaps.push('verify-provenance');
  const open = exposed && (!['rotation-complete', 'no-credentials-reachable'].includes(rotation_state) || audit_state !== 'no-indicators-found');
  return { ...u, pinning, exposure: exposed ? 'potentially-exposed' : 'no-advisory-match', advisories: matches, rotation_state, audit_state, control_gaps: gaps,
    response_open: open, severity: open ? (audit_state === 'indicators-found' || matches.some(m => m.run_time === 'inside-window') ? 'critical' : 'high') : gaps.length ? 'medium' : 'info',
    execution_allowed: false };
}
