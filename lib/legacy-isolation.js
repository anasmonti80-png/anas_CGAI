// CG-231 Legacy isolation compensating controls. When an asset's OS or firmware is out of vendor support, or it cannot
// take an endpoint agent, CyberGuard proposes six compensating measures (segmentation, application allowlisting, jump
// host access, internet restriction, monitoring and a replacement roadmap), reports the evidence state of each and
// states the residual risk. The result is never shown as compliant or green: unpatched weaknesses stay in place and
// the controls only reduce exposure. Nothing is enforced by this module.
const DAY = 86_400_000;
export const MEASURES = ['segmentation', 'allowlist', 'jump_host', 'internet_restriction', 'monitoring', 'replacement_roadmap'];
const PROPOSALS = {
  segmentation: ['Place the asset in a dedicated segment that only allows its required flows.', 'ضع الأصل في مقطع شبكي مخصص لا يسمح إلا بتدفقاته المطلوبة.'],
  allowlist: ['Allow only known executables (application allowlisting) where the platform supports it.', 'اسمح بالبرامج المعروفة فقط (قائمة سماح للتطبيقات) حيث تدعمها المنصة.'],
  jump_host: ['Reach the asset for administration only through a monitored jump host with MFA.', 'لا يُدار الأصل إلا عبر مضيف وسيط مراقب مع MFA.'],
  internet_restriction: ['Block direct internet access; allow only named update or vendor endpoints.', 'امنع الوصول المباشر للإنترنت؛ واسمح فقط بنقاط التحديث أو المورد المسماة.'],
  monitoring: ['Monitor the asset passively or by log collection so that activity is still visible without an agent.', 'راقب الأصل سلبيًا أو بجمع السجلات ليبقى النشاط مرئيًا دون وكيل.'],
  replacement_roadmap: ['Approve a replacement or upgrade plan with an owner and a due date.', 'اعتمد خطة استبدال أو ترقية بمالك وتاريخ استحقاق.'],
};

export function isLegacy({ compatibility, lifecycle }, now = Date.now()) {
  const reasons = [];
  if (compatibility && ['end-of-support', 'unknown'].includes(compatibility.support_state)) reasons.push(`support-${compatibility.support_state}`);
  if (compatibility && ['unavailable', 'unsupported'].includes(compatibility.agent.status)) reasons.push(`agent-${compatibility.agent.status}`);
  if (lifecycle && lifecycle.vendor_support.status === 'ended') reasons.push('vendor-support-ended');
  else if (lifecycle && lifecycle.vendor_support.security_updates_end && Date.parse(lifecycle.vendor_support.security_updates_end) <= now) reasons.push('security-updates-ended');
  return [...new Set(reasons)];
}

export function assessLegacyIsolation({ compatibility = null, lifecycle = null, controls = null, appUserMode = null }, now = Date.now()) {
  const reasons = isLegacy({ compatibility, lifecycle }, now);
  if (!reasons.length) return null;
  const map = (v, m) => m[v] || 'unknown', c = controls;
  const migration = c?.migration, overdue = migration?.due_at && Date.parse(migration.due_at) < now && migration.status !== 'completed';
  const state = {
    segmentation: c ? map(c.network_segmentation.status, { enforced: 'in-place', partial: 'partial', 'not-enforced': 'missing' }) : 'unknown',
    allowlist: map(appUserMode, { enforced: 'in-place', audit: 'partial', off: 'missing' }),
    jump_host: c ? map(c.jump_host.status, { enforced: 'in-place', partial: 'partial', 'not-enforced': 'missing' }) : 'unknown',
    internet_restriction: c ? map(c.internet_access.status, { blocked: 'in-place', restricted: 'partial', open: 'missing' }) : 'unknown',
    monitoring: c ? map(c.monitoring.status, { operational: 'in-place', degraded: 'partial', inactive: 'missing' }) : 'unknown',
    replacement_roadmap: !migration ? 'unknown' : overdue ? 'missing' : map(migration.status, { approved: 'in-place', 'in-progress': 'in-place', completed: 'in-place', planned: 'partial', blocked: 'missing' }),
  };
  const measures = MEASURES.map(m => ({ measure: m, state: state[m], proposal: state[m] === 'in-place' ? null : PROPOSALS[m][0], proposal_ar: state[m] === 'in-place' ? null : PROPOSALS[m][1] }));
  const weak = measures.filter(m => ['missing', 'unknown'].includes(m.state)).map(m => m.measure), partial = measures.filter(m => m.state === 'partial').map(m => m.measure);
  const residual_risk = weak.includes('segmentation') || weak.includes('monitoring') || weak.length >= 2 ? 'high' : weak.length || partial.length ? 'medium' : 'reduced-not-eliminated';
  return { legacy_reasons: reasons, measures, missing_or_unknown: weak, partial, residual_risk, roadmap_overdue: Boolean(overdue),
    residual_statement: 'Unpatched weaknesses remain on this asset; compensating controls reduce exposure but do not remove it.',
    residual_statement_ar: 'تبقى نقاط الضعف غير المرقعة على هذا الأصل؛ والضوابط التعويضية تقلل التعرض ولا تزيله.',
    green_status_allowed: false, execution_allowed: false };
}
