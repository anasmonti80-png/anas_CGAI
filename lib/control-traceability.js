import { TECHNIQUES } from './attack-mapping.js';

const csf = 'https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final';
const controls = [{
  id:'cfa', technique:'T1486', name:'Controlled folder access', name_ar:'الوصول المتحكم به إلى المجلدات',
  technique_url:'https://attack.mitre.org/techniques/T1486/',
  control_url:'https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access-overview',
  remediation:'Review protected folders and application exceptions before approving a policy change.',
  remediation_ar:'راجع المجلدات المحمية واستثناءات التطبيقات قبل اعتماد أي تغيير للسياسة.',
}, {
  id:'asr-lsass', technique:'T1003.001', name:'ASR protection for LSASS', name_ar:'حماية LSASS عبر قواعد ASR',
  rule_id:'9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2',
  technique_url:'https://attack.mitre.org/techniques/T1003/001/',
  control_url:'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference',
  remediation:'Review the effective rule mode, platform prerequisites and policy exceptions.',
  remediation_ar:'راجع وضع القاعدة الفعلي ومتطلبات المنصة واستثناءات السياسة.',
}];

export function controlTraceability(assets, plans, owners, now) {
  const reviews = new Map();
  for (const plan of plans) {
    if (plan.tier !== 'passive' || plan.status !== 'approved' || !plan.authorization_ref || !plan.approved_by) continue;
    for (const run of plan.runs) {
      if (run.compliance !== 'within-plan' || run.ended_at > now) continue;
      for (const result of run.results) {
        if (result.technique_id !== 'config-export-review' || !['pass','fail'].includes(result.outcome)) continue;
        if (!plan.targets.asset_refs.includes(result.target_ref)) continue;
        const key = JSON.stringify([result.target_ref,result.evidence_ref]);
        const previous = reviews.get(key);
        const candidate = {plan_id:plan.plan_id,run_id:run.run_id,outcome:result.outcome,ended_at:run.ended_at};
        if (!previous || candidate.ended_at > previous.ended_at ||
          (candidate.ended_at === previous.ended_at && candidate.outcome === 'fail')) reviews.set(key,candidate);
      }
    }
  }
  return assets.flatMap(asset => controls.map(control => {
    const {rule_id,...mapping} = control;
    const status = rule_id ? asset.control_status.asr_rules.find(rule => rule.rule_id === rule_id) : asset.control_status.cfa;
    const evidenceRef = `${control.id}:${asset.event_id}`;
    const evidence = asset.event_id && asset.observed_at <= now && asset.visibility === 'reporting' && status && status.state !== 'unknown'
      ? {ref:evidenceRef,event_id:asset.event_id,state:status.state,observed_at:asset.observed_at} : null;
    const review = evidence && reviews.get(JSON.stringify([asset.external_id,evidence.ref]));
    const validation = review && review.ended_at >= evidence.observed_at ? review : null;
    return {...mapping,technique_name:TECHNIQUES[mapping.technique],csf_id:'PR.PS-01',csf_url:csf,
      asset_id:asset.asset_id,asset_ref:asset.external_id,hostname:asset.hostname,owner:owners.get(asset.asset_id) || null,
      evidence,validation,state:evidence?.state === 'not-supported' ? 'unsupported' : validation ? 'tested' : 'untested'};
  }));
}
