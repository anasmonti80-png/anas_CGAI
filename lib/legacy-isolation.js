const controlChecks=[
  ['segmentation','network_segmentation','enforced'],
  ['allowlist','allowlist','enforced'],
  ['jump-host','jump_host','enforced'],
  ['monitoring','monitoring','operational']
];

export function legacyIsolationReview(compatibility,{controls,lifecycle,stale=false,now=Date.now()}={}) {
  const support=lifecycle?.vendor_support,extended=support?.extended_support;
  const extensionActive=extended?.enrolled&&Date.parse(extended.end_at)>now;
  const supportEnded=compatibility.support_state==='end-of-support'||support?.status==='ended'||
    (!!support&&!extensionActive&&Date.parse(support.security_updates_end)<=now);
  const agentUnavailable=['unsupported','unavailable'].includes(compatibility.agent.status);
  if(!supportEnded&&!agentUnavailable)return null;
  const items=controlChecks.map(([id,key,required])=>{
    const current=controls?.[key];
    const monitoringFresh=key!=='monitoring'||(Date.parse(current?.last_signal_at)<=now&&now-Date.parse(current.last_signal_at)<=86400000);
    const state=current?.status===required&&current.evidence_ref&&monitoringFresh?'reported':'evidence-needed';
    return {id,state,evidence_ref:state==='reported'?current.evidence_ref:null};
  });
  const roadmap=controls?.migration?.owner_id?controls.migration:lifecycle?.plan;
  const pendingPlan=roadmap?.owner_id&&roadmap.target&&Date.parse(roadmap.due_at)>now&&['planned','approved','in-progress'].includes(roadmap.status);
  items.push({id:'replacement-roadmap',state:pendingPlan?'reported':'evidence-needed',evidence_ref:null});
  const hasGaps=items.some(control=>control.state!=='reported');
  return {state:stale?'stale-or-revoked':hasGaps?'gaps-present':'controls-reported',
    support_ended:supportEnded,agent_unavailable:agentUnavailable,controls:items,
    roadmap:pendingPlan?{target:roadmap.target,owner_id:roadmap.owner_id,due_at:roadmap.due_at}:null,
    residual_risk:'open',enforcement_verified:false};
}
