const DAY=86400000;

export function protectionStatus({configured,effective,supported=true,source,fresh=true}) {
  const state=!fresh?'unknown':supported===false?'not-supported':
    effective==='block'?'enforced':effective==='audit'?'audited':
    effective==='failed'||configured==='disabled'?'failed':
    configured==='block'||configured==='audit'||configured==='enabled'?'configured':'unknown';
  return {state,source,evidence_basis:state==='enforced'||state==='audited'?'source-reported-enforcement-point':'source-report',
    protection_guaranteed:false};
}

function effectiveMode(mode,block,audit,window,now){
  const end=Date.parse(window?.end);
  if(window?.status!=='collected'||!(end<=now&&now-end<=DAY))return null;
  if(mode==='block'&&block>0)return 'block';
  if(mode==='audit'&&audit>0)return 'audit';
  return null;
}

export function windowsControlStatus(coverage,{now=Date.now()}={}) {
  const fresh=coverage.visibility==='reporting',cfa=coverage.cfa,asr=coverage.asr;
  const configOf=mode=>mode==='block-disk-only'?'block':mode==='audit-disk-only'?'audit':mode;
  const cfaStatus=protectionStatus({configured:configOf(cfa.mode),effective:effectiveMode(configOf(cfa.mode),
    cfa.block_hits,cfa.audit_hits,cfa.audit_window,now),source:'Defender CFA policy and Operational event log',fresh});
  const asrRules=(asr.rules??[]).map(rule=>({rule_id:rule.id,...protectionStatus({configured:rule.mode,
    effective:effectiveMode(rule.mode,rule.block_hits,rule.audit_hits,asr.audit_window,now),
    source:'Defender ASR policy and per-rule Operational events',fresh})}));
  const setting=(control,source)=>protectionStatus({configured:control.state==='reported-on'?'enabled':
    control.state==='reported-off'?'disabled':null,source,fresh});
  return {cfa:{...cfaStatus,configured_mode:cfa.mode},asr_rules:asrRules,antivirus:setting(coverage.antivirus,coverage.antivirus.source),
    firewall:Object.fromEntries(Object.entries(coverage.firewall).map(([name,control])=>[name,setting(control,control.source)])),
    independently_verified:false};
}
