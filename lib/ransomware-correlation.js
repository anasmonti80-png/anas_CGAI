import {analyseNetwork} from './network-analysis.js';

const MINUTE=60000;
const fileIndicators=['modification-spike','mass-extension-rename','high-entropy-writes'];

export function ransomwareFileSignalEligible(posture,now) {
  const start=Date.parse(posture.file_activity.starts_at),end=Date.parse(posture.file_activity.ends_at);
  return posture.posture_state!=='stale-or-revoked'&&end>start&&end-start<=60*MINUTE&&end<=now&&now-end<=24*60*MINUTE&&
    posture.indicators.some(indicator=>fileIndicators.includes(indicator));
}

export function correlateRansomwareSignals(posture,events,{now=Date.now(),addresses=[]}={}) {
  const summary={state:'insufficient-evidence',signals:[],ransomware_confirmed:false,automatic_isolation_allowed:false};
  const start=Date.parse(posture.file_activity.starts_at),end=Date.parse(posture.file_activity.ends_at);
  const inWindow=at=>Date.parse(at)>=start-15*MINUTE&&Date.parse(at)<=Math.min(now,end+15*MINUTE);
  if(!ransomwareFileSignalEligible(posture,now))return summary;
  const signals=new Map([['mass-file-change',new Set([posture.event_id])]]);
  const add=(signal,eventId)=>{
    if(!signals.has(signal))signals.set(signal,new Set());
    signals.get(signal).add(eventId);
  };
  if(posture.recovery_store.shadow_copies==='deleted'&&inWindow(posture.observed_at))add('shadow-copy-deletion-reported',posture.event_id);
  for(const event of events){
    if(event.asset_id!==posture.asset.id||event.revoked||now-Date.parse(event.observed_at)>event.stale_seconds*1000)continue;
    const d=event.details;
    if(event.kind==='endpoint.defense_tamper'){
      const {control,change,context}=d;
      const authorized=context.authorization_ref||context.change_ticket_ref||context.maintenance_window;
      if(!authorized&&['antivirus','edr','firewall','logging','agent'].includes(control.type)&&
        ['disabled','stopped','uninstalled','cleared'].includes(change.action)&&inWindow(change.occurred_at))
        add('protection-disruption',event.id);
    }else if(event.kind==='endpoint.process_causality'){
      if(d.service_changes.some(c=>c.action==='stopped'&&inWindow(c.occurred_at)))add('service-stop',event.id);
    }else if(event.kind==='log.batch'){
      const relevant=d.records.filter(r=>r.src_ip&&addresses.includes(r.src_ip)&&r.src_ip!==r.dst_ip&&r.action==='allowed'&&inWindow(r.time));
      if(relevant.length&&analyseNetwork(relevant).lateral_movement.length)add('reported-network-fanout',event.id);
    }
  }
  const supporting=[...signals.keys()].filter(key=>!['mass-file-change','service-stop'].includes(key)).length;
  return {...summary,state:supporting>=2?'urgent-review':signals.size>1?'correlated-review':'file-change-review',
    signals:[...signals].map(([type,evidence_ids])=>({type,evidence_ids:[...evidence_ids].slice(0,5)}))};
}
