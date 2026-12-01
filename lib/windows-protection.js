// CG-181 — source-reported Windows protection coverage, never a prevention guarantee.
import { fail, object, choice, integer, text } from './common.js';
const flag=(v,n)=>{fail(v===null||typeof v==='boolean',400,'invalid_'+n);return v;};
const enumOrNull=(v,vals,n)=>v===null?null:choice(v,vals,n);
const nonnegative=(v,n,max=100000)=>v===null?null:integer(v,0,max,n);
const profiles=['Domain','Private','Public'], mitigations=['DEP','CFG','BottomUpASLR','HighEntropyASLR','SEHOP','HeapIntegrity'];
export function normalizeWindowsProtection(d) {
  object(d,['av_service','av_enabled','av_mode','realtime','signatures_age_days','maps_reporting','edr_sense_service','edr_onboarding_state','firewall_profiles','exploit_mitigations'],'windows_protection');
  const fw=object(d.firewall_profiles,profiles,'windows_firewall_profiles'), exploit=object(d.exploit_mitigations,mitigations,'windows_exploit_mitigations');
  return {
    av_service:flag(d.av_service,'av_service'),av_enabled:flag(d.av_enabled,'av_enabled'),av_mode:d.av_mode===null?null:text(d.av_mode,'av_mode',100),
    realtime:flag(d.realtime,'realtime'),signatures_age_days:nonnegative(d.signatures_age_days,'signature_age'),
    maps_reporting:enumOrNull(d.maps_reporting,[0,1,2],'maps_reporting'),edr_sense_service:enumOrNull(d.edr_sense_service,['running','stopped','other','not-present'],'edr_service'),edr_onboarding_state:enumOrNull(d.edr_onboarding_state,[0,1],'edr_onboarding'),
    firewall_profiles:Object.fromEntries(profiles.map(k=>[k,flag(fw[k],'firewall_'+k)])),
    exploit_mitigations:Object.fromEntries(mitigations.map(k=>[k,enumOrNull(exploit[k],['on','off','default'],'mitigation_'+k)]))
  };
}
const status=v=>v===true?'reported-on':v===false?'reported-off':'unknown';
const control=(state,source,detail=null)=>({state,source,detail});
export function protectionCoverage(report,{stale=false}={}) {
  const d=report?.windows_protection;
  const coverage=d&&!stale?d:null;
  const active=coverage&&coverage.av_service!==null&&coverage.av_enabled!==null?coverage.av_service&&coverage.av_enabled:null;
  // A passive or unknown mode cannot become a claim that Defender is enforcing prevention.
  const av=active===true&&coverage.av_mode!=='Normal'?'mode-unverified':status(active);
  const sensor=coverage?.edr_sense_service,onboard=coverage?.edr_onboarding_state;
  const edr=onboard===0?'not-onboarded':sensor==='stopped'?'sensor-stopped':onboard===1&&sensor==='running'?'local-sensor-running':'unknown';
  return {
    antivirus:control(av,'Get-MpComputerStatus',coverage?.av_mode??null),
    realtime:control(status(coverage?.realtime),'Get-MpComputerStatus'),
    signatures:control(coverage?.signatures_age_days==null?'unknown':coverage.signatures_age_days<=7?'reported-current':'reported-stale','Get-MpComputerStatus',coverage?.signatures_age_days??null),
    cloud:control(coverage?.maps_reporting==null?'unknown':coverage.maps_reporting===0?'reported-off':'configured','Get-MpPreference (MAPSReporting)',coverage?.maps_reporting??null),
    edr:control(edr,'Local SENSE service + OnboardingState registry',{sense_service:sensor??null,onboarding_state:onboard??null,portal_health:'not-verified'}),
    firewall:Object.fromEntries(profiles.map(k=>[k,control(status(coverage?.firewall_profiles[k]),'Get-NetFirewallProfile -PolicyStore ActiveStore')])),
    exploit:Object.fromEntries(mitigations.map(k=>{const value=coverage?.exploit_mitigations[k];return [k,control(value==='on'?'reported-on':value==='off'?'reported-off':value==='default'?'default-unverified':'unknown','Get-ProcessMitigation -System')];})),
    visibility:stale?'stale-agent':!d?'missing-evidence':'reporting',
    product_presence_proves_protection:false,compromise_proven:false,prevention_verified:false,cloud_connectivity_verified:false,edr_portal_verified:false
  };
}
