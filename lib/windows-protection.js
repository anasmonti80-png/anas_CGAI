import {normalizeLapsHygiene,lapsHygieneCoverage} from './laps-hygiene.js';
import { normalizePlatformSecurity, platformSecurityCoverage } from './platform-security.js';
import { normalizeCredentialGuard, credentialGuardCoverage } from './credential-guard.js';
// CG-181 — source-reported Windows protection coverage, never a prevention guarantee.
import { fail, object, choice, integer, text } from './common.js';
import { normalizeCfa, cfaCoverage } from './cfa-policy.js';
import { normalizeAsr, asrCoverage } from './asr-rollout.js';
import { optionalEntraBinding, normalizeMdeHealth, mdeHealthStatus } from './mde-health-evidence.js';
const flag=(v,n)=>{fail(v===null||typeof v==='boolean',400,'invalid_'+n);return v;};
const enumOrNull=(v,vals,n)=>v===null?null:choice(v,vals,n);
const nonnegative=(v,n,max=100000)=>v===null?null:integer(v,0,max,n);
const profiles=['Domain','Private','Public'], mitigations=['DEP','CFG','BottomUpASLR','HighEntropyASLR','SEHOP','HeapIntegrity'];
export function normalizeWindowsProtection(d,observedAt,now) {
  object(d,['av_service','av_enabled','av_mode','realtime','signatures_age_days','maps_reporting','cloud_connectivity','edr_sense_service','edr_onboarding_state','entra_device_sha256','edr_portal_evidence','asr_policy','cfa_policy','credential_guard','platform_security','laps_hygiene','firewall_profiles','exploit_mitigations'],'windows_protection');
  const fw=object(d.firewall_profiles,profiles,'windows_firewall_profiles'), exploit=object(d.exploit_mitigations,mitigations,'windows_exploit_mitigations');
  const binding=optionalEntraBinding(d.entra_device_sha256);
  const portal=d.edr_portal_evidence==null?null:normalizeMdeHealth(d.edr_portal_evidence,binding,now);
  return {
    ...(d.laps_hygiene==null?{}:{laps_hygiene:normalizeLapsHygiene(d.laps_hygiene,observedAt,now)}),...(d.platform_security==null?{}:{platform_security:normalizePlatformSecurity(d.platform_security)}),...(d.credential_guard==null?{}:{credential_guard:normalizeCredentialGuard(d.credential_guard)}),...(d.cfa_policy==null?{}:{cfa_policy:normalizeCfa(d.cfa_policy)}),...(d.asr_policy==null?{}:{asr_policy:normalizeAsr(d.asr_policy)}),...(binding?{entra_device_sha256:binding}:{}),...(portal?{edr_portal_evidence:portal}:{}),
    av_service:flag(d.av_service,'av_service'),av_enabled:flag(d.av_enabled,'av_enabled'),av_mode:d.av_mode===null?null:text(d.av_mode,'av_mode',100),
    realtime:flag(d.realtime,'realtime'),signatures_age_days:nonnegative(d.signatures_age_days,'signature_age'),
    maps_reporting:enumOrNull(d.maps_reporting,[0,1,2],'maps_reporting'),cloud_connectivity:enumOrNull(d.cloud_connectivity??null,['validated','failed','timeout','unavailable'],'cloud_connectivity'),edr_sense_service:enumOrNull(d.edr_sense_service,['running','stopped','other','not-present'],'edr_service'),edr_onboarding_state:enumOrNull(d.edr_onboarding_state,[0,1],'edr_onboarding'),
    firewall_profiles:Object.fromEntries(profiles.map(k=>[k,flag(fw[k],'firewall_'+k)])),
    exploit_mitigations:Object.fromEntries(mitigations.map(k=>[k,enumOrNull(exploit[k],['on','off','default'],'mitigation_'+k)]))
  };
}
const status=v=>v===true?'reported-on':v===false?'reported-off':'unknown';
const control=(state,source,detail=null)=>({state,source,detail});
export function protectionCoverage(report,{stale=false,now=Date.now()}={}) {
  const d=report?.windows_protection;
  const coverage=d&&!stale?d:null;
  const active=coverage&&coverage.av_service!==null&&coverage.av_enabled!==null?coverage.av_service&&coverage.av_enabled:null;
  // A passive or unknown mode cannot become a claim that Defender is enforcing prevention.
  const av=active===true&&coverage.av_mode!=='Normal'?'mode-unverified':status(active);
  const connected=coverage?.maps_reporting>0&&coverage.cloud_connectivity==='validated';
  const sensor=coverage?.edr_sense_service,onboard=coverage?.edr_onboarding_state;
  const portal=mdeHealthStatus(d,now);
  const edr=onboard===0?'not-onboarded':sensor==='stopped'?'sensor-stopped':onboard===1&&sensor==='running'?'local-sensor-running':'unknown';
  return {
    laps_hygiene:lapsHygieneCoverage(report,{stale,now}),
    platform_security:platformSecurityCoverage(report,{stale}),
    credential_guard:credentialGuardCoverage(report,{stale}),
    asr:asrCoverage(report,{stale}),
    cfa:cfaCoverage(report,{stale}),
    antivirus:control(av,'Get-MpComputerStatus',coverage?.av_mode??null),
    realtime:control(status(coverage?.realtime),'Get-MpComputerStatus'),
    signatures:control(coverage?.signatures_age_days==null?'unknown':coverage.signatures_age_days<=7?'reported-current':'reported-stale','Get-MpComputerStatus',coverage?.signatures_age_days??null),
    cloud:control(coverage?.maps_reporting==null?'unknown':coverage.maps_reporting===0?'reported-off':connected?'connectivity-validated':coverage.cloud_connectivity==='failed'?'connection-test-failed':coverage.cloud_connectivity==='timeout'?'connection-test-timeout':'configured','Get-MpPreference (MAPSReporting); optional MpCmdRun -ValidateMapsConnection',{maps_reporting:coverage?.maps_reporting??null,connectivity:coverage?.cloud_connectivity??null}),
    edr:control(edr,'Local SENSE service + OnboardingState registry',{sense_service:sensor??null,onboarding_state:onboard??null,portal_health:portal.status,portal_evidence:portal}),
    firewall:Object.fromEntries(profiles.map(k=>[k,control(status(coverage?.firewall_profiles[k]),'Get-NetFirewallProfile -PolicyStore ActiveStore')])),
    exploit:Object.fromEntries(mitigations.map(k=>{const value=coverage?.exploit_mitigations[k];return [k,control(value==='on'?'reported-on':value==='off'?'reported-off':value==='default'?'default-unverified':'unknown','Get-ProcessMitigation -System')];})),
    visibility:stale?'stale-agent':!d?'missing-evidence':'reporting',
    product_presence_proves_protection:false,compromise_proven:false,prevention_verified:false,cloud_connectivity_verified:!!connected,edr_portal_verified:false,edr_portal_report_present:portal.status!=='not-verified',edr_sensor_locally_and_portal_reported_active:!stale&&edr==='local-sensor-running'&&portal.status==='portal-reported-active'
  };
}
