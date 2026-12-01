// CG-184 — explicitly invoked, read-only local evidence collector. Never sends or changes anything.
import fs from 'node:fs';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const iso=d=>new Date(d).toISOString();
const platformMap={win32:'windows',darwin:'macos',linux:'linux'};
const command=(exe,args)=>spawnSync(exe,args,{encoding:'utf8',timeout:15000,maxBuffer:1024*1024,windowsHide:true});
const windowsRead=`$ErrorActionPreference='Stop'
$mode='unknown';$status='unavailable';$sample='unavailable';$blocked=$null;$changes=$null
$now=[DateTime]::UtcNow;$start=$now.AddDays(-7)
try { if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { $m=Get-MpComputerStatus; if ($m.PSObject.Properties['IsTamperProtected'] -and $null -ne $m.IsTamperProtected) { $mode=if($m.IsTamperProtected){'enabled'}else{'disabled'};$status='collected' } } else {$status='not-installed'} } catch {$status='error'}
try {
 $name='Microsoft-Windows-Windows Defender/Operational';$log=Get-WinEvent -ListLog $name
 if ($log.IsEnabled) {
  $oldest=Get-WinEvent -LogName $name -Oldest -MaxEvents 1
  $sample='bounded-sample';$blocked=0;$changes=0
  if($oldest.TimeCreated.ToUniversalTime() -le $start){$sample='complete'}
  $events=@();try{$events=@(Get-WinEvent -FilterHashtable @{LogName=$name;Id=@(5013,5007);StartTime=$start;EndTime=$now} -MaxEvents 2001)}catch{if($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound'){throw}}
  if($events.Count -gt 2000){$sample='bounded-sample'}
  foreach($e in @($events | Select-Object -First 2000)){if($e.Id -eq 5013){$blocked++}else{$changes++}}
 }
} catch {$sample='unavailable';$blocked=$null;$changes=$null}
@{mode=$mode;status=$status;sample=@{channel='defender-operational';status=$sample;start=$start.ToString('yyyy-MM-ddTHH:mm:ss.fffZ');end=$now.ToString('yyyy-MM-ddTHH:mm:ss.fffZ');blocked_settings=$blocked;configured_changes=$changes;tagged_entries=$null}} | ConvertTo-Json -Compress -Depth 4`;
const sample=(channel,status='unavailable')=>({channel,status,start:null,end:null,blocked_settings:null,configured_changes:null,tagged_entries:null});
const safeReadLog=()=>{let fd;try{fd=fs.openSync('/Library/Logs/Microsoft/mdatp/microsoft_defender_core.log','r');const st=fs.fstatSync(fd);if(!st.isFile())return null;const bytes=Math.min(st.size,1024*1024),buf=Buffer.alloc(bytes),read=fs.readSync(fd,buf,0,bytes,Math.max(0,st.size-bytes));return Math.min(2000,buf.subarray(0,read).toString('utf8').split('\n').filter(x=>x.includes('[{tamperProtection}]')).length);}catch{return null;}finally{if(fd!==undefined)fs.closeSync(fd);}};
export function collectTamper(platform,{run=command,readLog=safeReadLog,collectBinding=false}={}){
 if(!['windows','macos','linux'].includes(platform))throw new Error('Unsupported operating system');
 const mode_source=platform==='windows'?'Get-MpComputerStatus.IsTamperProtected':platform==='macos'?'mdatp health --field tamper_protection':'mdatp health --details tamper_protection';
 let mode='unknown',status='unavailable',s=sample(platform==='windows'?'defender-operational':platform==='macos'?'defender-core-sample':'portal-required');
 if(platform==='windows'){
  const result=run('powershell.exe',['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(windowsRead,'utf16le').toString('base64')]);
  if(result.status===0){try{const r=JSON.parse(result.stdout.trim().replace(/^\uFEFF/,''));mode=r.mode;status=r.status;s=r.sample;}catch{status='error';}}else status='error';
 }else{
  const result=run('mdatp',platform==='macos'?['health','--field','tamper_protection']:['health','--details','tamper_protection']);
  if(result.error?.code==='ENOENT')status='not-installed';else if(result.status!==0)status='error';else{
   const output=result.stdout.trim(),entry=platform==='macos'?output.match(/^"?(block|audit|disabled)"?$/):output.match(/^tamper_protection_enforcement_level\s*:\s*"?(audit|disabled)"?\s*$/m);
   if(entry){mode=entry[1];status='collected';}else status='unsupported';
  }
  if(platform==='macos'){const n=readLog();if(Number.isInteger(n)&&n>=0&&n<=2000)s={...s,status:'bounded-sample',tagged_entries:n};}
 }
 let device_binding=null;if(collectBinding&&platform!=='windows'){const r=run('mdatp',['health','--field','edr_device_id']),id=r.status===0?r.stdout.trim().replace(/^"|"$/g,''):'';if(/^[a-f0-9]{40}$/i.test(id))device_binding={method:'local-mdatp',device_sha256:createHash('sha256').update('cg-mde-machine/v1|'+id.toLowerCase()).digest('hex')};}
 return {platform,mode,status,mode_source,sample:s,attempts:[],...(device_binding?{device_binding}:{})};
}
export function createTamperBatch(platform,{now=Date.now(),hostname=os.hostname(),details=collectTamper(platform)}={}){
 const key=createHash('sha256').update(hostname+'|'+platform).digest('hex').slice(0,24);
 return {schema_version:'cg.telemetry/1',events:[{event_id:'tamper-'+randomUUID(),kind:'endpoint.tamper_resilience',observed_at:iso(now),asset:{external_id:'managed-'+key,hostname,os_family:platform,device_type:platform==='linux'?'server':'workstation',addresses:[]},details}]};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){try{const platform=platformMap[process.platform],out=process.argv[2];if(!platform||!out||!(process.argv.length===3||process.argv.length===4&&process.argv[3]==='--collect-binding'))throw new Error('Usage: node scripts/agent/collect-tamper-resilience.js <new-private-output.json> [--collect-binding]');const details=collectTamper(platform,{collectBinding:process.argv[3]==='--collect-binding'});const batch=createTamperBatch(platform,{details});fs.writeFileSync(out,JSON.stringify(batch)+'\n',{flag:'wx',mode:0o600});console.log('Read-only tamper evidence written; no policy change or upload.');}catch(e){console.error('Tamper collector failed:',e.message);process.exitCode=1;}}
