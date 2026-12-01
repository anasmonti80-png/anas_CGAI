// CG-197 actual isolated loopback resolver test: only synthetic reserved .test names.
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import net from 'node:net';import {spawn,spawnSync} from 'node:child_process';import assert from 'node:assert/strict';
import {importProtectiveDns,assessProtectiveDns} from '../lib/protective-dns.js';
import {digest} from '../lib/common.js';
const sleep=ms=>new Promise(r=>setTimeout(r,ms)),tmp=fs.mkdtempSync(path.join(process.env.CG197_BIND_WORK_DIR||os.tmpdir(),'cg197-bind-'));let named,logs='',exit=null;
try{
 const socket=net.createServer();await new Promise((res,rej)=>socket.once('error',rej).listen(0,'127.0.0.1',res));const port=socket.address().port;await new Promise(r=>socket.close(r));
 const zone='cg197.test',rpz='rpz.cg197.test',quote=s=>JSON.stringify(s);
 fs.writeFileSync(path.join(tmp,'zone'),`$TTL 60
@ IN SOA ns.cg197.test. admin.cg197.test. (1 60 60 60 60)
@ IN NS ns.cg197.test.
ns IN A 127.0.0.1
block IN A 192.0.2.2
allow IN A 192.0.2.3
`);
 fs.writeFileSync(path.join(tmp,'rpz'),`$TTL 60
@ IN SOA ns.cg197.test. admin.cg197.test. (1 60 60 60 60)
@ IN NS ns.cg197.test.
block.cg197.test IN CNAME .
allow.cg197.test IN CNAME rpz-passthru.
`);
 const conf=path.join(tmp,'named.conf');fs.writeFileSync(conf,`options { directory ${quote(tmp)}; listen-on port ${port} { 127.0.0.1; }; listen-on-v6 { none; }; allow-query { 127.0.0.1; }; allow-recursion { 127.0.0.1; }; recursion yes; dnssec-validation no; forward only; forwarders { 127.0.0.1 port 9; }; pid-file ${quote(path.join(tmp,'named.pid'))}; session-keyfile ${quote(path.join(tmp,'session.key'))}; response-policy { zone "${rpz}" log yes; } recursive-only no; };
controls {};
zone "${zone}" { type master; file "zone"; };
zone "${rpz}" { type master; file "rpz"; };
`);
 const check=spawnSync('named-checkconf',['-z',conf],{encoding:'utf8'});assert.equal(check.status,0,'isolated BIND configuration or binary unavailable: '+String(check.stderr||check.stdout||'').slice(0,600));
 named=spawn('named',['-g','-c',conf,'-n','1','-U','1'],{stdio:['ignore','pipe','pipe']});named.on('error',e=>{exit=e.code||'spawn-failed';});named.on('exit',c=>{exit=c??'signal';});for(const pipe of [named.stdout,named.stderr])pipe.on('data',b=>{logs=(logs+b.toString()).slice(-200000);});
 const query=name=>{const r=spawnSync('dig',['@127.0.0.1','-p',String(port),name,'A','+time=1','+tries=1','+noall','+comments','+answer'],{encoding:'utf8',timeout:3000});return {status:r.status,rcode:r.stdout?.match(/status: ([A-Z]+),/)?.[1]??null,output:r.stdout||''};};
 let ready=false,lastRcode=null;for(let n=0;n<30&&exit===null;n++){await sleep(250);const r=query('ns.'+zone);lastRcode=r.rcode;if(r.status===0&&r.rcode==='NOERROR'){ready=true;break;}}
 if(!ready){const diagnostics=logs.split('\n').filter(l=>/fatal|error|failed|denied|loading configuration|working directory|zone .*loaded|not found|unknown option|exiting/i.test(l)).slice(-20).join('\n').replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g,'<ip>');console.error(JSON.stringify({requirement:'CG-197',stage:'isolated-bind-start',exit,lastRcode,diagnostics:diagnostics.slice(-3500)}));}
 assert.ok(ready,'isolated BIND did not become ready');
 const allowed=query('allow.'+zone),blocked=query('block.'+zone),missing=query('absent.'+zone);assert.equal(allowed.rcode,'NOERROR');assert.match(allowed.output,/192\.0\.2\.3/);assert.equal(blocked.rcode,'NXDOMAIN');assert.equal(missing.rcode,'NXDOMAIN');await sleep(300);
 const blockLog=logs.split('\n').reverse().find(l=>/rpz QNAME NXDOMAIN rewrite block\.cg197\.test\//i.test(l));assert.ok(blockLog,'actual RPZ rewrite evidence absent');
 assert.ok(!logs.split('\n').some(l=>/rpz QNAME .* rewrite absent\.cg197\.test\//i.test(l)),'ordinary NXDOMAIN must not have RPZ hit');
 const allowLog=logs.split('\n').reverse().find(l=>/rpz QNAME PASSTHRU rewrite allow\.cg197\.test\//i.test(l))??null;
 const end=new Date().toISOString(),start=new Date(Date.parse(end)-60000).toISOString(),row=(event_id,query_name,response_code,rpz_log)=>({resolver_id:'isolated-bind',event_id,at:end,query_name,response_code,rpz_log,evidence_sha256:digest({event_id,response_code,rpz_log})});
 const data=importProtectiveDns({scopeRef:'CG197-ISOLATED-BIND',authorizationRef:'CG197-CI-LOOPBACK-ONLY',start,end,observedAt:end,metadata:{coverage:{resolvers:'collected',decisions:'collected'},resolvers:[{resolver_id:'isolated-bind',provider:'bind-rpz',placement:'local',policy_id:'isolated-policy',filtering:'enforce',logging:'enabled',client_routing:'reported-covered',list_coverage:'collected',evidence_sha256:digest('isolated synthetic configuration'),lists:[{list_id:rpz,classification:'content-policy',evidence_sha256:digest('synthetic policy zone')}]}],azure_rows:[],bind_rows:[row('block','block.'+zone,3,blockLog),row('ordinary','absent.'+zone,3,null),row('allow','allow.'+zone,0,allowLog)]}});
 const v=assessProtectiveDns(data);assert.equal(v.decisions[0].decision,'block');assert.equal(v.decisions[0].reason,'content-policy');assert.equal(v.decisions[1].decision,'unknown');assert.equal(v.failure_without_decision,1);assert.equal(v.malicious_block_reported,0);assert.equal(v.infection_confirmed,false);assert.equal(v.execution_allowed,false);
 console.log(JSON.stringify({requirement:'CG-197',level:'Actual isolated Linux BIND RPZ',passed:true,source:'loopback named and dig, reserved synthetic .test zone',checks:{allowed_resolution:allowed.rcode,blocked_resolution:blocked.rcode,ordinary_nxdomain:missing.rcode,explicit_rpz_block:v.decisions[0].decision,ordinary_policy_decision:v.decisions[1].decision,allow_policy_log_observed:!!allowLog,synthetic_content_policy:v.decisions[0].reason,infection_confirmed:false,execution_allowed:false},version:spawnSync('named',['-v'],{encoding:'utf8'}).stdout.trim()}));
}finally{
 if(named&&exit===null){named.kill('SIGTERM');for(let i=0;i<20&&exit===null;i++)await sleep(100);if(exit===null)named.kill('SIGKILL');}
 fs.rmSync(tmp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
}
