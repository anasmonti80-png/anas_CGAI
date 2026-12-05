import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('Windows agent dates remain Gregorian UTC under Arabic and Thai calendars (CG-010/CG-181)',{skip:process.platform!=='win32'?'requires actual Windows PowerShell 7':false},()=>{
  const helper=fileURLToPath(new URL('./helpers/agent-date-check.ps1',import.meta.url));
  const agent=fileURLToPath(new URL('../scripts/agent/CyberGuard-Agent.ps1',import.meta.url));
  const result=spawnSync('pwsh.exe',['-NoProfile','-NonInteractive','-File',helper,'-AgentPath',agent],{encoding:'utf8',windowsHide:true,timeout:20000});
  assert.equal(result.status,0,result.stderr);
  const rows=JSON.parse(result.stdout.replace(/^\uFEFF/,''));
  assert.deepEqual(rows.map(row=>row.culture),['en-US','ar-SA','th-TH']);
  for(const row of rows) {
    assert.equal(row.timestamp,'2026-12-05T12:34:56.789Z',row.culture);
    assert.equal(row.missing,null);
  }
});

test('all PowerShell collector date formats preserve Gregorian years across supported locales',{skip:process.platform!=='win32'?'requires actual Windows PowerShell 7':false},()=>{
  const helper=fileURLToPath(new URL('./helpers/agent-date-check.ps1',import.meta.url));
  const agent=fileURLToPath(new URL('../scripts/agent/CyberGuard-Agent.ps1',import.meta.url));
  const result=spawnSync('pwsh.exe',['-NoProfile','-NonInteractive','-File',helper,'-AgentPath',agent,'-AllDateFormats'],{encoding:'utf8',windowsHide:true,timeout:20000});
  assert.equal(result.status,0,result.stderr);
  const rows=JSON.parse(result.stdout.replace(/^\uFEFF/,''));
  assert.ok(new Set(rows.map(row=>row.file)).size>=10,'exercise the actual date formats across the collector suite');
  for(const row of rows) assert.ok(row.value.startsWith('2026'),`${row.file}:${row.line} ${row.culture}: ${row.value}`);
});
