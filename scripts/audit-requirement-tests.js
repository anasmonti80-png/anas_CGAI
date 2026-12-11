// Compare traceability references to the latest exact-source verification, without changing acceptance.
import fs from 'node:fs';
import path from 'node:path';
import {ROOT} from './requirements.js';
import {sourceFingerprint} from './source-fingerprint.js';

const [first,last,destination,...extra]=process.argv.slice(2);
const start=Number(first),end=Number(last);
if (!Number.isInteger(start)||!Number.isInteger(end)||start<1||end>1440||start>end||!destination||extra.length)
  throw Error('Usage: node scripts/audit-requirement-tests.js <start> <end> <new-output.json>');

const read=relative=>fs.readFileSync(path.join(ROOT,relative),'utf8');
const verification=JSON.parse(read('artifacts/verification.json'));
if (!verification.passed||verification.source?.sha256!==sourceFingerprint().sha256) throw Error('Run node scripts/verify.js first.');
const tap=read('artifacts/tests.tap');
const passing=new Set(),skipped=new Set();
for (const [,description] of tap.matchAll(/^ok \d+ - (.+)$/gm)) {
  const [title,skip]=description.trim().split(/ # SKIP(?: |$)/,2);
  if(skip===undefined)passing.add(title);else skipped.add(title);
}
const ledger=read('docs/engineering/TRACEABILITY.jsonl').trim().split(/\r?\n/).map(JSON.parse).slice(start-1,end);
const cache=new Map();
function auditReference(reference) {
  const [,file,title]=/^(tests\/[\w.-]+\.test\.js)(?:: (.*))?$/.exec(reference)??[];
  if(!file)return {reference,status:'separate-evidence'};
  if(!fs.existsSync(path.join(ROOT,file)))return {reference,status:'missing-file'};
  if(!cache.has(file))cache.set(file,read(file));
  const source=cache.get(file);
  if(title) {
    let status='unmatched';
    if(source.includes(title)){
      if(passing.has(title))status='named-pass';
      else if(skipped.has(title))status='current-platform-skip';
    }
    return {reference,status};
  }
  const names=[...source.matchAll(/\btest\(\s*(['"`])([^\r\n]+?)\1\s*[,)]/g)].map(m=>m[2]);
  const matched_tests=names.filter(name=>passing.has(name)).length;
  return {reference,status:matched_tests?'file-has-pass':'unmatched',matched_tests};
}
const rows=ledger.map(r=>({id:r.id,acceptance:r.status,refs:(r.test_id??[]).map(auditReference)}));
const refs=rows.flatMap(r=>r.refs);
function tally(values){
  const counts={};
  for(const value of values)counts[value]=(counts[value]??0)+1;
  return counts;
}
const summary={requirements:rows.length,statuses:tally(rows.map(r=>r.acceptance)),references:tally(refs.map(r=>r.status)),
  with_local_pass:rows.filter(r=>r.refs.some(ref=>['named-pass','file-has-pass'].includes(ref.status))).length};
const range=`CG-${String(start).padStart(3,'0')}..CG-${String(end).padStart(3,'0')}`;
fs.writeFileSync(destination,JSON.stringify({range,verification,summary,rows,
  limits:'Named tests matched both TAP and cited source. A file-level match means at least one test in the cited file passed. External acceptance and separate evidence were not inferred from local tests.'},null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(summary));
