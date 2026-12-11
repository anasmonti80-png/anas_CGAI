import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {verifyBackupDigest} from '../lib/backup-integrity.js';

const [artifact,envelopePath,keyPath,...extra]=process.argv.slice(2);
function read(file) {
  const stat=fs.statSync(file);
  if(!stat.isFile()||stat.size>65536)throw Error('invalid_metadata');
  return fs.readFileSync(file,'utf8').replace(/^\uFEFF/,'');
}
try {
  if(!artifact||!envelopePath||!keyPath||extra.length||!fs.statSync(artifact).isFile())throw Error('invalid_input');
  const {manifest,signature}=JSON.parse(read(envelopePath)),publicKey=read(keyPath),hash=createHash('sha256');
  for await(const chunk of fs.createReadStream(artifact))hash.update(chunk);
  const result=verifyBackupDigest({manifest,signature,publicKey,observedDigest:hash.digest('hex')});
  console.log(JSON.stringify(result));
  process.exitCode=result.checksum_matches&&result.signature_verified?0:3;
}catch {
  console.error('Backup proof refused: invalid input');
  process.exitCode=2;
}
