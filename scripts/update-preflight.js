import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {preflightUpdate} from '../lib/update-channel.js';

const [envelopePath,keyPath,artifactPath,attestationPath,installationPath,...extra]=process.argv.slice(2);
function read(file) {
  const stat=fs.statSync(file);
  if(!stat.isFile()||stat.size>65536)throw Error('invalid_update_input');
  return fs.readFileSync(file,'utf8').replace(/^\uFEFF/,'');
}
async function hashFile(file) {
  if(!fs.statSync(file).isFile())throw Error('invalid_update_input');
  const hash=createHash('sha256');
  for await(const chunk of fs.createReadStream(file))hash.update(chunk);
  return hash.digest('hex');
}
try{
  if(!envelopePath||!keyPath||!artifactPath||!attestationPath||!installationPath||extra.length)throw Error('update_arguments_required');
  const result=preflightUpdate({envelope:JSON.parse(read(envelopePath)),publicKey:read(keyPath),
    artifactDigest:await hashFile(artifactPath),attestationDigest:await hashFile(attestationPath),installation:JSON.parse(read(installationPath))});
  console.log(JSON.stringify(result));
}catch(error){
  const code=error.code??error.message;
  console.error('Update preflight refused:',/^(update_|invalid_update_|unsupported_update_)[a-z0-9_]+$/.test(code)?code:'invalid_input');
  process.exitCode=2;
}
