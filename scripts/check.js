import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import * as vm from 'node:vm';
import {ROOT} from './requirements.js';
const vmFlag='--experimental-vm-modules';
if (!vm.SourceTextModule && !process.execArgv.includes(vmFlag)) {
  const run=spawnSync(process.execPath,[vmFlag,'--disable-warning=ExperimentalWarning',fileURLToPath(import.meta.url)],{
    cwd:ROOT,stdio:'inherit',windowsHide:true
  });
  process.exit(run.status??1);
}
if (!vm.SourceTextModule) throw Error('Node module parser unavailable.');
function files(dir){return fs.readdirSync(path.join(ROOT,dir),{withFileTypes:true}).flatMap(e=>e.isDirectory()?files(path.join(dir,e.name)):[path.join(dir,e.name)]);}
const js=['server.js',...['lib','scripts','public','tests'].flatMap(files).filter(p=>p.endsWith('.js'))];
// All paths belong to this ES-module package. Compiling a module here never links or runs it.
for (const file of js) {
  try {
    new vm.SourceTextModule(fs.readFileSync(path.join(ROOT,file),'utf8'),{identifier:file});
  } catch (error) {
    const diagnostic=spawnSync(process.execPath,['--check',file],{cwd:ROOT,stdio:'inherit',windowsHide:true});
    if (diagnostic.status===0||diagnostic.status===null) console.error(file,error.message);
    process.exit(diagnostic.status||1);
  }
}
console.log(`Syntax checks passed: ${js.length} JavaScript files`);
