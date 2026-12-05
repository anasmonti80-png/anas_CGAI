import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {Store} from '../lib/store.js';
import {digest} from '../lib/common.js';

// Immutable historical fixture: schema definitions from the published c6dbbe1 source.
// Do not regenerate this fixture from the implementation being tested.
const history=JSON.parse(fs.readFileSync(new URL('fixtures/migrations/schema-history.json',import.meta.url),'utf8'));
const at='2026-11-10T00:00:00.000Z';
const audit={at,actor:'synthetic-viewer',action:'fixture.created',target:'synthetic-source',details:'{}',previous_hash:'0'.repeat(64)};
function historical(file,version) {
  const db=new DatabaseSync(file);
  try {
    // Fast construction of disposable fixtures only; Store restores FULL durability when opened.
    db.exec('PRAGMA foreign_keys=ON; PRAGMA synchronous=OFF; BEGIN; CREATE TABLE migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)');
    for(let i=0;i<version;i++) {
      db.exec(history.migrations[i]);
      db.prepare('INSERT INTO migrations VALUES (?,?)').run(i+1,at);
    }
    db.prepare('INSERT INTO users(id,username,password_hash,role,created_at) VALUES (?,?,?,?,?)').run('synthetic-viewer','synthetic-viewer','not-a-real-password-hash','viewer',at);
    db.prepare('INSERT INTO sources(id,name,kind,token_hash,created_at,stale_seconds) VALUES (?,?,?,?,?,?)').run('synthetic-source','Synthetic migration fixture','manual',null,at,60);
    db.prepare('INSERT INTO audit(at,actor,action,target,details,previous_hash,hash) VALUES (?,?,?,?,?,?,?)').run(...Object.values(audit),digest(audit));
    db.exec('COMMIT');
  } finally {db.close();}
}
function temporary(t) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'cg-migration-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  return dir;
}
const schema=db=>db.prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").all();

test('every schema migration upgrades an older database without data loss',t=>{
  const dir=temporary(t), current=new Store(':memory:');
  try {
    const latest=current.get('SELECT MAX(version) version FROM migrations').version;
    assert.ok(latest>=history.migrations.length);
    for(let version=1;version<=history.migrations.length;version++) {
      const file=path.join(dir,`version-${version}.sqlite`);
      historical(file,version);
      const store=new Store(file);
      try {
        assert.equal(store.get('SELECT MAX(version) version FROM migrations').version,latest,`version ${version}`);
        assert.deepEqual(store.get('SELECT username,password_hash,role FROM users WHERE id=?','synthetic-viewer'),Object.assign(Object.create(null),{username:'synthetic-viewer',password_hash:'not-a-real-password-hash',role:'viewer'}));
        assert.equal(store.get('SELECT name FROM sources WHERE id=?','synthetic-source').name,'Synthetic migration fixture');
        assert.equal(store.verifyAudit().valid,true);
        assert.equal(store.verifyAudit().checked,1);
        assert.deepEqual(store.all('PRAGMA foreign_key_check'),[]);
        assert.equal(Object.values(store.get('PRAGMA integrity_check'))[0],'ok');
        assert.deepEqual(schema(store.db),schema(current.db),`complete final schema from version ${version}`);
        store.migrate();
        assert.equal(store.verifyAudit().checked,1,'reapplying migrations must not duplicate or remove records');
      } finally {store.close();}
      if(version<latest) {
        const backup=new DatabaseSync(`${file}.pre-migration-${version}`,{readOnly:true});
        try {
          assert.equal(backup.prepare('SELECT MAX(version) version FROM migrations').get().version,version);
          assert.equal(backup.prepare('SELECT role FROM users').get().role,'viewer');
          assert.equal(backup.prepare('SELECT COUNT(*) n FROM audit').get().n,1);
        } finally {backup.close();}
      }
    }
  } finally {current.close();}
});

test('a missing migration ledger entry is rejected instead of assuming MAX(version) proves all migrations ran',t=>{
  const file=path.join(temporary(t),'gap.sqlite'),store=new Store(file);
  store.run('DELETE FROM migrations WHERE version=1');store.close();
  let opened;
  try {assert.throws(()=>{opened=new Store(file);},/database_migration_history_invalid/);}
  finally {opened?.close();}
});

test('failed startup closes the database so an operator can replace or recover its file',t=>{
  const dir=temporary(t),file=path.join(dir,'future.sqlite'),store=new Store(file);
  const version=store.get('SELECT MAX(version) version FROM migrations').version;
  store.run('INSERT INTO migrations VALUES (?,?)',version+1,at);store.close();
  // Run in a child so even the pre-fix leaked handle cannot outlive the regression test.
  const code=`import fs from 'node:fs'; import assert from 'node:assert/strict';
    const {Store}=await import(process.argv[2]);
    assert.throws(()=>new Store(process.argv[1]),/database_schema_newer_than_application/);
    fs.unlinkSync(process.argv[1]);`;
  const result=spawnSync(process.execPath,['--input-type=module','-e',code,file,new URL('../lib/store.js',import.meta.url).href],{encoding:'utf8',windowsHide:true});
  assert.equal(result.status,0,result.stderr);
  assert.equal(fs.existsSync(file),false);
});

test('failed DDL is rolled back and leaves the historical backup available for recovery',t=>{
  const file=path.join(temporary(t),'failed.sqlite');historical(file,1);
  const db=new DatabaseSync(file);
  // Simulate an interrupted/manual incompatible change, not a production database.
  db.exec('CREATE TABLE jit_grants(unexpected TEXT)');db.close();
  const code=`import assert from 'node:assert/strict'; const {Store}=await import(process.argv[2]);
    assert.throws(()=>new Store(process.argv[1]),/already exists/);`;
  const result=spawnSync(process.execPath,['--input-type=module','-e',code,file,new URL('../lib/store.js',import.meta.url).href],{encoding:'utf8',windowsHide:true});
  assert.equal(result.status,0,result.stderr);
  const failed=new DatabaseSync(file,{readOnly:true});
  try {
    assert.equal(failed.prepare('SELECT MAX(version) version FROM migrations').get().version,1);
    assert.equal(failed.prepare('SELECT role FROM users').get().role,'viewer');
    assert.equal(failed.prepare('SELECT COUNT(*) n FROM audit').get().n,1);
  } finally {failed.close();}
  assert.ok(fs.existsSync(`${file}.pre-migration-1`));
});
