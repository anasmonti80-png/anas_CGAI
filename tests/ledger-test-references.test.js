import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

// Every acceptance and reviewed-subset entry that names a test as "tests/<file>: <title>" must point at a test that
// exists: the exact title, an abbreviation that begins an existing title, or an existing title followed by a note. So a renamed or merged test cannot leave an accepted requirement citing nothing.
const root = path.resolve(import.meta.dirname, '..');
const titles = file => { const src = fs.readFileSync(path.join(root, file), 'utf8'); return new Set([...src.matchAll(/\btest\((['"`])((?:\\.|(?!\1)[^\\])*)\1/g)].map(m => m[2].replace(/\\(.)/g, '$1'))); };

test('every ledger test reference names an existing test', () => {
  const cache = new Map(), broken = [];
  for (const ledger of ['docs/engineering/ACCEPTANCE_001_600.json', 'docs/engineering/REVIEWED_SUBSETS.json']) {
    const data = JSON.parse(fs.readFileSync(path.join(root, ledger), 'utf8')), entries = data.entries || data;
    for (const [id, entry] of Object.entries(entries)) for (const ref of entry.tests || []) {
      const m = /^(tests\/[\w./-]+\.test\.js): (.+)$/.exec(ref); if (!m) continue;
      if (!fs.existsSync(path.join(root, m[1]))) { broken.push(`${id} missing file ${m[1]}`); continue; }
      if (!cache.has(m[1])) cache.set(m[1], titles(m[1]));
      const known = [...cache.get(m[1])], ref2 = m[2].replace(/…$|\.\.\.$/, '');
      if (!known.some(t => t === ref2 || t.startsWith(ref2) || ref2.startsWith(t + ' ') || ref2.startsWith(t + ':') || ref2.startsWith(t + ';'))) broken.push(`${id} ${ref}`);
    }
  }
  assert.deepEqual(broken, []);
});
