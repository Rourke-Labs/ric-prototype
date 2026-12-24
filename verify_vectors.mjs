// Independent implementation of the restricted canonical encoder and event hash chain.
// Valid, curated fixture inputs only: JSON.parse does NOT reject duplicate keys.
// Not an independent protocol transition validator and not a general untrusted-message parser.
import fs from 'node:fs';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';

function enc(x) {
  if (x === null) return 'null';
  if (typeof x === 'boolean') return x ? 'true' : 'false';
  if (typeof x === 'number') {
    assert(Number.isSafeInteger(x)); return String(x === 0 ? 0 : x);
  }
  if (typeof x === 'string') {
    assert(x.normalize('NFC') === x);
    for (const c of x) assert(!(c.codePointAt(0)>=0xd800 && c.codePointAt(0)<=0xdfff));
    return JSON.stringify(x);
  }
  if (Array.isArray(x)) return '['+x.map(enc).join(',')+']';
  assert(x && typeof x === 'object');
  const keys=Object.keys(x).sort();
  for (const k of keys) assert(/^[a-z][a-z0-9_]{0,63}$/.test(k));
  return '{'+keys.map(k=>JSON.stringify(k)+':'+enc(x[k])).join(',')+'}';
}
const hash = x => crypto.createHash('sha256').update(enc(x),'utf8').digest('hex');
const dir=process.argv[2];
const expected=process.argv[3];
assert(dir && /^[0-9a-f]{64}$/.test(expected ?? ''));
const vectors=JSON.parse(fs.readFileSync(dir+'/canonical-vectors.json','utf8'));
vectors.forEach((v,i)=>{assert.equal(enc(v.value),v.canonical_utf8);assert.equal(hash(v.value),v.sha256);console.log('Vector', i+1, 'PASS');});
const lines=fs.readFileSync(dir+'/events.jsonl','utf8').trimEnd().split('\n');
let prev='0'.repeat(64);
for (const [i,line] of lines.entries()) {
  const e=JSON.parse(line); assert.equal(enc(e),line);
  const {hash: claimed,...body}=e;
  assert.equal(body.seq,i+1); assert.equal(body.previous,prev);
  assert.equal(hash(body),claimed); prev=claimed;
}
assert.equal(prev,expected);
console.log('Cross-language canonical encoding and chain:',vectors.length,'vectors,',lines.length,'events PASS');
console.log('Note: checks serialized bytes and chain integrity only, not trust, consent, or transition correctness.');
