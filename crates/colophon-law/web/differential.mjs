// Differential test: the Rust checker (as WebAssembly) against the independent JavaScript checker
// in galley docs/constitution/tools/checker.mjs, on random worlds, plus law-file edge cases.
// node differential.mjs <colophon_law.wasm>   (with checker.mjs copied beside this file)
// 6 Dec 2026, galley d65ad1e: 80,000 random answers, 0 differences; number forms and repeated keys differ (raised with the model).
import fs from 'fs';
import * as C from './checker.mjs';
const {instance} = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), {});
const x = instance.exports;
function call(req){ const b=new TextEncoder().encode(JSON.stringify(req)); const p=x.law_alloc(b.length); new Uint8Array(x.memory.buffer,p,b.length).set(b); const o=x.law_call(p,b.length); return JSON.parse(new TextDecoder().decode(new Uint8Array(x.memory.buffer,o,x.law_result_len()))); }
let seed = 12345; const rnd = n => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
const pick = a => a[rnd(a.length)];
const ACC = ['a','b','c','d','e'], KEYS=['k1','k2','k3','k4'], LV=['use','sensitive','amend'], ACTS=['x','y','z'];
function v(d){ const r=rnd(d>2?4:9);
  if(r<2) return {key:pick(KEYS)}; if(r<4) return {account:pick(ACC),level:pick(LV)};
  if(r==4) return {both:[v(d+1),v(d+1)]}; if(r==5) return {either:[v(d+1),v(d+1)]};
  if(r==6){ const n=rnd(4); return {atLeast:rnd(n+2), of:Array.from({length:n},()=>v(d+1))}; }
  return pick(['anyone','nobody',{key:pick(KEYS)}]); }
function law(){ const levels={}; for(const a of ACTS) if(rnd(2)) levels[a]=pick(LV);
  const grants=Array.from({length:rnd(3)},(_,i)=>({id:'g'+i,holder:v(1),acts:ACTS.filter(()=>rnd(2)),passOn:!!rnd(2),reach:pick(['use','sensitive','amend']),...(rnd(3)?{}:{expires:rnd(10)})}));
  return {use:v(0),sensitive:v(0),amend:v(0),defaultLevel:pick(LV),levels,grants,veto:v(0)}; }
let n=0, diff=0;
for(let i=0;i<4000;i++){
  const raw={}; for(const a of ACC) if(rnd(5)) raw[a]=law();
  const W=C.parseWorld(raw);
  for(let j=0;j<10;j++){
    const keys=KEYS.filter(()=>rnd(2)), t=pick([...ACC,'zz']), act=pick(ACTS);
    const js=C.permits(W,keys,t,act); const rs=call({op:'permit',now:0,world:raw,keys,target:t,act});
    n++; if(js!==rs.permit){ diff++; if(diff<4) console.log('DIFF', JSON.stringify({raw,keys,t,act,js,rs})); }
    const ja=C.mayPropose(W,keys,t); const ra=call({op:'amend',world:raw,keys,target:t,law:raw[t]||law()}).ok;
    n++; if(ja!==!!ra){ diff++; if(diff<4) console.log('DIFFA', JSON.stringify({raw,keys,t,ja,ra})); }
  }
}
// parser edge cases
const texts=['{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","revision":1.0}',
 '{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","revision":18446744073709551616}',
 '{"use":{"key":"a"},"use":{"key":"b"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use"}',
 '{"use":{"atLeast":1.0,"of":[{"key":"a"}]},"sensitive":"anyone","amend":"anyone","defaultLevel":"use"}',
 '{"use":{"key":""},"sensitive":"anyone","amend":"anyone","defaultLevel":"use"}',
 '{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","grants":[{"id":"g","holder":"anyone","acts":["x","x"]}]}',
 '{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","levels":{"__proto__":"amend"}}',
 '{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","grants":null}',
 '{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","veto":null}',
 '{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","revision":-0}',
 '{"use":{"key":"a"},"sensitive":"anyone","amend":"anyone","defaultLevel":"use","revision":1e2}'];
for(const t of texts){ let js; try{C.readLaw(t); js=true}catch{js=false}; const rs=call({op:'readLaw',text:t}).ok; if(js!==rs) console.log('PARSE DIFF js='+js+' rust='+rs+' '+t); }
console.log('compared', n, 'answers; differences', diff);
