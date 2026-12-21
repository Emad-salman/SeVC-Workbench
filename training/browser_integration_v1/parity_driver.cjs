// Node runs the script from the staged HTML. The small DOM stub supports startup
// and tab clicks; it is not a visual rendering test. C snippets are text only.
'use strict';
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const html = fs.readFileSync(process.argv[2], 'utf8');
const fixtures = JSON.parse(fs.readFileSync(0, 'utf8'));
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
assert.equal(scripts.length, 1);
function el(dataset={}){return {dataset,value:'',innerHTML:'',setAttribute(){}};}
const ids = new Map(['src','v','verdict','go','s1','s2','up'].map(x=>['#'+x,el()]));
const tabs = ['sl','ag','mc','md'].map(t=>el({t}));
const document = {
 querySelector:s=>{assert.ok(ids.has(s),s);return ids.get(s);},
 querySelectorAll:s=>s==='[data-t]'?tabs:[],
};
const ctx=vm.createContext({document,atob,fixtures},
 {codeGeneration:{strings:false,wasm:false}});
const script=new vm.Script(scripts[0][1],{filename:'integrated-demo.js'});
script.runInContext(ctx,{timeout:60000});
tabs.find(x=>x.dataset.t==='md').onclick();
const panel=ids.get('#v').innerHTML;
for(const s of ['94.85%','86.33%','87.46%','86.89%','0.650','88.04%',
 '[[9781, 340], [308, 2148]]','case- and relatedness-grouped','representative category']){
 assert.ok(panel.includes(s),'Model panel missing: '+s);
}
const result=vm.runInContext(`(()=>{
 const cases=fixtures.slices.map(f=>{
   const tokens=normalizeLines(f.lines), ids=encodeTokens(tokens), score=scoreTokens(tokens);
   return {name:f.name,lines:f.lines,tokens,ids,score,flag:flagScore(score)};
 });
 const source=fixtures.program.join('\\n');
 document.querySelector('#src').value=source;
 document.querySelector('#go').onclick();
 const candidates=A.cands.map(c=>({
   name:'ui_'+c.id+'_'+c.cat,lines:c.sl.map(([i])=>A.clean[i]),tokens:c.norm,
   ids:encodeTokens(c.norm),score:c.score,flag:c.flag,category:c.cat
 }));
 return {cases,candidates,boundary:[flagScore(0.65-1e-9),flagScore(0.65),flagScore(0.65+1e-9)],
   threshold:MODEL.th,api_list:API_LIST};
})()`,ctx,{timeout:60000});
process.stdout.write(JSON.stringify(result));
