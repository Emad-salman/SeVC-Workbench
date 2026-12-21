// Run from tests/parity. No directory scans and no dataset, checkpoint or Test reads.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {runBrowserOracle} from './baseline-oracle.mjs';

const root=fileURLToPath(new URL('../../',import.meta.url));
const abs=p=>path.join(root,p);
const sha=data=>createHash('sha256').update(data).digest('hex');
const jsonHash=o=>sha(JSON.stringify(o));
const digest=p=>sha(fs.readFileSync(abs(p)));
const readJSON=p=>JSON.parse(fs.readFileSync(abs(p),'utf8'));
const H='baseline/vuln-slicer-kfu.html', R='baseline/parity_report.json';
const W='artifacts/model/model_weights.json', core='packages/analysis-core/';
const driver='tests/parity/', dest=abs('reports/stage1-core-parity.json');
const tol=1e-5;
const pinned={
  [W]:'8126fd7e86c593c3122aff46b7d73a2a723c753db10ff7614c130a03f665fc9a',
  [core+'normalization.mjs']:'e608e7f162f463dd8f94574a7dc0115669f541f82fea2376a4fe1947cb23edad',
  [core+'scoring.mjs']:'51249e957b8ed722dadc8573b222590da4222823026aa7e1be75d95144d64c4e',
  [core+'slicing.mjs']:'3d8457f30fe4df8f0b3b72a3156f3bd3220f46b87f791b08fcbcb69ef7e309b2',
  [core+'index.mjs']:'5bcf59a7483c2e2a7c8c3b76cb19b37b215d6b187106d6771c5ad0bacf3b3e2a'
};
const files=[H,R,...Object.keys(pinned),driver+'baseline-oracle.mjs',driver+'verify-core.mjs'];
const hashes=()=>Object.fromEntries(files.map(f=>[f,digest(f)]));
const names=['single','rename_a','rename_b','guarded_array','pointer','api_and_call','wildcard',
  'string_and_comment','prototype_names','unknown_numeric','exactly_200','over_200','empty'];
const anchors=[[1,2,'AU','local[2]'],[2,4,'FC','memcpy()'],[3,6,'AU','local[0]'],
  [4,6,'PU','*data'],[5,8,'AU','local[0]'],[6,8,'AE','] + 1']];
const frozenModel={epoch:10,threshold:0.65,maxTokens:200,vocab:689};
const boundary=[false,true,true];
const need=(v,msg)=>assert.ok(v,msg);
const eq=(a,b,msg)=>assert.deepStrictEqual(a,b,msg);
const started=new Date().toISOString();

async function verify(){
  need(!fs.existsSync(dest),'Final report already exists; refusing to overwrite it.');
  const before=hashes();
  for(const [f,h] of Object.entries(pinned)) eq(before[f],h,'Frozen file changed: '+f);
  const ref=readJSON(R), fx=ref.fixture_inputs, weights=readJSON(W);
  eq(ref.status,'INTEGRATION_PARITY_PASS','Earlier fixture report was not a pass');
  eq(before[H],ref.integrated_html_sha256,'Baseline HTML differs from the integration record');
  eq(ref.export_sha256,before[W],'Export does not match the integration record');
  eq([ref.fixtures,ref.ui_programs,ref.ui_slices,ref.epoch,ref.threshold],
     [13,1,6,10,0.65],'Wrong saved fixture set or model');
  eq([weights.th,weights.maxlen,weights.itos.length],[0.65,200,689],'Wrong model constants');
  eq(fx.slices.map(f=>f.name).sort(),[...names].sort(),'Expected exactly the 13 saved slice fixtures');
  need(Array.isArray(fx.program)&&fx.program.length>0&&fx.program.every(l=>typeof l==='string'),'Invalid program');
  need(fx.slices.every(f=>Array.isArray(f.lines)&&f.lines.every(l=>typeof l==='string')),'Invalid slice lines');
  const refs=new Map(ref.scores.map(r=>[r.name,r]));
  eq(ref.scores.length,19,'Expected 19 saved results');
  eq(refs.size,19,'Duplicate saved result names');

  console.log('1/3 Frozen inputs verified. Opening the untouched page in headless Edge/Chrome ...');
  const {data:browser,browser:engine}=await runBrowserOracle(abs(H),fx);
  eq(browser.model,frozenModel,'Wrong frozen browser model');
  eq(browser.boundary,boundary,'Browser threshold boundary');
  eq(browser.slices.map(o=>o.name),fx.slices.map(f=>f.name),'Browser fixture order/names');
  eq(browser.candidates.map(c=>[c.id,c.lineNumber,c.category,c.trigger]),anchors,'Browser UI fixture anchors');
  console.log('2/3 Browser returned 13 slice results and 6 UI candidates. Comparing with Node ...');

  // Only the Node branch imports analysis-core; it never receives browser outputs.
  const {createAnalyzer}=await import(pathToFileURL(abs(core+'index.mjs')).href);
  const {createScorer}=await import(pathToFileURL(abs(core+'scoring.mjs')).href);
  const analyzer=createAnalyzer(weights);
  const flag=createScorer(weights).flagScore;
  eq([flag(0.65-1e-9),flag(0.65),flag(0.65+1e-9)],boundary,'Node threshold boundary');
  const nodeSlices=fx.slices.map(f=>analyzer.analyzeSlice(f.lines));
  const nodeC=analyzer.analyzeSource(fx.program.join('\n')).candidates;
  eq(nodeC.length,browser.candidates.length,'Candidate count');
  const vocab=new Map(weights.itos.map((t,i)=>[t,i]));
  const categoryCounts={AE:0,AU:0,FC:0,PU:0};
  const evidence=[];
  function compare(name,b,n){
    const prior=refs.get(name);
    need(prior,'Missing saved fixture '+name);
    need(Array.isArray(b.tokens)&&b.tokens.every(t=>typeof t==='string'),name+': invalid tokens');
    eq(n.tokens,b.tokens,name+': full normalized tokens');
    eq(n.ids,b.ids,name+': visible token IDs');
    eq(b.ids,b.tokens.slice(0,200).map(t=>vocab.get(t)??1),name+': prefix/vocabulary policy');
    eq([b.tokens.length,b.ids.length,b.ids.filter(i=>i===1).length],
       [prior.tokens,prior.visible_ids,prior.unk_count],name+': saved lengths/UNK count');
    eq(typeof b.flag,'boolean',name+': verdict type');
    eq(n.flag,b.flag,name+': verdict');
    eq(b.flag,prior.flag,name+': saved verdict');
    const err=Math.abs(b.score-n.score);
    for(const [label,score] of [['browser',b.score],['Node',n.score]]){
      need(Number.isFinite(score)&&score>=0&&score<=1,name+': '+label+' invalid score');
      eq(score>=0.65,b.flag,name+': '+label+' threshold verdict');
      for(const key of ['javascript_score','python_score'])
        need(Math.abs(score-prior[key])<=tol,name+': '+label+' differs from saved '+key);
    }
    need(err<=tol,name+': browser/Node score difference '+err);
    const row={name,tokens:b.tokens.length,visible_ids:b.ids.length,
      tokens_sha256:jsonHash(b.tokens),ids_sha256:jsonHash(b.ids),
      browser_score:b.score,node_score:n.score,abs_score_difference:err,flag:b.flag};
    evidence.push(row); return row;
  }
  fx.slices.forEach((f,i)=>compare(f.name,browser.slices[i],nodeSlices[i]));
  for(const [j,b] of browser.candidates.entries()){
    const n=nodeC[j];
    for(const f of ['id','category','trigger','lineIndex','lineNumber'])
      eq(n[f],b[f],'Candidate '+(j+1)+': '+f);
    eq(n.slice,b.slice,'Candidate '+(j+1)+': ordered slice lines, raw/clean text or roles');
    eq(b.lineNumber,b.lineIndex+1,'Origin line numbering');
    eq(b.slice.filter(l=>l.role==='origin').map(l=>l.lineIndex),[b.lineIndex],'Origin role');
    for(const l of b.slice) {
      eq(l.lineNumber,l.lineIndex+1,'Slice line numbering');
      eq(l.raw,fx.program[l.lineIndex],'Original display text');
    }
    categoryCounts[b.category]++;
    const row=compare('ui_'+b.id+'_'+b.category,b,n);
    Object.assign(row,{id:b.id,category:b.category,trigger:b.trigger,line:b.lineNumber,
      slice:b.slice.map(l=>({line:l.lineNumber,role:l.role})),slice_sha256:jsonHash(b.slice)});
  }
  eq(categoryCounts,{AE:1,AU:3,FC:1,PU:1},'Four-category fixture coverage');
  eq(evidence.length,19,'Incomplete comparison');
  const bCases=new Map(browser.slices.map(r=>[r.name,r]));
  eq(bCases.get('exactly_200').tokens.length,200,'200-token control');
  need(bCases.get('over_200').tokens.length>200,'Missing over-limit control');
  eq(bCases.get('over_200').ids,bCases.get('exactly_200').ids,'200-token prefix control');
  eq([bCases.get('empty').ids,bCases.get('empty').score,bCases.get('empty').flag],[[],0,false],'Empty control');
  const after=hashes();
  eq(after,before,'Inputs, modules, or verification scripts changed during the gate');

  const worst=Math.max(...evidence.map(r=>r.abs_score_difference));
  const report={status:'STAGE1_CORE_PARITY_PASS',scope:'Frozen non-Test fixtures only; no Test dataset read.',
    started_utc:started,finished_utc:new Date().toISOString(),node:process.version,os:process.platform,
    arch:process.arch,browser:engine,model:frozenModel,slice_fixtures:13,ui_programs:1,ui_candidates:6,
    category_counts:categoryCounts,score_abs_tolerance:tol,max_abs_browser_node_score_difference:worst,
    exact_checks:['candidate count/order/id/category/trigger/line','slice line order, roles, raw and clean text',
      'full normalized token arrays','model-visible token ID arrays','boolean verdicts'],
    decision_boundary_below_equal_above:boundary,baseline_html_sha256_before:before[H],
    baseline_html_sha256_after:after[H],all_input_hashes_unchanged:true,input_sha256:before,
    fixture_inputs_sha256:jsonHash(fx),test_dataset_opened:false,comparisons:evidence};
  // The complete JSON is staged before publishing. Never replace an existing report.
  fs.mkdirSync(path.dirname(dest),{recursive:true});
  const tmp=dest+'.'+randomUUID()+'.tmp';
  fs.writeFileSync(tmp,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  try { fs.linkSync(tmp,dest); } finally { fs.unlinkSync(tmp); }
  console.log('3/3 STAGE1_CORE_PARITY_PASS | 13 slice fixtures | 6 UI candidates | all 4 categories');
  console.log('Browser:',engine.product,'| Max absolute browser/Node score difference:',worst);
  console.log('Frozen HTML unchanged | Test not opened');
  console.log('Report:',dest);
}
verify().catch(e=>{console.error('PARITY GATE STOPPED:',e.stack||e); process.exitCode=1;});
