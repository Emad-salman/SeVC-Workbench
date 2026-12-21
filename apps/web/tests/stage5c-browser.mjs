import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';

const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
async function until(fn,label,ms=18000) {
  const start=Date.now();
  do {const v=await fn();if(v)return v;await sleep(80);} while(Date.now()-start<ms);
  throw Error(label);
}
export async function browserGate(root) {
  const programs=[process.env['ProgramFiles(x86)'],process.env.ProgramFiles,
    'C:\\Program Files (x86)','C:\\Program Files',process.env.LOCALAPPDATA].filter(Boolean);
  let exe;
  for(const base of programs) for(const rel of ['Microsoft/Edge/Application/msedge.exe','Google/Chrome/Application/chrome.exe']){
    const p=path.join(base,rel);if(!exe && await fs.stat(p).then(s=>s.isFile(),()=>false))exe=p;
  }
  if(!exe)throw Error('Edge or Chrome executable not found.');
  const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'sevc-5b-')), profile=path.join(tmp,'profile');
  let child,ws;
  try {
    const receipt=JSON.parse(await fs.readFile(path.join(root,'reports/stage4-host-parity.json'),'utf8'));
    const safeEnv={};
    for(const k of ['SystemRoot','WINDIR','SystemDrive','ComSpec','Path','PATHEXT','TEMP','TMP','LOCALAPPDATA','USERPROFILE'])
      if(process.env[k])safeEnv[k]=process.env[k];
    child=spawn(exe,['--headless=new','--disable-gpu','--no-first-run','--disable-extensions','--disable-background-networking',
      '--remote-debugging-address=127.0.0.1','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'],
      {stdio:'ignore',windowsHide:true,env:safeEnv});
    let launchFailed=false;child.on('error',()=>{launchFailed=true;});
    const port=await until(async()=>{
      if(launchFailed||child.exitCode!==null)throw Error('Headless browser failed to start.');
      return fs.readFile(path.join(profile,'DevToolsActivePort'),'utf8').then(s=>Number(s.split('\n')[0]),()=>0);
    },'Browser debugging port not ready.');
    const target=await until(async()=>{const r=await fetch(`http://127.0.0.1:${port}/json/list`);return (await r.json()).find(x=>x.type==='page');},'Browser tab missing.');
    ws=new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((yes,no)=>{ws.onopen=yes;ws.onerror=no;});
    const pending=new Map(),posted=[],done=new Set();let seq=0;
    ws.onmessage=({data})=>{
      const m=JSON.parse(String(data));
      if(m.id){const w=pending.get(m.id);if(w){pending.delete(m.id);clearTimeout(w.t);m.error?w.no(Error('Browser command failed: '+w.method)):w.yes(m.result);}}
      if(m.method==='Network.requestWillBeSent'&&m.params.request.url==='http://127.0.0.1:8766/api/github/analyze'&&m.params.request.method==='POST')
        posted.push({id:m.params.requestId,body:m.params.request.postData});
      if(m.method==='Network.loadingFinished')done.add(m.params.requestId);
    };
    const cmd=(method,params={})=>new Promise((yes,no)=>{
      const id=++seq,t=setTimeout(()=>{pending.delete(id);no(Error('Browser command timed out: '+method));},12000);
      pending.set(id,{yes,no,t,method});ws.send(JSON.stringify({id,method,params}));
    });
    const js=async expression=>{const r=await cmd('Runtime.evaluate',{expression,returnByValue:true});if(r.exceptionDetails)throw Error('Browser UI inspection failed.');return r.result.value;};
    const click=selector=>js(`document.querySelector(${JSON.stringify(selector)}).click()`);
    await cmd('Network.enable',{maxPostDataSize:262144});await cmd('Page.enable');
    await cmd('Page.navigate',{url:'http://127.0.0.1:8766/#/analyze'});
    await until(()=>js(`!!document.querySelector('#github-mode')`),'Analyze page did not mount.');
    await click('#github-mode');
    await until(()=>js(`document.querySelector('#gh-status')?.textContent==='ready'`),'GitHub status not ready.');
    const select=(id,val)=>js(`(()=>{const e=document.querySelector(${JSON.stringify(id)});
      e.value=${JSON.stringify(val)};e.dispatchEvent(new Event('change',{bubbles:true}));})()`);
    const waitUI=async(expr,label)=>until(async()=>{
      const error=await js(`document.querySelector('#gh-error')?.textContent||''`);
      if(error)throw Error(label+': '+error.slice(0,180));
      return js(expr);
    },label,48000);
    const observed=[];
    async function open(value){
      await select('#gh-revision',value);await click('#gh-open');
      return until(()=>js(`document.querySelector('#gh-error')?.textContent ||
        (document.querySelector('button[data-dir="fixtures"]') && document.querySelector('#gh-pin')?.textContent)`),
        'Revision did not open.',48000);
    }
    async function exercise(sha){
      const ref=receipt.revisions.find(r=>r.provenance.commitSha===sha);
      assert.ok(ref,'Commit missing from the frozen 4E receipt.');
      await click('button[data-dir="fixtures"]');
      await waitUI(`!!document.querySelector('#gh-file option[value="fixtures/array_sum.c"]')`,'Directory listing failed');
      await select('#gh-file','fixtures/array_sum.c');
      await waitUI(`!document.querySelector('#gh-analyze').disabled`,'File was not selectable');
      const i=posted.length;await click('#gh-analyze');
      await until(()=>posted.length>i&&done.has(posted[i].id),'GitHub analysis POST did not finish.',48000);
      const p=posted[i],q=JSON.parse(p.body??(await cmd('Network.getRequestPostData',{requestId:p.id})).postData);
      assert.deepEqual(Object.keys(q).sort(),['path','snapshotId']);assert.ok(q.snapshotId);
      assert.equal(q.path,'fixtures/array_sum.c');
      const b=await cmd('Network.getResponseBody',{requestId:p.id});
      const actual=JSON.parse(b.base64Encoded?Buffer.from(b.body,'base64').toString():b.body);
      await waitUI(`document.querySelector('[data-prov="commitSha"]')?.textContent===${JSON.stringify(sha)}`,'Verified slice did not render');
      assert.deepEqual(actual.provenance,ref.provenance);
      assert.equal(digest(actual.analysis),ref.complete_analysis_sha256);
      for(const [key,value] of Object.entries(actual.provenance)){
        assert.equal(await js(`document.querySelector('[data-prov="${key}"]').textContent`),String(value));
      }
      const rendered=await js(`[...document.querySelectorAll('.review .analysis-trace .gh-event')].map(e=>
        [e.dataset.id,e.dataset.server,e.dataset.tool,e.dataset.outcome,Number(e.dataset.ms)])`);
      assert.deepEqual(rendered,actual.trace.map(e=>[e.requestId,e.server,e.tool,e.outcome,e.elapsedMs]));
      assert.deepEqual(actual.trace.map(e=>e.server+'/'+e.tool),['github/get_file_contents','sevc-analysis/analyze_source']);
      const cs=actual.analysis.candidates;
      assert.deepEqual(await js(`[...document.querySelectorAll('[data-finding]')].map(e=>e.dataset.finding)`),cs.map(c=>String(c.id)));
      for(let n=0;n<cs.length;n++){
        const c=cs[n];await js(`document.querySelectorAll('[data-finding]')[${n}].click()`);
        await until(()=>js(`document.querySelectorAll('[data-finding]')[${n}].getAttribute('aria-pressed')==='true'`),'Selection failed.');
        assert.deepEqual(await js(`['score','verdict','tokens','ids'].map(k=>document.querySelector('[data-'+k+']').textContent)`),
          [String(c.score),c.flag?'Flagged for review':'Below threshold',c.tokens.join(' '),c.ids.join(' ')]);
        const lines=await js(`[...document.querySelectorAll('[data-gh-line]')].map(e=>[Number(e.dataset.ghLine),e.dataset.role,e.querySelector('code').textContent])`);
        const raw=c.slice.map(s=>Array.isArray(s)?{line:s[0],role:s[1],text:s[2]}:s);
        const origin=raw.find(s=>s.role==='origin');
        const offset=origin?.line===c.lineNumber?0:origin?.line===c.lineNumber-1?1:undefined;
        assert.deepEqual(lines,raw.map(s=>[
          s.lineNumber??(Number.isInteger(s.lineIndex)?s.lineIndex+1:
          Number.isInteger(s.line)&&offset!==undefined?s.line+offset:s.index+1),
          s.role,s.text??s.raw??s.code]));
      }
      assert.equal(posted.length,i+1);
      observed.push({commit:sha,findings:cs.length,events:actual.trace.length});
      console.log(`GITHUB_UI_REVISION_PASS | ${sha.slice(0,12)} | ${cs.length} findings | slice, provenance and two real MCP events matched`);
    }
    const current=await open('main');
    let mainState='enrolled';
    if(/^[0-9a-f]{40}$/.test(current))await exercise(current);
    else if(current.startsWith('REVISION_NOT_ENROLLED:'))mainState='unenrolled; handled explicitly';
    else throw Error('Current main could not be resolved: '+String(current).slice(0,160));
    for(const r of receipt.revisions){
      const sha=r.provenance.commitSha;
      if(observed.some(x=>x.commit===sha))continue;
      assert.equal(await open(sha),sha);await exercise(sha);
    }
    assert.equal(new Set(observed.map(r=>r.commit)).size,2);assert.equal(posted.length,2);
    await js(`[...document.querySelectorAll('.review button')].find(b=>b.textContent==='Paste code').click()`);
    await until(()=>js(`!!document.querySelector('#paste-source')`),'Could not return to paste mode.');
    await click('#file-mode');await until(()=>js(`!!document.querySelector('#local-source')`),'Could not return to file mode.');
    await fs.writeFile(path.join(root,'reports/stage5c-ui.json'),JSON.stringify({
      status:'PASS',main:mainState,revisions:observed,githubAnalysisPosts:posted.length,
      checkedUtc:new Date().toISOString()
    },null,2)+'\n');
    console.log('STAGE5C_BROWSER_PASS | A and B | 2 selections, 2 analysis POSTs | main: '+mainState);
  } finally {
    if(ws?.readyState===1){try{ws.send(JSON.stringify({id:999999,method:'Browser.close'}));}catch{}}
    if(child?.pid && child.exitCode===null) {
      for(let i=0;i<25 && child.exitCode===null;i++)await sleep(100);
      if(child.exitCode===null)child.kill();
    }
    try{ws?.close();}catch{}
    await fs.rm(tmp,{recursive:true,force:true,maxRetries:5,retryDelay:150}).catch(()=>{});
  }
}
