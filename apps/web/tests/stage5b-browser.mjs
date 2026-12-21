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
    const fx=JSON.parse(await fs.readFile(path.join(root,'baseline/parity_report.json'),'utf8'));
    const ref=JSON.parse(await fs.readFile(path.join(root,'reports/stage2-mcp-stdio.json'),'utf8'));
    const source=fx.fixture_inputs.program.join('\n');
    const uploaded='\uFEFF// UTF-8: café\r\n'+source.replace(/\r?\n/g,'\r\n')+'\r\n';
    const uploadPath=path.join(tmp,'review.cpp');await fs.writeFile(uploadPath,uploaded,'utf8');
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
      if(m.method==='Network.requestWillBeSent'&&m.params.request.url==='http://127.0.0.1:8766/api/analyze'&&m.params.request.method==='POST')
        posted.push({id:m.params.requestId,body:m.params.request.postData});
      if(m.method==='Network.loadingFinished')done.add(m.params.requestId);
    };
    const cmd=(method,params={})=>new Promise((yes,no)=>{
      const id=++seq,t=setTimeout(()=>{pending.delete(id);no(Error('Browser command timed out: '+method));},12000);
      pending.set(id,{yes,no,t,method});ws.send(JSON.stringify({id,method,params}));
    });
    const js=async expression=>{const r=await cmd('Runtime.evaluate',{expression,returnByValue:true});if(r.exceptionDetails)throw Error('Browser UI inspection failed.');return r.result.value;};
    const click=selector=>js(`document.querySelector(${JSON.stringify(selector)}).click()`);
    async function submit(s) {
      const i=posted.length;await click('#submit-source');
      await until(()=>posted.length===i+1 && done.has(posted[i].id),'Analysis POST did not complete.');
      const p=posted[i], wire=p.body??(await cmd('Network.getRequestPostData',{requestId:p.id})).postData;
      assert.deepEqual(JSON.parse(wire),{source:s},'Submitted text changed');
      const b=await cmd('Network.getResponseBody',{requestId:p.id});
      const reply=JSON.parse(b.base64Encoded?Buffer.from(b.body,'base64').toString():b.body);
      assert.ok(Array.isArray(reply.analysis?.candidates),'Expected actual backend findings');
      const id=reply.trace.requestId;
      await until(()=>js(`document.querySelector('.review [data-trace-id]')?.textContent===${JSON.stringify(id)}`),'Real trace not displayed.');
      assert.equal(await js(`document.querySelector('.review [data-trace-tool]').textContent`),'analyze_source');
      return reply.analysis.candidates;
    }
    await cmd('Network.enable',{maxPostDataSize:262144});await cmd('Page.enable');
    await cmd('Page.navigate',{url:'http://127.0.0.1:8766/#/analyze'});
    await until(()=>js(`!!document.querySelector('#load-example')`),'Analyze page did not mount.');
    await click('#load-example');await until(()=>js(`!document.querySelector('#submit-source').disabled`),'Example not loaded.');
    const cs=await submit(source);assert.equal(cs.length,6);
    assert.deepEqual(await js(`[...document.querySelectorAll('[data-finding]')].map(e=>e.dataset.finding)`),cs.map(c=>String(c.id)));
    assert.deepEqual([...new Set(cs.map(c=>c.category))].sort(),['AE','AU','FC','PU']);
    for(let i=0;i<cs.length;i++){
      const c=cs[i], z=ref.fixture_comparisons[i];
      assert.deepEqual([c.id,c.category,c.trigger,c.lineNumber,digest(c.slice),digest(c.tokens),digest(c.ids),c.flag],
        [z.id,z.category,z.trigger,z.line,z.slice_sha256,z.tokens_sha256,z.visible_ids_sha256,z.flag]);
      assert.ok(Math.abs(c.score-z.core_score)<=1e-5);
      await js(`document.querySelectorAll('[data-finding]')[${i}].click()`);
      await until(()=>js(`document.querySelectorAll('[data-finding]')[${i}].getAttribute('aria-pressed')==='true'`),'Finding selection failed.');
      const view=await js(`['score','verdict','tokens','ids'].map(k=>document.querySelector('[data-'+k+']').textContent)`);
      assert.deepEqual(view,[String(c.score),c.flag?'Flagged for review':'Below threshold',c.tokens.join(' '),c.ids.join(' ')]);
      assert.equal(await js(`Number(document.querySelector('.codebox [data-origin="true"]').dataset.line)`),c.lineNumber);
    }
    await js(`[...document.querySelectorAll('.codepanel button')].find(b=>b.textContent==='Slice').click()`);
    await until(()=>js(`!!document.querySelector('[aria-label="Selected slice"]')`),'Slice view did not open.');
    assert.equal(await js(`document.querySelectorAll('.codebox .coderow').length`),cs.at(-1).slice.length);
    await click('#file-mode');await until(()=>js(`!!document.querySelector('#local-source')`),'File mode not ready.');
    const doc=await cmd('DOM.getDocument');
    const {nodeId}=await cmd('DOM.querySelector',{nodeId:doc.root.nodeId,selector:'#local-source'});
    await cmd('DOM.setFileInputFiles',{nodeId,files:[uploadPath]});
    await until(()=>js(`!document.querySelector('#submit-source').disabled`),'File not loaded.');
    await submit(uploaded);
    assert.equal(posted.length,2,'Selection or rendering caused another POST');
    console.log('STAGE5B_BROWSER_PASS | 6 ordered findings | all 4 categories | scores, verdicts, tokens and IDs matched | real MCP trace');
    console.log('UPLOAD_PASS | BOM, UTF-8, CRLF and final newline preserved | 2 submissions, 2 POSTs');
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
