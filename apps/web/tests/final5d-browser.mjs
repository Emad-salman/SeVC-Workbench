import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';

const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
async function until(fn,label,ms=18000) {
  const start=Date.now();
  do {const v=await fn();if(v)return v;await sleep(80);} while(Date.now()-start<ms);
  throw Error(label);
}
export async function browserGate(root,github,backendPid,stopped) {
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
    const receipt=JSON.parse(await fs.readFile(path.join(root,'reports/stage4-host-parity.json'),'utf8'));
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
      if(m.method==='Network.requestWillBeSent'&&['http://127.0.0.1:8766/api/analyze','http://127.0.0.1:8766/api/github/analyze'].includes(m.params.request.url)&&m.params.request.method==='POST')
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
    await cmd('Emulation.setDeviceMetricsOverride',{width:1440,height:900,deviceScaleFactor:1,mobile:false});
    await cmd('Page.navigate',{url:'http://127.0.0.1:8766/#/analyze'});
    const $=s=>'document.querySelector('+JSON.stringify(s)+')';
    const waitEl=(s)=>until(()=>js('!!'+$(s)),'Element unavailable: '+s,45000);
    const active=s=>until(()=>js('!!'+$(s)+' && !'+$(s)+'.disabled'),'Control unavailable: '+s,45000);
    const pick=(s,v)=>js('(()=>{const e='+$(s)+';e.value='+JSON.stringify(v)+';e.dispatchEvent(new Event("change",{bubbles:true}));})()');
    const nav=async(hash)=>{await click('nav a[href="#/'+hash+'"]');await until(()=>js('location.hash==='+JSON.stringify('#/'+hash)),'Navigation failed');};
    const room=async(label)=>{await sleep(180);assert.ok(await js('document.documentElement.scrollWidth<=innerWidth+2'),'Page overflow: '+label);};
    async function response(i){
      await until(()=>posted.length>i && done.has(posted[i].id),'Review response timed out',48000);
      const p=posted[i],b=await cmd('Network.getResponseBody',{requestId:p.id});
      return {response:JSON.parse(b.base64Encoded?Buffer.from(b.body,'base64').toString('utf8'):b.body),
        request:JSON.parse(p.body??(await cmd('Network.getRequestPostData',{requestId:p.id})).postData)};
    }
    async function inspect(i,tools){
      const {response:b,request}=await response(i),rows=Array.isArray(b.trace)?b.trace:[b.trace],cs=b.analysis?.candidates;
      assert.ok(Array.isArray(cs)&&cs.length>0,'No real findings');
      assert.deepEqual(rows.map(e=>e.server+'/'+e.tool),tools);
      const id=rows[0].requestId;assert.ok(id && rows.every(e=>e.requestId===id&&e.outcome==='ok'));
      await until(()=>js('document.querySelector(".review .analysis-trace [data-id]")?.dataset.id==='+JSON.stringify(id)),'New trace missing');
      assert.deepEqual(await js('[...document.querySelectorAll(".review .analysis-trace .gh-event")].map(e=>[e.dataset.server,e.dataset.tool,e.dataset.outcome,e.dataset.id,Number(e.dataset.ms)])'),
        rows.map(e=>[e.server,e.tool,e.outcome,e.requestId,e.elapsedMs]));
      const badges=await js('[...document.querySelectorAll("[data-candidate-score]")].map(e=>[e.dataset.candidateScore,e.textContent])');
      assert.deepEqual(badges,cs.map(c=>[String(c.score),(100*c.score).toFixed(2)+'%']));
      for(let j=0;j<cs.length;j++){
        const c=cs[j];await js('document.querySelectorAll("[data-finding]")['+j+'].click()');
        await until(()=>js('document.querySelectorAll("[data-finding]")['+j+'].getAttribute("aria-pressed")==="true"'),'Finding not selected.');
        assert.deepEqual(await js('["score","score-pct","verdict","tokens","ids"].map(k=>document.querySelector("[data-"+k+"]").textContent)'),
          [String(c.score),(100*c.score).toFixed(2)+'%',c.flag?'Flagged for review':'Below threshold',c.tokens.join(' '),c.ids.join(' ')]);
      }
      assert.equal(await js('new Set([...document.querySelectorAll(".role-legend i")].map(e=>getComputedStyle(e).backgroundColor)).size'),4);
      assert.equal(posted.length,i+1);return {b,request};
    }
    await waitEl('#github-mode');await click('#github-mode');
    await until(()=>js($('#gh-status')+'?.textContent==='+JSON.stringify(github?'ready':'disabled')),'Incorrect live GitHub status',45000);
    if(!github){
      assert.equal(await js($('#gh-open')+'.disabled'),true);
      await js('[...document.querySelectorAll(".review button")].find(e=>e.textContent==="Paste code").click()');
      await click('#load-example');await active('#submit-source');await click('#submit-source');
      const paste=await inspect(0,['sevc-analysis/analyze_source']);assert.equal(paste.request.source,source);
      await click('#file-mode');await waitEl('#local-source');
      const doc=await cmd('DOM.getDocument'),node=await cmd('DOM.querySelector',{nodeId:doc.root.nodeId,selector:'#local-source'});
      await cmd('DOM.setFileInputFiles',{nodeId:node.nodeId,files:[uploadPath]});await active('#submit-source');await click('#submit-source');
      const file=await inspect(1,['sevc-analysis/analyze_source']);assert.equal(file.request.source,uploaded);
      await room('desktop analysis');await nav('dashboard');await waitEl('[data-stat="Reviews completed"]');
      assert.equal(await js($('[data-stat="Reviews completed"]')+'.textContent'),'2');
      assert.equal(await js($('[data-stat="Analysis-trace events"]')+'.textContent'),'2');
      await room('desktop dashboard');await nav('model');await waitEl('.matrix');await room('desktop model');
      assert.deepEqual(await js('[...document.querySelectorAll(".matrix td b")].map(e=>e.textContent)'),['9,781','340','308','2,148']);
      assert.equal(await js('document.querySelectorAll(".plot .curve").length'),5);
      assert.equal(await js('document.querySelectorAll(".eval details tbody tr").length'),12);
      await cmd('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});
      for(const page of ['model','dashboard','analyze']){await nav(page);await room('390px '+page);}
      console.log('LOCAL_UI_PASS | real paste and upload while GitHub disabled | verdicts, scores, session totals, charts and responsive pages');
      return {local:true,posts:posted.length,viewports:[1440,390]};
    }
    const ref=receipt.revisions.find(r=>r.revision==='B');assert.ok(ref);
    const sha=ref.provenance.commitSha;
    // Give the selector an unenrolled value in the isolated QA tab only.
    // The request is real; no response, event, error code or timing is mocked.
    const bad='0'.repeat(40);
    await js('(()=>{const s=document.querySelector("#gh-revision");s.add(new Option("QA only",'+JSON.stringify(bad)+'));})()');
    await pick('#gh-revision',bad);await active('#gh-open');await click('#gh-open');
    await until(()=>js('document.querySelector("#gh-error")?.textContent.includes("REVISION_NOT_ENROLLED")'),'Unenrolled selection was not rejected');
    assert.equal(posted.length,0);
    await pick('#gh-revision',sha);await active('#gh-open');await click('#gh-open');await waitEl('button[data-dir="fixtures"]');
    const opened=Date.now();await click('button[data-dir="fixtures"]');await waitEl('#gh-file option[value="fixtures/array_sum.c"]');
    await pick('#gh-file','fixtures/array_sum.c');await active('#gh-analyze');await click('#gh-analyze');
    const {b,request}=await inspect(0,['github/get_file_contents','sevc-analysis/analyze_source']);
    assert.deepEqual(Object.keys(request).sort(),['path','snapshotId']);assert.equal(request.path,ref.provenance.path);
    assert.equal(digest(b.analysis),ref.complete_analysis_sha256);assert.deepEqual(b.provenance,ref.provenance);
    for(const [k,v] of Object.entries(b.provenance))assert.equal(await js($('[data-prov="'+k+'"]')+'.textContent'),String(v));
    for(const k of ['commitSha','blobSha','sourceSha256'])await waitEl('[data-copy="'+k+'"]');
    const chosen=b.analysis.candidates.at(-1),sl=chosen.slice.map(s=>Array.isArray(s)?{line:s[0],role:s[1],text:s[2]}:s);
    const anchor=sl.find(s=>s.role==='origin'),offset=anchor?.line===chosen.lineNumber?0:anchor?.line===chosen.lineNumber-1?1:undefined;
    assert.deepEqual(await js('[...document.querySelectorAll("[data-gh-line]")].map(e=>[Number(e.dataset.ghLine),e.dataset.role,e.querySelector("code").textContent])'),
      sl.map(s=>[s.lineNumber??(Number.isInteger(s.lineIndex)?s.lineIndex+1:Number.isInteger(s.line)&&offset!==undefined?s.line+offset:s.index+1),s.role,s.text??s.raw??s.code]));

    await cmd('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await room('390px repository findings');
    console.log('GITHUB_UI_PASS | real pinned source, provenance, candidate scores and ordered two-server trace');
    console.log('EXPIRY_WAIT | keeping the original snapshot idle until its real 15-minute deadline (acceptance only)');
    const ac=new AbortController();stopped.then(()=>ac.abort());
    await sleep(Math.max(0,opened+15*60000+2500-Date.now()),undefined,{signal:ac.signal});
    await active('#gh-analyze');await click('#gh-analyze');
    const expired=await response(1);assert.equal(expired.response.error,'SNAPSHOT_EXPIRED_OR_UNKNOWN');
    assert.equal(expired.request.snapshotId,request.snapshotId);
    assert.ok(!(expired.response.trace??[]).some(e=>e.server==='sevc-analysis'));
    await until(()=>js('document.querySelector("#gh-error")?.textContent.includes("SNAPSHOT_EXPIRED_OR_UNKNOWN")'),'Missing expiry recovery message');
    assert.equal(await js($('#gh-revision')+'.value'),sha);
    assert.equal(await js('document.querySelectorAll("[data-finding],#gh-pin").length'),0);
    await active('#gh-open');assert.equal(posted.length,2);
    console.log('ERROR_UI_PASS | real unenrolled selection and expired snapshot | stale findings cleared, pinned revision retained');
    const elapsed=Date.now()-opened;
    // One controlled disconnect of this acceptance backend's own GitHub child.
    // No process-name-wide kill. The SeVC child and all user services stay live.
    assert.ok(Number.isSafeInteger(backendPid)&&backendPid>0);
    const ps=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
    const script=[
      "$ErrorActionPreference='Stop'",
      "$expected=(Get-Item -LiteralPath 'tools/github-mcp/v2.3.0/github-mcp-server.exe').FullName",
      "$filter='ParentProcessId = "+backendPid+" AND Name = ''github-mcp-server.exe'''",
      "$found=@(Get-CimInstance Win32_Process -Filter $filter -Property ProcessId,ExecutablePath,ParentProcessId | Where-Object {$_.ExecutablePath -ieq $expected})",
      "if($found.Count -ne 1){exit 33}",
      "$owned=[Diagnostics.Process]::GetProcessById([int]$found[0].ProcessId)",
      "$null=$owned.Handle",
      "if($owned.HasExited -or $owned.MainModule.FileName -ine $expected){exit 34}",
      "$owned.Kill(); $owned.WaitForExit(); $owned.Dispose()"
    ].join(';');
    assert.equal(spawnSync(ps,['-NoProfile','-NonInteractive','-Command',script],{cwd:root,windowsHide:true,stdio:'ignore'}).status,0,'Could not isolate the owned QA GitHub process.');
    await nav('dashboard');
    await until(async()=>{
      const value=await js('document.querySelector(".services .service:last-child .badge")?.textContent');
      if(value==='Unavailable')return true;
      await js('[...document.querySelectorAll("button")].find(b=>b.textContent==="Refresh status")?.click()');await sleep(450);return false;
    },'GitHub disconnect did not reach live status.',12000);
    await nav('analyze');await until(()=>js('document.querySelector("#gh-status")?.textContent==="unavailable"'),'GitHub state did not propagate');
    await js('[...document.querySelectorAll(".review button")].find(b=>b.textContent==="Paste code").click()');
    await click('#load-example');await active('#submit-source');await click('#submit-source');
    await inspect(2,['sevc-analysis/analyze_source']);
    console.log('OUTAGE_UI_PASS | only the acceptance GitHub child disconnected | GitHub unavailable, paste still analyzed through real SeVC MCP');
    return {github:true,commit:sha,githubAnalysisPosts:2,successfulGitHubReviews:1,expiredRequests:1,unenrolledRejected:true,expiryElapsedMs:elapsed,realGitHubDisconnect:true,localAfterDisconnect:true};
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
