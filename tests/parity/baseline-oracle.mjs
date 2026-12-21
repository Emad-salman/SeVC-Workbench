// Browser side of the gate. Never imports the Node core or the exported weights.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL, fileURLToPath } from 'node:url';

const check = (ok, message) => assert.ok(ok, message);

function installedBrowser() {
  const bases = [process.env.ProgramFiles, process.env['ProgramFiles(x86)'],
                 process.env.LOCALAPPDATA].filter(Boolean);
  for (const rel of ['Microsoft/Edge/Application/msedge.exe', 'Google/Chrome/Application/chrome.exe'])
    for (const base of bases) {
      const exe = path.join(base, rel);
      if (fs.existsSync(exe)) return exe;
    }
  throw Error('No installed Edge or Chrome found in the usual Windows locations.');
}

async function until(label, probe, ms = 25000) {
  const deadline = Date.now() + ms;
  do {
    const value = await probe();
    if (value) return value;
    await sleep(100);
  } while (Date.now() < deadline);
  throw Error('Timed out waiting for ' + label);
}

// A small Chrome DevTools Protocol client using Node's built-in WebSocket.
async function connect(url) {
  const ws = new WebSocket(url);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { ws.close(); reject(Error('DevTools connection timeout')); }, 8000);
    ws.addEventListener('open', () => { clearTimeout(timer); resolve(); }, {once:true});
    ws.addEventListener('error', () => { clearTimeout(timer); reject(Error('DevTools connection failed')); }, {once:true});
  });
  let next = 0;
  const pending = new Map();
  const listeners = new Map();
  function stopped() {
    for (const p of pending.values()) { clearTimeout(p.timer); p.reject(Error('DevTools disconnected')); }
    pending.clear();
  }
  ws.addEventListener('close', stopped);
  ws.addEventListener('error', stopped);
  ws.addEventListener('message', e => {
    const m = JSON.parse(e.data);
    if (m.id === undefined) { listeners.get(m.method)?.(m.params); return; }
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id); clearTimeout(p.timer);
    if (m.error) p.reject(Error(p.method + ': ' + m.error.message));
    else p.resolve(m.result);
  });
  return {
    on(method, handler) { listeners.set(method, handler); },
    send(method, params = {}, ms = 20000) {
      return new Promise((resolve,reject) => {
        if (ws.readyState !== WebSocket.OPEN) return reject(Error('DevTools is not open'));
        const id = ++next;
        const timer = setTimeout(() => {
          pending.delete(id); reject(Error(method + ' timed out'));
        }, ms);
        pending.set(id, {method,resolve,reject,timer});
        ws.send(JSON.stringify({id,method,params}));
      });
    },
    close() { ws.close(); }
  };
}

// This adapter runs in the page's main JS world. It calls the HTML's own functions
// and reads the UI handler's actual result A. Fixture strings arrive as CDP data.
function readFrozenOutputs(fx) {
  const slices = fx.slices.map(f => {
    const tokens = normalizeLines(f.lines);
    const score = scoreTokens(tokens);
    return {name:f.name, tokens, ids:encodeTokens(tokens), score, flag:flagScore(score)};
  });
  const source = fx.program.join('\n');
  const previous = A;
  document.querySelector('#src').value = source;
  document.querySelector('#go').click();
  if (!A || A === previous || A.raw.join('\n') !== source)
    throw Error('The actual Analyze button did not process this fixture');
  const candidates = A.cands.map(k => ({
    id:k.id, category:k.cat, trigger:k.tok, lineIndex:k.line, lineNumber:k.line+1,
    slice:k.sl.map(([i,role]) => ({lineIndex:i,lineNumber:i+1,role,raw:A.raw[i],clean:A.clean[i]})),
    tokens:k.norm, ids:encodeTokens(k.norm), score:k.score, flag:k.flag
  }));
  return {slices, candidates, model:{epoch:TRAIN_INFO.epoch, threshold:MODEL.th,
          maxTokens:MODEL.maxlen, vocab:MODEL_DATA.itos.length},
          boundary:[flagScore(0.65-1e-9),flagScore(0.65),flagScore(0.65+1e-9)]};
}

export async function runBrowserOracle(htmlFile, fixtureInputs) {
  const pageURL = pathToFileURL(htmlFile).href;
  function isPage(url) {
    try {
      const u = new URL(url);
      return u.protocol==='file:' && !u.host && !u.search && !u.hash &&
        path.resolve(fileURLToPath(u)).toLowerCase()===path.resolve(htmlFile).toLowerCase();
    } catch { return false; }
  }
  const exe = installedBrowser();
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'sevc-stage1-'));
  let child, client, launchError, exited = false, stderr = '';
  try {
    child = spawn(exe, ['--headless=new','--remote-debugging-address=127.0.0.1',
      '--remote-debugging-port=0','--user-data-dir='+profile,'--no-first-run',
      '--no-default-browser-check','--disable-background-networking','--disable-sync',
      '--disable-extensions','--disable-component-update','--no-proxy-server',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost','about:blank'],
      {stdio:['ignore','ignore','pipe'],windowsHide:true});
    child.on('error', e => { launchError=e; });
    child.once('exit', () => { exited=true; });
    child.stderr.on('data', b => { stderr=(stderr+b.toString()).slice(-2000); });
    function isAlive() {
      if (launchError) throw launchError;
      if (exited) throw Error('Headless browser exited early: '+stderr);
    }
    const port = await until('private headless browser', () => {
      isAlive();
      let t;
      try { t=fs.readFileSync(path.join(profile,'DevToolsActivePort'),'utf8'); }
      catch(e) { if (e.code==='ENOENT' || e.code==='EBUSY') return; throw e; }
      const v=Number(t.split(/\r?\n/)[0]);
      if (Number.isInteger(v) && v>0 && v<=65535) return v;
    });
    const page = await until('blank browser tab', async () => {
      isAlive();
      let res;
      try { res=await fetch('http://127.0.0.1:'+port+'/json/list',
             {redirect:'error',signal:AbortSignal.timeout(1500)}); } catch {return;}
      if (res.ok) return (await res.json()).find(t=>t.type==='page' && t.url==='about:blank');
    });
    const endpoint = new URL(page.webSocketDebuggerUrl);
    check(endpoint.protocol==='ws:' && ['127.0.0.1','localhost'].includes(endpoint.hostname)
          && Number(endpoint.port)===port, 'Unexpected DevTools endpoint');
    client = await connect(endpoint.href);
    const errors=[];
    let blocked=0;
    client.on('Runtime.exceptionThrown', ({exceptionDetails:d}) => errors.push(d.exception?.description || d.text));
    await client.send('Runtime.enable');
    await client.send('Page.enable');
    // The baseline file is the sole document allowed. In particular the optional
    // web font isn't needed, and the page cannot fetch project or dataset files.
    client.on('Fetch.requestPaused', e => {
      const allowed=isPage(e.request.url) && e.resourceType==='Document';
      if (!allowed) blocked++;
      client.send(allowed?'Fetch.continueRequest':'Fetch.failRequest',
        allowed?{requestId:e.requestId}:{requestId:e.requestId,errorReason:'BlockedByClient'})
        .catch(err=>errors.push(err.message));
    });
    await client.send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
    const version=await client.send('Browser.getVersion');
    const nav=await client.send('Page.navigate',{url:pageURL});
    check(!nav.errorText,'Cannot open frozen page: '+nav.errorText);
    await until('actual baseline and its Analyze handler', async () => {
      isAlive();
      if(errors.length) throw Error(errors.join('\n'));
      try {
        const v=await client.send('Runtime.evaluate',{expression:
          "({href:location.href,ready:document.readyState,run:typeof document.querySelector('#go')?.onclick==='function'})",
          returnByValue:true});
        const s=v.result.value;
        return s && isPage(s.href) && s.ready==='complete' && s.run;
      } catch(e) {
        if (/context.*(destroyed|not found)|cannot find context/i.test(e.message)) return false;
        throw e;
      }
    });
    const g=await client.send('Runtime.evaluate',{expression:'globalThis'});
    const reply=await client.send('Runtime.callFunctionOn',{
      objectId:g.result.objectId, functionDeclaration:readFrozenOutputs.toString(),
      arguments:[{value:fixtureInputs}], returnByValue:true, awaitPromise:true
    },60000);
    if(reply.exceptionDetails)
      throw Error(reply.exceptionDetails.exception?.description || reply.exceptionDetails.text);
    check(!errors.length, 'Frozen page error: '+errors.join('\n'));
    check(reply.result.type==='object' && reply.result.value,'No browser output');
    return {data:reply.result.value, browser:{executable:path.basename(exe),product:version.product,
      jsVersion:version.jsVersion,protocol:version.protocolVersion,headless:true,
      transport:'loopback DevTools; original file URL',blockedRequests:blocked}};
  } finally {
    if(client){
      await client.send('Browser.close',{},1800).catch(()=>{});
      client.close();
    }
    if(child?.pid && !exited) {
      for(let i=0;i<20&&!exited;i++) await sleep(100);
      if(!exited) { child.kill(); for(let i=0;i<20&&!exited;i++) await sleep(100); }
    }
    await fs.promises.rm(profile,{recursive:true,force:true,maxRetries:8,retryDelay:200});
  }
}
