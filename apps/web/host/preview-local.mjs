import { fork, spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';

const here = path.dirname(fileURLToPath(import.meta.url));
const backend = path.resolve(here,'../../backend/server-stage4.mjs');
const ui = path.join(here,'ui-host.mjs');
const children = [];
const env = {};
for (const k of ['SystemRoot','WINDIR','SystemDrive','ComSpec','Path','PATHEXT','TEMP','TMP']) {
  if (process.env[k]) env[k]=process.env[k];
}
let stop;
const stopped = new Promise(resolve=>{stop=resolve;});
process.on('SIGINT',stop); process.on('SIGTERM',stop);
function launch(file, marker) {
  const p = fork(file,[],{
    cwd:path.dirname(file), env, execArgv:[], windowsHide:true,
    stdio:['ignore','pipe','pipe','ipc']
  });
  const end = new Promise(resolve=>p.once('close',resolve));
  children.push({p,end});
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('Startup deadline exceeded.')),40000);
    let output='', ready=false;
    p.stderr.resume();
    p.stdout.on('data',b=>{
      output=(output+b.toString()).slice(-4096);
      if (!ready && output.split(/\r?\n/).includes(marker)) {
        ready=true; clearTimeout(timer); resolve();
      }
    });
    p.on('error',()=>{clearTimeout(timer);reject(Error('Could not start '+path.basename(file)));});
    p.once('close',()=>{
      clearTimeout(timer);
      if (!ready) reject(Error(path.basename(file)+' did not become ready. Check that its fixed port is free.'));
      stop();
    });
  });
}
function get(port,route,headers={}) {
  return new Promise((resolve,reject)=>{
    const r=http.get({hostname:'127.0.0.1',port,path:route,headers,agent:false,signal:AbortSignal.timeout(7000)},s=>{
      const b=[]; s.on('data',c=>b.push(c)); s.on('error',reject);
      s.on('end',()=>resolve([s.statusCode,Buffer.concat(b).toString('utf8')]));
    }); r.on('error',reject);
  });
}
async function closeOwned({p,end}) {
  if (p.exitCode!==null || p.signalCode!==null) return;
  if (p.connected) p.send('shutdown',()=>{});
  let timer;
  const clean=await Promise.race([end.then(()=>true),new Promise(r=>{timer=setTimeout(()=>r(false),8000);})]);
  clearTimeout(timer);
  if (!clean && p.pid && p.exitCode===null && p.signalCode===null) {
    spawnSync(path.join(env.SystemRoot,'System32','taskkill.exe'),['/PID',String(p.pid),'/T','/F'],{stdio:'ignore',windowsHide:true});
  }
}
try {
  await launch(backend,'SEVC_STAGE4_HTTP_READY | http://127.0.0.1:8765 | github=disabled');
  await launch(ui,'WORKBENCH_UI_READY');
  const origin={Origin:'http://127.0.0.1:8766','Sec-Fetch-Site':'same-origin'};
  for (const [route,expected] of [
    ['/api/health',{status:'ok',ready:true}],
    ['/api/github/status',{enabled:false,ready:false}]
  ]) {
    const [direct,d]=await get(8765,route);
    const [proxied,p]=await get(8766,route,origin);
    assert.equal(direct,200); assert.equal(proxied,200);
    assert.deepEqual(JSON.parse(d),expected); assert.deepEqual(JSON.parse(p),JSON.parse(d));
  }
  for (const headers of [{Origin:'https://example.invalid'},{Host:'example.invalid:8766'},{'Sec-Fetch-Site':'same-site'}]) {
    assert.equal((await get(8766,'/api/health',headers))[0],403);
  }
  assert.equal((await get(8766,'/api/analyze'))[0],404);
  const [status,html]=await get(8766,'/');
  assert.equal(status,200);
  for (const ext of ['js','css']) {
    const asset=html.match(new RegExp('(?:src|href)="(/assets/[^"]+\\.'+ext+')"'))?.[1];
    assert.ok(asset); assert.equal((await get(8766,asset))[0],200);
  }
  console.log('STAGE5A_HOST_CONNECTED | real status parity | foreign host/origin rejected | built assets served');
  console.log('Open: http://127.0.0.1:8766/  |  Expected: Analysis Ready; GitHub Disabled');
  console.log('Review Dashboard, Analyze, and Model & Evaluation. Ctrl+C stops this preview.');
  const browser=spawn(path.join(env.SystemRoot,'explorer.exe'),['http://127.0.0.1:8766/'],{
    detached:true,stdio:'ignore',env,windowsHide:true
  });
  browser.on('error',()=>console.log('Open the printed address in Edge or Chrome.'));
  browser.unref();
  await stopped;
} catch (e) {
  console.error('STAGE5A_PREVIEW_STOP | '+(e.code==='ERR_ASSERTION'?'UI host verification failed.':e.message));
  process.exitCode=1;
} finally {
  for (const child of children.reverse()) await closeOwned(child);
}
