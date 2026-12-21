import fs from 'node:fs';

import { fork, spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';

const here = path.dirname(fileURLToPath(import.meta.url));
const backend = path.resolve(here,'../../backend/server-stage4.mjs');
const ui = path.join(here,'ui-host-5d.mjs');
const children = [];
const env = {};
for (const k of ['SystemRoot','WINDIR','SystemDrive','ComSpec','Path','PATHEXT','TEMP','TMP']) {
  if (process.env[k]) env[k]=process.env[k];
}
let stop;
const stopped = new Promise(resolve=>{stop=resolve;});
process.on('SIGINT',stop); process.on('SIGTERM',stop);
const enabled=process.argv[2]==='github', stopFile=process.argv[3];
if(!['github','local'].includes(process.argv[2])||!stopFile)throw Error('Use the private local launcher.');
const watcher=setInterval(()=>{if(fs.existsSync(stopFile))stop();},300);
watcher.unref();
function launch(file, marker) {
  const privateInput=file===backend && enabled;
  const p = fork(file,privateInput?['--github-stdin']:[],{
    cwd:path.dirname(file), env, execArgv:[], windowsHide:true,
    stdio:[privateInput?'pipe':'ignore','pipe','pipe','ipc']
  });
  const end = new Promise(resolve=>p.once('close',resolve));
  children.push({p,end});
  if(privateInput){
    const secret=fs.readFileSync(0);
    if(!secret.length||secret.length>512){secret.fill(0);throw Error('Invalid credential length.');}
    p.stdin.on('error',()=>secret.fill(0));
    p.stdin.end(secret,()=>secret.fill(0));
  }
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('Startup deadline exceeded.')),75000);
    let output='', ready=false;
    p.stderr.resume();
    p.stdout.on('data',b=>{
      output=(output+b.toString()).slice(-4096);
      if (!ready && output.split(/\r?\n/).some(line=>line===marker || (file===backend && [marker+'ready',marker+'disabled',marker+'unavailable'].includes(line)))) {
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
  await launch(backend,'SEVC_STAGE4_HTTP_READY | http://127.0.0.1:8765 | github=');
  await launch(ui,'WORKBENCH_UI_READY');
  const [httpStatus,body]=await get(8766,'/api/github/status',{Origin:'http://127.0.0.1:8766','Sec-Fetch-Site':'same-origin'});
  if(httpStatus!==200)throw Error('Could not obtain GitHub status through the UI host.');
  const state=JSON.parse(body);
  console.log('WORKBENCH_READY | analysis UI: http://127.0.0.1:8766/#/analyze | GitHub: '+(state.ready?'ready':state.enabled?'unavailable':'disabled'));
  if(process.argv[4]==='accept'){
    const id=process.argv[5];if(!/^[a-f0-9]{32}$/.test(id))throw Error('Invalid acceptance run ID.');
    if(state.enabled!==enabled || state.ready!==enabled)throw Error('Acceptance requires a ready GitHub connection in its GitHub phase.');
    const root=path.resolve(here,'../../..');
    const {browserGate}=await import('../tests/final5d-browser.mjs');
    const result=await browserGate(root,enabled,children[0].p.pid,stopped);
    fs.writeFileSync(path.join(root,'reports','stage5d-'+id+'-'+(enabled?'github':'local')+'.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
  }else{
  console.log('Open http://127.0.0.1:8766/ | Ctrl+C to stop');
  const browser=spawn(path.join(env.SystemRoot,'explorer.exe'),['http://127.0.0.1:8766/'],{
    detached:true,stdio:'ignore',env,windowsHide:true
  });
  browser.on('error',()=>console.log('Open the printed address in Edge or Chrome.'));
  browser.unref();
  await stopped;
  }
} catch (e) {
  console.error('WORKBENCH_STOP | '+(e.code==='ERR_ASSERTION'?'UI host verification failed.':e.message));
  process.exitCode=1;
} finally {
  for (const child of children.reverse()) await closeOwned(child);
}
