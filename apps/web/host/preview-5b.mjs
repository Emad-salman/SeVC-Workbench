import {browserGate} from '../tests/stage5b-browser.mjs';
import { fork, spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';

const here = path.dirname(fileURLToPath(import.meta.url));
const backend = path.resolve(here,'../../backend/server-stage4.mjs');
const ui = path.join(here,'ui-host-5b.mjs');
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
  await browserGate(path.resolve(here,'../../..'));
  console.log('Workbench: http://127.0.0.1:8766/#/analyze | Ctrl+C stops this preview');
  const browser=spawn(path.join(env.SystemRoot,'explorer.exe'),['http://127.0.0.1:8766/#/analyze'],{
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
