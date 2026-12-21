import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import {ChildProcess,fork} from 'node:child_process';
import {createHash,createHmac,randomUUID} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {isDeepStrictEqual as equal} from 'node:util';
import {setTimeout as sleep} from 'node:timers/promises';
import {Client, SdkError, SdkErrorCode} from '@modelcontextprotocol/client';
import {StdioClientTransport as Transport} from '@modelcontextprotocol/client/stdio';

const me=fileURLToPath(import.meta.url), backend=path.dirname(me), root=path.resolve(backend,'../..');
const entry=path.join(backend,'server-stage4.mjs'), host='127.0.0.1', port=8765;
const repo='Emad-salman/sevc-mcp-demo', file='fixtures/array_sum.c';
const A='a0374c321feada71c23da75cc5acfcf51e99aa04', B='06341085e889e5bcffaf56418256c1f9f1f26fec';
const tools=['get_file_contents','get_repository_tree','list_branches'];
const sha=b=>createHash('sha256').update(b).digest('hex');
const gitBlob=b=>createHash('sha1').update(`blob ${b.length}\0`,'ascii').update(b).digest('hex');
const digest=x=>sha(JSON.stringify(x));
const read=f=>fs.readFileSync(path.join(root,f));
const json=f=>JSON.parse(read(f));
const uuid=s=>typeof s==='string' && /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/.test(s);
class Stop extends Error {}
function need(v,code){if(!v) throw new Stop(code);}
function eq(a,b,code){need(equal(a,b),code);}
const keys=(o,k)=>!!o && equal(Object.keys(o).sort(),[...k].sort());
const workers=[], cases=[], seenIds=new Set();
let phase='PREFLIGHT', token='';

async function until(fn,code,ms=15000) {
  const end=Date.now()+ms;
  while(!await fn()) {need(Date.now()<end,code); await sleep(35);}
}
function portFree() {
  return new Promise((yes,no)=>{
    const s=net.connect({host,port});
    s.once('connect',()=>{s.destroy();yes(false);});
    s.once('error',e=>e.code==='ECONNREFUSED'?yes(true):no(e));
    s.setTimeout(2000,()=>s.destroy(Error('PORT_PROBE_TIMEOUT')));
  });
}
function gone(pid) {
  try {process.kill(pid,0);return false;}
  catch(e){if(e.code==='ESRCH')return true;throw e;}
}

// Loaded only in the host process with --import. Observe the child environment
// actually passed to Windows and the official transport actually used by the host.
// Never send an environment, a token, source text, tokens or model output over IPC.
function observe() {
  const children=[], calls=[], lists=[], transports=new Map();
  const sevcLaunch=[], issues=[];
  let githubSecret='', armed='', held=null, credentialOK=false;
  const origSpawn=ChildProcess.prototype.spawn;
  ChildProcess.prototype.spawn=function(o,...rest) {
    const argv=(o.args??[]).map(String), env=(o.envPairs??[]).map(String);
    const base=path.basename(String(o.file)).toLowerCase();
    const side=base==='github-mcp-server.exe'?'github':
      base==='node.exe' && argv.some(a=>/(?:^|[\\/])server\.mjs$/i.test(a))?'sevc-analysis':null;
    if(side==='sevc-analysis') {
      sevcLaunch.push(...argv,...env);
      if(!Array.isArray(o.envPairs) ||
         env.some(s=>/^(?:GH_|GITHUB_|SEVC_SECRET=|SEVC_INCOMING=)/i.test(s)))
        issues.push('SEVC_ENV_NOT_ISOLATED');
    }
    if(side==='github') {
      const matches=env.filter(s=>/^GITHUB_PERSONAL_ACCESS_TOKEN=/i.test(s));
      githubSecret=matches.length===1?matches[0].slice(matches[0].indexOf('=')+1):'';
      const i=argv.indexOf('--tools');
      credentialOK=!!githubSecret && sevcLaunch.length>0 &&
        ![...sevcLaunch,...argv,...process.argv,...Object.values(process.env)]
          .some(v=>String(v).includes(githubSecret)) &&
        env.filter(v=>v.includes(githubSecret)).length===1;
      if(!credentialOK || !argv.includes('--read-only') || i<0 ||
         !equal((argv[i+1]??'').split(',').sort(),tools)) issues.push('GITHUB_LAUNCH_POLICY');
    }
    const result=origSpawn.call(this,o,...rest);
    if(side) children.push({side,pid:this.pid});
    return result;
  };

  const origSend=Transport.prototype.send, wrapped=new WeakSet();
  const pending=new WeakMap();
  Transport.prototype.send=function(m,...rest) {
    if(!['tools/list','tools/call'].includes(m.method)) return origSend.call(this,m,...rest);
    const side=children.find(c=>c.pid===this.pid)?.side;
    if(!side) throw new Stop('UNIDENTIFIED_MCP_CHILD');
    transports.set(side,this);
    if(!wrapped.has(this)) {
      wrapped.add(this);
      const byId=new Map(); pending.set(this,byId);
      const deliver=this.onmessage.bind(this);
      this.onmessage=(r,...args)=>{
        const rec=byId.get(r.id);
        if(!rec || !Object.hasOwn(r,'result')) return deliver(r,...args);
        byId.delete(r.id);
        if(rec.side==='sevc-analysis' && r.result?.structuredContent!=null)
          rec.resultSha=digest(r.result.structuredContent);
        if(rec.fault==='hold') {
          held=()=>deliver(r,...args);
          return;
        }
        if(rec.fault==='timeout') return; // Withhold only this reply; the real host deadline runs.
        if(rec.fault==='untyped') return deliver({...r,result:{
          isError:true,content:[{type:'text',text:'GATE_PRIVATE_UPSTREAM_DETAIL'}]
        }},...args);
        if(rec.fault==='tamper') {
          const changed=structuredClone(r), visited=new Set(); let n=0;
          function alter(blocks) {
            if(!Array.isArray(blocks))return;
            for(const b of blocks) {
              const v=b?.type==='resource'?b.resource:null;
              if(!v || visited.has(v))continue;
              visited.add(v);
              if(typeof v.text==='string' && v.text.length) {
                v.text=(v.text[0]==='X'?'Y':'X')+v.text.slice(1); n++;
              } else if(typeof v.blob==='string') {
                const bytes=Buffer.from(v.blob,'base64');
                if(bytes.length){bytes[0]^=1;v.blob=bytes.toString('base64');n++;}
              }
            }
          }
          const s=changed.result.structuredContent;
          alter(changed.result.content);alter(Array.isArray(s)?s:s?.content??s?.result?.content);
          if(!n) issues.push('NO_PAYLOAD_TAMPERED');
          return deliver(changed,...args);
        }
        return deliver(r,...args);
      };
    }
    if(m.method==='tools/list') lists.push({side,pid:this.pid});
    else {
      const name=m.params?.name, a=m.params?.arguments??{};
      const rec={side,name,pid:this.pid};
      if(side==='sevc-analysis') {
        if(name!=='analyze_source' || !keys(a,['source']) || typeof a.source!=='string')
          throw new Stop('INVALID_SEVC_WIRE_INPUT');
        rec.sourceSha=sha(Buffer.from(a.source,'utf8'));
      } else {
        if(!tools.includes(name) || `${a.owner}/${a.repo}`!==repo)
          throw new Stop('UNAPPROVED_GITHUB_WIRE_CALL');
        if(name==='get_file_contents') {
          if(a.path!==file || ![A,B].includes(a.sha)) throw new Stop('UNPINNED_FILE_READ');
          rec.commit=a.sha;
        }
      }
      if(armed && ((name==='get_file_contents' && ['tamper','timeout','untyped'].includes(armed)) ||
                   (name==='analyze_source' && armed==='hold'))) {
        rec.fault=armed;armed='';
      }
      calls.push(rec); pending.get(this).set(m.id,rec);
    }
    return origSend.call(this,m,...rest);
  };

  // Typed status controls are separate from real provider responses. Exercise
  // the host's public mapping only when an SDK error actually carries a status.
  const origTool=Client.prototype.callTool;
  Client.prototype.callTool=async function(params,...rest) {
    const typed=params?.name==='get_file_contents' && ['403','429'].includes(armed)?armed:null;
    if(typed) armed='';
    const observeDeadline = params?.name === 'get_file_contents' && armed === 'timeout';
    const r = await origTool.call(this,params,...rest).catch(e => {
      if (observeDeadline) {
        const rec = calls.findLast(x => x.side === 'github' && x.fault === 'timeout');
        if (rec) {
          // Only SDK-defined symbols or fixed labels may leave the observer.
          // Never copy the exception, message, data, stack, or cause.
          const known = typeof e?.code === 'string' &&
                        Object.values(SdkErrorCode).includes(e.code);
          rec.sdkDeadline = {
            type: e instanceof SdkError ? 'SdkError' : 'OTHER',
            code: known ? e.code : (e?.code === -32001 ? 'LEGACY_MINUS_32001' : 'OTHER')
          };
        }
      }
      throw e;
    });
    if(typed) throw Object.assign(Error('GATE_PRIVATE_UPSTREAM_DETAIL'),{status:Number(typed)});
    return r;
  };

  process.on('message',async m=>{
    if(!m || m.gate!==true)return;
    try {
      let value=true;
      if(m.op==='state') value={children,lists,calls,issues,holding:!!held,credentialOK};
      else if(m.op==='proof') value=createHmac('sha256',m.value).update(githubSecret).digest('hex');
      else if(m.op==='arm') {need(!armed && !held,'FAULT_ALREADY_ARMED');armed=m.value;}
      else if(m.op==='release') {need(held,'NO_HELD_REPLY');const f=held;held=null;f();}
      else if(m.op==='drop-github') {await transports.get('github').close();}
      else throw new Stop('UNKNOWN_GATE_COMMAND');
      if(process.connected) process.send({gateReply:m.id,value});
    } catch {if(process.connected)process.send({gateReply:m.id,failed:true});}
  });
}

function launch(online) {
  const env={};
  for(const k of ['SystemRoot','WINDIR','SystemDrive','ComSpec','Path','PATHEXT','TEMP','TMP']) {
    if(process.env[k])env[k]=process.env[k];
  }
  const p=fork(entry,online?['--github-stdin']:[],{
    cwd:backend,env,execArgv:['--import',pathToFileURL(me).href],
    stdio:['pipe','pipe','pipe','ipc'],windowsHide:true
  });
  const w={p,out:'',err:'',end:null,waiters:new Map(),pids:[]}; workers.push(w);
  p.on('message',m=>{const f=w.waiters.get(m?.gateReply);if(f)f(m);});
  p.on('error',()=>{w.spawnError=true;});
  p.on('close',(code,signal)=>{w.end={code,signal};});
  p.stdout.on('data',b=>{w.out+=b;});
  p.stderr.on('data',b=>{w.err+=b;});
  p.stdin.on('error',()=>{});
  p.stdin.end(online?token+'\n':'');
  return w;
}
function ctl(w,op,value=null) {
  return new Promise((yes,no)=>{
    const id=randomUUID();
    const done=(fn,x)=>{clearTimeout(timer);w.waiters.delete(id);fn(x);};
    const timer=setTimeout(()=>done(no,new Stop('OBSERVER_TIMEOUT')),8000);
    w.waiters.set(id,m=>m.failed?done(no,new Stop('OBSERVER_FAILED')):done(yes,m.value));
    if(!w.p.connected)return done(no,new Stop('HOST_IPC_CLOSED'));
    w.p.send({gate:true,id,op,value},e=>{if(e)done(no,new Stop('HOST_IPC_ERROR'));});
  });
}
async function state(w) {
  const s=await ctl(w,'state');
  eq(s.issues,[],'OBSERVER_POLICY_FAILURE');
  w.pids=s.children.map(c=>c.pid);
  return s;
}
async function ready(w,online) {
  const line=`SEVC_STAGE4_HTTP_READY | http://${host}:${port} | github=${online?'ready':'disabled'}`;
  await until(()=>{
    need(!w.end && !w.spawnError,'HOST_EXITED_BEFORE_READY');
    need(!online || !w.out.includes('github=unavailable'),'GITHUB_DISCOVERY_UNAVAILABLE');
    return w.out.includes(line);
  },'HOST_READINESS_TIMEOUT',50000);
  const s=await state(w);
  const sides=online?['github','sevc-analysis']:['sevc-analysis'];
  eq(s.children.map(c=>c.side).sort(),sides,'CHILD_SET');
  eq(s.lists.map(c=>c.side).sort(),sides,'DISCOVERY_COUNT');
  need(new Set(w.pids).size===sides.length && w.pids.every(p=>Number.isInteger(p)&&p>0),'BAD_CHILD_PIDS');
  eq(s.calls,[],'TOOL_CALL_DURING_STARTUP');
  if(online) {
    need(s.credentialOK,'CREDENTIAL_ISOLATION_FAILED');
    const nonce=randomUUID();
    eq(await ctl(w,'proof',nonce),createHmac('sha256',nonce).update(token).digest('hex'),'WRONG_CHILD_CREDENTIAL');
  }
}
function httpJson(route,obj,headers={}) {
  return new Promise((yes,no)=>{
    const body=obj===undefined?null:Buffer.from(JSON.stringify(obj));
    const req=http.request({host,port,path:route,method:body?'POST':'GET',agent:false,
      headers:{...(body?{'Content-Type':'application/json','Content-Length':body.length}:{}),...headers}
    },res=>{
      const chunks=[]; res.on('data',c=>chunks.push(c));res.on('error',no);
      res.on('end',()=>{
        try {
          const raw=Buffer.concat(chunks).toString('utf8');
          need(!raw.includes(token) && !raw.includes('GATE_PRIVATE_UPSTREAM_DETAIL'),'PRIVATE_DATA_IN_HTTP');
          yes({status:res.statusCode,b:JSON.parse(raw)});
        } catch(e){no(e);}
      });
    });
    req.on('error',no);req.setTimeout(48000,()=>req.destroy(Error('HTTP_TIMEOUT')));
    req.end(body);
  });
}
function traces(events,expected) {
  need(Array.isArray(events),'TRACE_NOT_ARRAY');
  eq(events.map(t=>[t.server,t.tool,t.outcome]),expected,'TRACE_ORDER_OR_OUTCOME');
  if(!events.length)return;
  const id=events[0].requestId;
  need(uuid(id) && !seenIds.has(id),'INVALID_OR_REUSED_REQUEST_ID');seenIds.add(id);
  for(const t of events) need(keys(t,['requestId','server','tool','outcome','elapsedMs']) &&
    t.requestId===id && Number.isSafeInteger(t.elapsedMs) && t.elapsedMs>=0,'TRACE_PRIVACY_OR_TIMING');
}
async function request(w,route,obj,status,names,headers={}) {
  const before=await state(w);
  const r=await httpJson(route,obj,headers);
  const after=await state(w);
  if (status === 504) {
    const dispatched = after.calls.slice(before.calls.length);
    const d = dispatched.find(x => x.fault === 'timeout')?.sdkDeadline;
    console.log(`SDK_DEADLINE | type=${d?.type ?? 'UNOBSERVED'} | code=${d?.code ?? 'UNOBSERVED'} | HTTP=${r.status}`);
    eq(d, {type:'SdkError',code:'REQUEST_TIMEOUT'}, 'INSTALLED_SDK_DEADLINE_NOT_CONFIRMED');
  }
  eq(r.status,status,`HTTP_EXPECTED_${status}_GOT_${r.status}`);
  eq(after.children,before.children,'CHILD_RESTARTED');
  eq(after.lists,before.lists,'UNEXPECTED_REDISCOVERY');
  const wire=after.calls.slice(before.calls.length);
  eq(wire.map(x=>x.name),names,'WIRE_CALL_COUNT_OR_ORDER');
  if(status>=400)need(keys(r.b,r.b.trace?['error','trace']:['error']) &&
    typeof r.b.error==='string','UNSAFE_ERROR_ENVELOPE');
  return {...r,wire};
}
async function exited(w) {
  await until(()=>w.end,'HOST_SHUTDOWN_TIMEOUT',40000);
  eq(w.end,{code:0,signal:null},'HOST_DID_NOT_EXIT_CLEANLY');
  await until(()=>w.pids.every(gone),'MCP_CHILD_STILL_ALIVE');
  await until(portFree,'PORT_NOT_RELEASED');
  const logs=w.out+w.err;
  need(!logs.includes(token) && !logs.includes('GATE_PRIVATE_UPSTREAM_DETAIL') &&
       !logs.includes('unsigned int demo_sum(void)'),'PRIVATE_DATA_IN_LOGS');
}

async function run() {
  const dest=path.join(root,'reports/stage4-host-parity.json');
  need(!fs.existsSync(dest),'REPORT_ALREADY_EXISTS');
  const pinsFile='reports/stage4d-verified-pins.json', cFile='reports/stage4c-two-revision.json';
  const s3File='reports/stage3-host-parity.json', bridgeFile='reports/stage4d-two-server-bridge.json';
  const pins=json(pinsFile), c=json(cFile), s3=json(s3File), bridge=json(bridgeFile);
  const frozen={
    'apps/backend/server-stage4.mjs':'5f05f2b1e16b27670201a6a27679d6789fe15c6c27d724c2fd84ec40f2141851',
    'apps/backend/github-source.mjs':'9e6f48533ca374a7ed24c31bc9f5989147a240e818514cf993de7d187a713ab7',
    'apps/backend/github/snapshot-store.mjs':'027e88a60209a0be0abd79f7009d27b8b46eefb3d63a20af709e6d8dde8187ed',
    'apps/backend/github/source-integrity.mjs':'16f94f46a9e4ce3e4b6b62d597fba7c2b24b8dba65e8a601bfe4dbe23c2084af',
    'tools/github-mcp/v2.3.0/github-mcp-server.exe':'69f1ad367f0404e6e193520b18821f49e7d6eb4a3dfad8288cc6b12ca826a3e4',
    'reports/stage4b-github-discovery.json':'ba55c29b4441eca27f34ae772a870a167f908aaa3abef88219799d70d32be32f',
    'reports/stage4b-private-access.json':'b876e30eb2099e4161f5df12a68b33e9661ad8059431db4f57a7453386d40e8d',
    [pinsFile]:'5baae05c73f7c5b2a57f9b78929ebe3f945bb766b186eb9d0cc2648d738fce59',
    [cFile]:pins.evidence.stage4c_receipt_sha256,[s3File]:sha(read(s3File)),[bridgeFile]:sha(read(bridgeFile))
  };
  // Read only the named frozen project artifacts, not arbitrary paths from a receipt.
  const old=s3.frozen_sha256_before_and_after;
  const oldFiles=['apps/backend/server.mjs','apps/backend/analysis-client.mjs','apps/backend/package-lock.json',
    'servers/sevc-analysis/server.mjs','servers/sevc-analysis/package-lock.json',
    'baseline/vuln-slicer-kfu.html','baseline/parity_report.json','artifacts/model/model_weights.json',
    ...['normalization','scoring','slicing','index'].map(n=>`packages/analysis-core/${n}.mjs`),
    'reports/stage1-core-parity.json','reports/stage2-mcp-stdio.json','reports/stage3-analysis-client.json'];
  const manifests=Object.keys(old).filter(f=>/^artifacts\/model\/[\w.-]*manifest[\w.-]*\.json$/i.test(f));
  need(manifests.length>0,'MISSING_FROZEN_MODEL_MANIFEST');
  for(const f of [...oldFiles,...manifests]) {
    need(typeof old[f]==='string' && /^[a-f\d]{64}$/i.test(old[f]),'MISSING_FROZEN_HASH');
    frozen[f]=old[f].toLowerCase();
  }
  eq(frozen['apps/backend/server.mjs'],'a322dacfc498d2d2356d1cab2ec3e66ab836d310b46b217022a0467328debf71','FALLBACK_PIN');
  eq(frozen['artifacts/model/model_weights.json'],'8126fd7e86c593c3122aff46b7d73a2a723c753db10ff7614c130a03f665fc9a','MODEL_PIN');
  function checkFrozen(){for(const [f,h] of Object.entries(frozen))eq(sha(read(f)),h,'FROZEN_HASH_MISMATCH:'+f);}
  checkFrozen();
  eq([s3.status,bridge.status,c.status,pins.status],
    ['STAGE3_HOST_PARITY_PASS','STAGE4D_TWO_SERVER_BRIDGE_PASS','STAGE4C_TWO_REVISION_PASS','STAGE4D_PIN_ENROLLMENT_PASS'],'RECEIPT_STATUS');
  eq([c.repository,c.path,c.a_commit,c.b_observed_main_tip],[repo,file,A,B],'REVISION_RECEIPT');
  eq(pins.pins,[{commitSha:A,rootTreeSha:c.a_root},{commitSha:B,rootTreeSha:c.b_observed_root}],'PIN_ROOT_PAIRS');

  // Independent paste inputs: reconstruct the exact committed fixture, never
  // take paste source from the HTTP result being tested. Check both hashes first.
  const a=['unsigned int demo_sum(void)','{','    const unsigned int values[3] = {4, 7, 9};',
    '    unsigned int total = 0;','','    for (unsigned int i = 0; i < 3; ++i) {',
    '        total += values[i];','    }','','    return total;','}',''].join('\n');
  const revisions=[
    {label:'A',commit:A,source:a,blob:c.a_blob_after,sourceSha:c.a_source_sha256_after},
    {label:'B',commit:B,source:'/* Stage 4C: revision B marker. */\n'+a,blob:c.b_blob,sourceSha:c.b_source_sha256}
  ];
  for(const v of revisions){
    const bytes=Buffer.from(v.source,'utf8');
    eq([sha(bytes),gitBlob(bytes)],[v.sourceSha,v.blob],'INDEPENDENT_FIXTURE_BYTES');
  }
  const ui=json('baseline/parity_report.json').fixture_inputs.program.join('\n');
  const uiRef=json('reports/stage2-mcp-stdio.json');
  eq(sha(ui),uiRef.saved_ui_program_sha256,'LOCAL_FIXTURE_HASH');
  need(await portFree(),'PORT_8765_IN_USE');
  token=fs.readFileSync(0,'utf8').trim();
  need(token.length>0,'EMPTY_CREDENTIAL');

  const G=(tool,outcome='ok')=>['github',tool,outcome], S=['sevc-analysis','analyze_source','ok'];
  phase='ONLINE_STARTUP';
  const w=launch(true);await ready(w,true);
  eq((await request(w,'/api/health',undefined,200,[])).b,{status:'ok',ready:true},'LOCAL_HEALTH');
  eq((await request(w,'/api/github/status',undefined,200,[])).b,{enabled:true,ready:true},'GITHUB_HEALTH');

  phase='SNAPSHOT_SELECTION';
  const branches=(await request(w,'/api/github/branches',{repository:repo},200,['list_branches','get_repository_tree'])).b;
  eq(branches.repository,repo,'BRANCH_REPO');
  need(branches.branches.length===1 && branches.branches[0].name==='main' &&
       branches.branches[0].commitSha===B,'MAIN_NOT_ENROLLED_B');
  traces(branches.trace,[G('list_branches'),G('get_repository_tree')]);
  const hist=(await request(w,'/api/github/snapshots',{repository:repo,commitSha:A},200,['get_repository_tree'])).b;
  eq([hist.repository,hist.branch,hist.commitSha],[repo,'main',A],'HISTORICAL_SNAPSHOT');
  traces(hist.trace,[G('get_repository_tree')]);
  const handles=[hist.snapshotId,branches.branches[0].snapshotId];
  need(handles.every(uuid) && handles[0]!==handles[1],'INVALID_SNAPSHOT_HANDLES');

  phase='REJECTED_SELECTIONS';
  async function rejected(name,route,q,status,code,headers={}) {
    const r=await request(w,route,q,status,[],headers);
    eq(r.b.error,code,'WRONG_REJECTION:'+name);
    need(!r.b.trace || !r.b.trace.length,'FABRICATED_REJECTION_TRACE');
    cases.push({name,http:status,wire_calls:0});
  }
  await rejected('unauthorized repository','/api/github/branches',{repository:'outside/unapproved'},403,'REPOSITORY_FORBIDDEN');
  await rejected('unverified commit','/api/github/snapshots',{repository:repo,commitSha:'0'.repeat(40)},409,'REVISION_NOT_ENROLLED');
  await rejected('unknown handle','/api/github/files',{snapshotId:randomUUID(),directory:''},409,'SNAPSHOT_EXPIRED_OR_UNKNOWN');
  await rejected('unlisted file','/api/github/analyze',{snapshotId:handles[0],path:file},404,'FILE_NOT_LISTED');
  await rejected('path traversal','/api/github/analyze',{snapshotId:handles[0],path:'../file.c'},400,'INVALID_REPOSITORY_PATH');
  await rejected('attempted pin override','/api/github/analyze',{snapshotId:handles[0],path:file,commitSha:B},400,'INVALID_SELECTION_FIELDS');
  await rejected('foreign origin','/api/github/branches',{repository:repo},403,'ORIGIN_FORBIDDEN',{Origin:'https://foreign.invalid'});

  const results=[];
  for(const [i,v] of revisions.entries()) {
    phase=`${v.label}_HTTP_PARITY`;
    const snapshotId=handles[i];
    const rootList=(await request(w,'/api/github/files',{snapshotId,directory:''},200,[])).b;
    need(rootList.commitSha===v.commit && rootList.directories.includes('fixtures'),'ROOT_LISTING');
    traces(rootList.trace,[]);
    const dir=(await request(w,'/api/github/files',{snapshotId,directory:'fixtures'},200,['get_repository_tree'])).b;
    need(dir.commitSha===v.commit && dir.files.some(f=>f.path===file),'FILE_SELECTION');
    traces(dir.trace,[G('get_repository_tree')]);
    const g=await request(w,'/api/github/analyze',{snapshotId,path:file},200,['get_file_contents','analyze_source']);
    const p=await request(w,'/api/analyze',{source:v.source},200,['analyze_source']);
    need(keys(g.b,['analysis','provenance','trace']) && keys(p.b,['analysis','trace']),'RESPONSE_SHAPE');
    eq(g.b.provenance,{repository:repo,branch:'main',commitSha:v.commit,path:file,blobSha:v.blob,
       byteLength:Buffer.byteLength(v.source),sourceSha256:v.sourceSha},'SOURCE_PROVENANCE');
    traces(g.b.trace,[G('get_file_contents'),S]);traces([p.b.trace],[S]);
    eq([g.wire[0].commit,g.wire[1].sourceSha,p.wire[0].sourceSha],
       [v.commit,v.sourceSha,v.sourceSha],'WIRE_SOURCE_CHANGED');
    eq(g.b.analysis,p.b.analysis,'FULL_ANALYSIS_PARITY');
    const analysisSha=digest(g.b.analysis);
    eq([g.wire[1].resultSha,p.wire[0].resultSha],[analysisSha,analysisSha],'HTTP_CHANGED_MCP_RESULT');
    const cs=g.b.analysis.candidates;
    need(Array.isArray(cs) && cs.length===3,'THREE_EXPECTED_FINDINGS');
    let maxDelta=0;
    cs.forEach((x,k)=>{
      need(x.slice!=null && Array.isArray(x.tokens) && Array.isArray(x.ids) &&
           Number.isInteger(x.lineNumber) && typeof x.trigger==='string' &&
           Number.isFinite(x.score) && x.score>=0 && x.score<=1 &&
           x.flag===(x.score>=0.650),'INVALID_FINDING');
      maxDelta=Math.max(maxDelta,Math.abs(x.score-p.b.analysis.candidates[k].score));
    });
    eq(maxDelta,0,'NONEXACT_SCORE');
    results.push({revision:v.label,provenance:g.b.provenance,candidates:cs.length,
      complete_analysis_sha256:analysisSha,max_abs_score_difference:maxDelta,trace:g.b.trace});
    console.log(`${v.label}: 3 ordered candidates | complete GitHub/paste analysis identical | score delta 0`);
  }

  phase='NO_DISPATCH_ON_GITHUB_FAILURE';
  const q={snapshotId:handles[1],path:file};
  for(const [fault,status,outcome] of [
    ['tamper',502,'ok'],['untyped',502,'error'],['403',403,'error'],['429',429,'error'],['timeout',504,'error']
  ]) {
    await ctl(w,'arm',fault);
    const r=await request(w,'/api/github/analyze',q,status,['get_file_contents']);
    traces(r.b.trace,[G('get_file_contents',outcome)]);
    if(fault==='timeout') need(r.b.trace[0].elapsedMs>=14500,'TIMEOUT_BEFORE_FROZEN_DEADLINE');
    if(fault==='tamper') eq(r.b.error,'GITHUB_VERIFICATION_OR_TOOL_ERROR','BAD_BLOB_NOT_REJECTED');
    cases.push({name:fault,http:status,wire_calls:1,sevc_calls:0,retries:0});
    if (fault === 'timeout') {
      eq(r.b.error,'GITHUB_TIMEOUT','WRONG_PUBLIC_TIMEOUT_CODE');
      cases.at(-1).installed_sdk = '2.4.0';
      cases.at(-1).sdk_deadline = r.wire[0].sdkDeadline;
      cases.at(-1).elapsed_ms = r.b.trace[0].elapsedMs;
    }
  }

  phase='DRAIN_ACTIVE_TWO_SERVER_REQUEST';
  await ctl(w,'arm','hold');
  const last=httpJson('/api/github/analyze',q); last.catch(()=>{});
  await until(async()=>(await state(w)).holding,'SEVC_REPLY_NOT_HELD',45000);
  const live=await state(w);
  // Count every dispatch, including this last in-flight call.
  eq(live.calls.filter(x=>x.name==='get_file_contents').length,8,'GITHUB_FILE_CALL_TOTAL');
  eq(live.calls.filter(x=>x.name==='analyze_source').length,5,'SEVC_CALL_TOTAL');
  w.p.send('shutdown');
  await until(portFree,'LISTENER_DID_NOT_STOP');
  await ctl(w,'release');
  const lastReply=await last;
  eq(lastReply.status,200,'INFLIGHT_RESPONSE_LOST');
  eq(digest(lastReply.b.analysis),results[1].complete_analysis_sha256,'DRAIN_CHANGED_RESULT');
  traces(lastReply.b.trace,[G('get_file_contents'),S]);
  await exited(w);

  // A real GitHub child disconnect while SeVC remains connected. No source is
  // fetched from another provider, and no replacement GitHub child is launched.
  phase='GITHUB_DISCONNECT';
  const loss=launch(true);await ready(loss,true);
  await ctl(loss,'drop-github');
  eq((await request(loss,'/api/github/status',undefined,200,[])).b,{enabled:true,ready:false},'DISCONNECT_STATUS');
  const lost=await request(loss,'/api/github/branches',{repository:repo},503,[]);
  eq(lost.b.error,'GITHUB_UNAVAILABLE','DISCONNECT_MAPPING');
  const fallback=await request(loss,'/api/analyze',{source:ui},200,['analyze_source']);
  traces([fallback.b.trace],[S]);
  eq(fallback.wire[0].sourceSha,sha(ui),'FALLBACK_WIRE_SOURCE');
  eq(fallback.wire[0].resultSha,digest(fallback.b.analysis),'FALLBACK_WIRE_RESULT');
  const cs=fallback.b.analysis.candidates;
  eq(cs.map(x=>x.category).sort(),['AE','AU','AU','AU','FC','PU'],'FOUR_CATEGORY_REGRESSION');
  cs.forEach((x,i)=>{
    const z=uiRef.fixture_comparisons[i];
    eq([x.id,x.category,x.trigger,x.lineNumber,x.lineIndex,digest(x.slice),digest(x.tokens),digest(x.ids),x.flag],
       [z.id,z.category,z.trigger,z.line,z.line-1,z.slice_sha256,z.tokens_sha256,z.visible_ids_sha256,z.flag],
       'SAVED_LOCAL_FIXTURE_CHANGED');
    need(Number.isFinite(x.score) && Math.abs(x.score-z.core_score)<=1e-5,'SAVED_LOCAL_SCORE_CHANGED');
  });
  loss.p.send('shutdown');await exited(loss);

  phase='NO_TOKEN_STARTUP';
  const offline=launch(false);await ready(offline,false);
  eq((await request(offline,'/api/github/status',undefined,200,[])).b,{enabled:false,ready:false},'OFFLINE_STATUS');
  const local=await request(offline,'/api/analyze',{source:a},200,['analyze_source']);
  eq(digest(local.b.analysis),results[0].complete_analysis_sha256,'OFFLINE_PASTE_PARITY');
  traces([local.b.trace],[S]);
  offline.p.send('shutdown');await exited(offline);

  phase='FINAL_HASHES_AND_REPORT';
  checkFrozen();
  const data=JSON.stringify({
    status:'STAGE4E_HTTP_PARITY_PASS',verified_utc:new Date().toISOString(),node:process.version,
    repository:repo,revisions:results,negative_controls:cases,
    successful_requests_used_real_unmodified_mcp_replies:true,
    source_hash_verified_at_sevc_wire:true,tool_counts_checked_per_request:true,
    github_credential_verified_only_in_github_child:true,
    production_github_tools:tools,one_connection_per_server_per_online_host:true,
    local_after_real_github_disconnect:{candidates:6,categories:['AE','AU','FC','PU']},
    no_token_local_paste_verified:true,inflight_request_drained:true,
    host_and_child_exits_verified:true,port_released:true,source_executed:false,test_dataset_opened:false,
    failure_evidence:'Verifier-only: altered file bytes, untyped MCP error, typed SDK 403/429, withheld reply. Actual transport close for disconnect. No live GitHub quota exhaustion claimed.',
    frozen_sha256_before_and_after:frozen,verifier_sha256:sha(fs.readFileSync(me))
  },null,2)+'\n';
  need(!data.includes(token),'UNSAFE_REPORT');
  const tmp=dest+'.'+randomUUID()+'.tmp';
  try {
    fs.writeFileSync(tmp,data,{flag:'wx'});
    fs.linkSync(tmp,dest); // Atomic publication, no overwrite.
  } finally {fs.rmSync(tmp,{force:true});}
  console.log('STAGE4E_HTTP_PARITY_PASS | A and B exact | real two-server traces | local fallback and shutdown verified');
  console.log('Report SHA-256: '+sha(data));
}

if(path.resolve(process.argv[1]??'')===entry && typeof process.send==='function') {
  observe();
} else {
  try {await run();}
  catch(e) {
    const why=e instanceof Stop?e.message:'LOCAL_OR_PROTOCOL_ERROR';
    console.log(`STAGE4E_HTTP_STOP | ${phase} | ${why}`);
    process.exitCode=1;
  } finally {
    // Graceful cleanup first. If a failed worker needs escalation, it is only
    // this verifier's own process tree, never another listener on port 8765.
    for(const w of workers) {
      if(!w.end && w.p.connected) {
        try { await ctl(w,'release'); } catch {}
        try {w.p.send('shutdown',()=>{});} catch {}
      }
      if(!w.end) {
        try {await until(()=>w.end,'CLEANUP',4000);}
        catch {
          const {spawnSync}=await import('node:child_process');
          if(!w.end && Number.isInteger(w.p.pid))
            spawnSync(path.join(process.env.SystemRoot,'System32','taskkill.exe'),
              ['/PID',String(w.p.pid),'/T','/F'],{stdio:'ignore',windowsHide:true});
        }
      }
    }
  }
}
