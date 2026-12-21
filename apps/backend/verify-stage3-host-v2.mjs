import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import {fork} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {setTimeout as sleep} from 'node:timers/promises';
import {StdioClientTransport as T} from '@modelcontextprotocol/client/stdio';

const me=fileURLToPath(import.meta.url), backend=path.dirname(me), root=path.resolve(backend,'../..');
const host='127.0.0.1', port=8765, limit=262144, tol=1e-5;
const readyLine='SEVC_HTTP_READY | http://127.0.0.1:8765 | analyze_source over stdio';
const eq=(a,b,m)=>assert.deepStrictEqual(a,b,m);
const ok=(a,m)=>assert.ok(a,m);
const sha=x=>createHash('sha256').update(x).digest('hex'), jhash=x=>sha(JSON.stringify(x));
const read=f=>fs.readFileSync(path.join(root,f)), json=f=>JSON.parse(read(f));

async function until(fn,label,ms=12000) {
  const end=Date.now()+ms;
  while(!await fn()) {
    if(Date.now()>=end) throw Error('Deadline: '+label);
    await sleep(30);
  }
}

// Each worker runs the actual installed HTTP backend in its own process.
// Instrumentation observes real messages and never edits production files.
async function worker(mode) {
  const emit=(type,value=null)=>{if(process.connected) process.send({type,value});};
  let transport, originalReply, release, n=0;
  const listen=net.Server.prototype.listen;
  net.Server.prototype.listen=function(opts,...rest) {
    emit('bind',{host:opts?.host,port:opts?.port});
    return listen.call(this,opts,...rest);
  };

  // Observe framing at the HTTP receiver without reading or consuming its body.
  if(mode==='main') {
    const event=http.Server.prototype.emit;
    http.Server.prototype.emit=function(name,...args) {
      if(name==='request') {
        const h=args[0].headers;
        emit('framing',[h['content-length']??null,h['transfer-encoding']??null]);
      }
      return event.call(this,name,...args);
    };
  }

  const pending=new Map(), start=T.prototype.start, send=T.prototype.send, close=T.prototype.close;
  T.prototype.start=async function(...args) {
    const result=await start.apply(this,args);
    transport=this; emit('pid',this.pid); return result;
  };
  T.prototype.close=async function(...args) {
    const result=await close.apply(this,args); emit('closed'); return result;
  };
  T.prototype.send=function(msg,...args) {
    if(msg.method==='tools/list' || msg.method==='tools/call') {
      if(!originalReply) {
        originalReply=this.onmessage.bind(this);
        this.onmessage=(r,...extra)=>{
          const kind=pending.get(r.id);
          if(!kind || !Object.hasOwn(r,'result')) return originalReply(r,...extra);
          pending.delete(r.id);
          const deliver=()=>originalReply(r,...extra);

          if(kind==='list' && mode==='bad-schema') {
            const tools=r.result.tools.map(t=>({...t,inputSchema:{...t.inputSchema,additionalProperties:true}}));
            emit('schema-altered');
            return originalReply({...r,result:{...r.result,tools}},...extra);
          }
          if(mode==='main' && (kind==='list' || kind===7)) {
            if(kind===7) emit('wire-result',jhash(r.result.structuredContent));
            release=deliver; emit(kind==='list'?'list-held':'result-held'); return;
          }
          if(mode==='main' && kind===5) {
            emit('error-injected');
            return originalReply({...r,result:{isError:true,content:[{type:'text',text:'PRIVATE_FAULT_CANARY'}]}},...extra);
          }
          if(mode==='main' && kind===6) { emit('reply-dropped'); return; }
          if(kind!=='list') emit('wire-result',jhash(r.result.structuredContent));
          return deliver();
        };
      }

      if(msg.method==='tools/list') { pending.set(msg.id,'list'); emit('list',this.pid); }
      else {
        eq(msg.params.name,'analyze_source');
        eq(Object.keys(msg.params.arguments),['source']);
        pending.set(msg.id,++n); emit('call',this.pid);
        // Private verifier evidence, never added to the backend's public trace.
        emit('input-hash',sha(msg.params.arguments.source));
      }
    }
    return send.call(this,msg,...args);
  };

  function resume() { const f=release; release=null; if(f) f(); }
  process.on('message',async cmd=>{
    if(cmd==='release') resume();
    if(cmd==='shutdown') process.emit('SIGINT'); // Invoke the installed Ctrl+C handler on Windows.
    if(cmd==='disconnect-tool') { await transport.close(); emit('disconnected'); }
  });
  process.on('disconnect',()=>{ process.emit('SIGINT'); resume(); });
  process.channel.unref(); // IPC alone must not keep a failed or stopped backend alive.
  await import('./server.mjs');
}

const workers=[];
function launch(mode) {
  const p=fork(me,['worker',mode],{cwd:backend,silent:true,execArgv:[],
    env:{...process.env,NODE_OPTIONS:'',NODE_PATH:''}});
  const w={p,mode,events:[],out:'',err:'',exit:null};
  workers.push(w);
  p.on('message',m=>w.events.push(m));
  p.stdout.on('data',d=>w.out+=d); p.stderr.on('data',d=>w.err+=d);
  p.once('error',e=>{w.spawnError=e.code||'spawn';});
  p.once('close',(code,signal)=>{w.exit={code,signal};});
  w.values=k=>w.events.filter(e=>e.type===k).map(e=>e.value);
  w.wait=async pred=>until(()=>{
    if(w.exit || w.spawnError) throw Error(mode+': backend exited before expected event');
    return pred();
  },mode+' event');
  w.cmd=cmd=>p.send(cmd);
  return w;
}
async function exited(w,code) {
  await until(()=>w.exit,w.mode+' exit',22000);
  eq(w.exit,{code,signal:null},w.mode+' process exit');
  eq(w.values('pid').length,1); eq(w.values('list'),w.values('pid'));
  eq(w.values('bind'),w.mode==='bad-schema'?[]:[{host,port}]);
  ok(w.values('closed').length>=1,'Missing transport close');
  const pid=w.values('pid')[0]; ok(Number.isInteger(pid)&&pid>0);
  await until(()=>{
    try {process.kill(pid,0);return false;}
    catch(e){if(e.code==='ESRCH')return true;throw e;}
  },'MCP child exit');
}
function portClosed() {
  return new Promise((resolve,reject)=>{
    const s=net.connect({host,port});
    s.once('connect',()=>{s.destroy();resolve(false);});
    s.once('error',e=>e.code==='ECONNREFUSED'?resolve(true):reject(e));
    s.setTimeout(2000,()=>s.destroy(Error('Port probe timed out')));
  });
}
function request(method,route,body,headers={},chunked=false) {
  return new Promise((resolve,reject)=>{
    const bytes=body===undefined?null:Buffer.from(body);
    const h={...headers};
    if(bytes) {
      h['Content-Type']??='application/json';
      if(chunked) h['Transfer-Encoding']='chunked'; else h['Content-Length']=bytes.length;
    }
    const r=http.request({host,port,method,path:route,headers:h,agent:false},res=>{
      const parts=[]; res.on('data',x=>parts.push(x)); res.on('error',reject);
      res.on('end',()=>{
        try{resolve({status:res.statusCode,body:JSON.parse(Buffer.concat(parts))});}
        catch{reject(Error('Non-JSON HTTP response'));}
      });
    });
    r.on('error',reject); r.setTimeout(26000,()=>r.destroy(Error('HTTP verification deadline')));
    if(bytes&&chunked) {r.write(bytes.subarray(0,1024));r.end(bytes.subarray(1024));}
    else r.end(bytes);
  });
}
const post=(b,h={},chunked=false)=>request('POST','/api/analyze',b,h,chunked);
const health=()=>request('GET','/api/health');
const keys=(x,names)=>eq(Object.keys(x).sort(),names.slice().sort());
const traces=[],cases=[]; let maxDiff=0, observedMs, externalMs;

function trace(t,outcome) {
  keys(t,['requestId','server','tool','outcome','elapsedMs']);
  ok(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(t.requestId));
  eq([t.server,t.tool,t.outcome],['sevc-analysis','analyze_source',outcome]);
  ok(Number.isSafeInteger(t.elapsedMs)&&t.elapsedMs>=0);
  ok(!traces.some(v=>v.requestId===t.requestId),'Repeated request ID'); traces.push(t);
}

async function verify() {
  const dest=path.join(root,'reports/stage3-host-parity.json');
  ok(!fs.existsSync(dest),'Existing final report: refusing to overwrite.');
  const f1='reports/stage1-core-parity.json', f2='reports/stage2-mcp-stdio.json', f3='reports/stage3-analysis-client.json';
  const a=json(f1), b=json(f2), c=json(f3);
  eq([a.status,b.status,c.status],['STAGE1_CORE_PARITY_PASS','STAGE2_MCP_STDIO_PASS','STAGE3_ANALYSIS_CLIENT_PASS']);
  eq([a.test_dataset_opened,b.test_dataset_opened,c.test_dataset_opened],[false,false,false]);

  const H='baseline/vuln-slicer-kfu.html', F='baseline/parity_report.json', W='artifacts/model/model_weights.json';
  const hashes={
    'apps/backend/server.mjs':'a322dacfc498d2d2356d1cab2ec3e66ab836d310b46b217022a0467328debf71',
    'apps/backend/analysis-client.mjs':'4771f59a7c9c657626c94928c9d6bd8a24c166faf4bcf5a3f04c53a64941c564',
    'apps/backend/package-lock.json':'2c7b0665c4f0693202aa2ec15b9f808bad4b80c03678e20c7ffffd7e22f1031c',
    'servers/sevc-analysis/server.mjs':'f26c34d35a3bf9224c389aa5ef05f527086c52e3f116fd6927c83dca231334b3',
    'servers/sevc-analysis/package-lock.json':'0b981a1291b4acad05e2717662b386f8dd3cba7716aad3f65d3bd1a215a298fd',
    [W]:'8126fd7e86c593c3122aff46b7d73a2a723c753db10ff7614c130a03f665fc9a',
    [H]:a.input_sha256[H],[F]:b.input_sha256[F]
  };
  for(const n of ['normalization','scoring','slicing','index']) {
    const f='packages/analysis-core/'+n+'.mjs'; hashes[f]=a.input_sha256[f];
  }
  const manifests=fs.readdirSync(path.join(root,'artifacts/model'),{withFileTypes:true})
    .filter(d=>d.isFile() && /manifest.*\.json$/i.test(d.name) && !/test/i.test(d.name));
  ok(manifests.length>0,'Missing copied export manifest in artifacts/model');
  for(const d of manifests) {
    const f='artifacts/model/'+d.name; hashes[f]=b.input_sha256[f]??a.input_sha256[f]??sha(read(f));
  }
  for(const f of [f1,f2,f3]) hashes[f]=sha(read(f));
  function checkFrozen(){for(const [f,h] of Object.entries(hashes)) eq(sha(read(f)),h,'Frozen hash: '+f);}
  checkFrozen();

  const fx=json(F), source=fx.fixture_inputs.program.join('\n'), body=JSON.stringify({source});
  eq(sha(source),b.saved_ui_program_sha256); eq(fx.integrated_html_sha256,hashes[H]);
  eq(fx.export_sha256,hashes[W]); eq(b.fixture_comparisons.length,6);

  // Exact Stage 2 noncompilable fixture. Only the parent verifier runs this oracle.
  // The backend worker still reaches the analyzer exclusively through MCP.
  const directive='#error SEVC_NON_TEST_TEXT_ONLY';
  eq(b.text_only_control.directive,directive); eq(b.text_only_control.matching_candidates,6);
  const control=directive+'\n'+source;
  const {createAnalyzer}=await import('../../packages/analysis-core/index.mjs');
  const controlRef=createAnalyzer(json(W)).analyzeSource(control);
  eq(controlRef.candidates.map(x=>x.lineNumber),b.fixture_comparisons.map(z=>z.line+1));

  const ready=w=>w.wait(()=>w.out.includes(readyLine));
  function parity(r) {
    eq(r.status,200); keys(r.body,['analysis','trace']); trace(r.body.trace,'ok');
    const cs=r.body.analysis.candidates; eq(cs.length,6);
    eq(cs.map(x=>x.category).sort(),['AE','AU','AU','AU','FC','PU']);
    cs.forEach((x,i)=>{
      const z=b.fixture_comparisons[i];
      eq([x.id,x.category,x.trigger,x.lineNumber,x.lineIndex],[z.id,z.category,z.trigger,z.line,z.line-1]);
      eq(jhash(x.slice),z.slice_sha256,'slice lines, order, roles or text');
      eq(jhash(x.tokens),z.tokens_sha256); eq(jhash(x.ids),z.visible_ids_sha256);
      eq(x.flag,z.flag); ok(Number.isFinite(x.score)); eq(x.score>=0.650,x.flag);
      const d=Math.abs(x.score-z.core_score); ok(d<=tol,'Score outside tolerance'); maxDiff=Math.max(maxDiff,d);
    });
    return jhash(r.body.analysis);
  }

  console.log('1/4 Checking fixed port and discovery failures ...');
  const guard=net.createServer(s=>s.destroy());
  await new Promise((yes,no)=>{guard.once('error',no);guard.listen({host,port,exclusive:true},yes);});
  try {
    const w=launch('occupied'); await exited(w,1);
    ok(w.err.includes('already in use.')); ok(!w.out.includes(readyLine)); eq(w.values('call'),[]);
  } finally {await new Promise(r=>guard.close(r));}
  const bad=launch('bad-schema'); await exited(bad,1);
  eq(bad.values('schema-altered').length,1); ok(bad.err.includes('MCP discovery'));
  ok(!bad.out.includes(readyLine)); eq(bad.values('call'),[]); ok(await portClosed());

  console.log('2/4 Checking HTTP parity, both 256 KiB boundaries, #error and rejected requests ...');
  const w=launch('main'); await w.wait(()=>w.values('list-held').length===1);
  ok(await portClosed(),'Port opened before discovery completed'); w.cmd('release'); await ready(w);
  const pid=w.values('pid')[0], digests=[], boundaries=[];
  async function count(w,n) {
    // Wait for prior wire observations to arrive before checking the per-request count.
    const k=w.values('barrier').length; w.cmd('barrier'); await w.wait(()=>w.values('barrier').length>k);
    eq(w.values('call'),Array(n).fill(w.values('pid')[0]),'Wrong wire call count or child PID');
    eq(w.values('pid').length,1); eq(w.values('list').length,1);
  }
  eq(await health(),{status:200,body:{status:'ok',ready:true}}); await count(w,0);
  const probes=[
    ['malformed','{',{},400],['missing','{}',{},400],['extra','{"source":"x","other":1}',{},400],
    ['duplicate','{"source":"a","source":"b"}',{},400],['non-string','{"source":7}',{},400],
    ['array','[]',{},400],['invalid UTF8',Buffer.from([0xff]),{},400],
    ['wrong media',body,{'Content-Type':'text/plain'},415],
    ['foreign origin',body,{Origin:'https://foreign.invalid'},403],['opaque origin',body,{Origin:'null'},403],
    ['foreign host',body,{Host:'foreign.invalid:8765'},403]
  ];

  // JSON whitespace grows the HTTP body without changing the fixture's source text.
  const exact=body+' '.repeat(limit-Buffer.byteLength(body)); eq(Buffer.byteLength(exact),limit);
  probes.push(['over limit, declared',exact+' ',{},413],['over limit, streamed',exact+' ',{},413,true]);
  const multi=JSON.stringify({source:'\u00e9'.repeat(limit/2)});
  ok(multi.length<limit && Buffer.byteLength(multi)>limit);
  probes.push(['UTF8 byte limit',multi,{},413,true]);
  for(const [name,input,h,status,ch] of probes) {
    const r=await post(input,h,ch); eq(r.status,status,name); keys(r.body,['error']); await count(w,0);
    cases.push({name,status,wire_calls:0});
  }

  // Call 1: ordinary fixture. Calls 2 and 3: identical 262,144-byte bodies.
  digests.push(parity(await post(body,{Origin:'http://127.0.0.1:8765'}))); await count(w,1);
  for(const [i,ch] of [false,true].entries()) {
    const before=w.values('framing').length;
    digests.push(parity(await post(exact,{},ch))); await count(w,2+i);
    const framing=ch?[null,'chunked']:[String(limit),null];
    eq(w.values('framing').slice(before),[framing],'Boundary framing at HTTP receiver');
    eq(w.values('input-hash').at(-1),sha(source),'Boundary altered the source');
    boundaries.push({bytes:limit,mode:ch?'chunked':'content-length',http:200,wire_calls:1});
  }

  // Call 4: the exact noncompilable control through real HTTP and real MCP.
  const ctrl=await post(JSON.stringify({source:control})); await count(w,4);
  eq(w.values('input-hash').at(-1),sha(control),'Directive lost before MCP dispatch');
  eq(ctrl.status,200); keys(ctrl.body,['analysis','trace']); trace(ctrl.body.trace,'ok');
  const actual=ctrl.body.analysis;
  eq(Object.keys(actual).sort(),Object.keys(controlRef).sort()); eq(actual.candidates.length,6);
  let controlDiff=0;
  actual.candidates.forEach((x,i)=>{
    const {score,...fields}=x, {score:ref,...expected}=controlRef.candidates[i];
    eq(fields,expected,'Directive control: non-score fields of candidate '+(i+1));
    ok([score,ref].every(s=>Number.isFinite(s)&&s>=0&&s<=1)); eq(x.flag,score>=0.650);
    const delta=Math.abs(score-ref); ok(delta<=tol); controlDiff=Math.max(controlDiff,delta);
  });
  maxDiff=Math.max(maxDiff,controlDiff); digests.push(jhash(actual));
  eq(w.values('wire-result'),digests,'HTTP changed the full MCP analysis object');

  console.log('3/4 Checking upstream errors and the real 15-second deadline ...');
  // Call 5: turn one actual upstream reply into a tool error.
  let r=await post(body); eq(r.status,502); keys(r.body,['error','trace']);
  ok(['MCP_BAD_RESULT','MCP_TOOL_FAILED'].includes(r.body.error)); trace(r.body.trace,'tool_error');
  await count(w,5); eq(w.values('error-injected').length,1);

  // Call 6: withhold one actual upstream reply. No retry should appear on the wire.
  const started=performance.now(); r=await post(body); externalMs=Math.round(performance.now()-started);
  eq(r.status,504); keys(r.body,['error','trace']); eq(r.body.error,'MCP_TIMEOUT'); trace(r.body.trace,'timeout');
  observedMs=r.body.trace.elapsedMs; eq(c.tool_timeout_ms,15000);
  ok(observedMs>=14500&&observedMs<22000&&externalMs>=14500&&externalMs<23000,'Unexpected timeout duration');
  await count(w,6); eq(w.values('reply-dropped').length,1);

  console.log('4/4 Checking in-flight shutdown, child exit and disconnected HTTP behavior ...');
  // Call 7: stop accepting connections while a successful result is still in flight.
  const inflight=post(body); inflight.catch(()=>{});
  await w.wait(()=>w.values('result-held').length===1); await count(w,7);
  w.cmd('shutdown'); await until(portClosed,'listener stop during active request');
  w.cmd('release'); digests.push(parity(await inflight)); await exited(w,0);
  eq(w.values('wire-result'),digests); eq(w.values('call'),Array(7).fill(pid));
  eq(w.values('input-hash'),[source,source,source,control,source,source,source].map(sha));
  eq(traces.length,7); ok(await portClosed());

  const loss=launch('loss'); await ready(loss); loss.cmd('disconnect-tool');
  await loss.wait(()=>loss.values('disconnected').length===1);
  await until(async()=>{
    const h=await health(); if(h.status===200)return false;
    eq(h,{status:503,body:{status:'unavailable',ready:false}}); return true;
  },'unavailable health');
  eq(await post(body),{status:503,body:{error:'MCP_UNAVAILABLE'}}); await count(loss,0);
  loss.cmd('shutdown'); await exited(loss,0); ok(await portClosed());

  for(const z of workers)
    ok(![source,directive,'PRIVATE_FAULT_CANARY'].some(s=>(z.err+z.out).includes(s)),'Private text in diagnostics');
  checkFrozen();
  const report={status:'STAGE3_HOST_PARITY_PASS',utc:new Date().toISOString(),node:process.version,
    verifier_sha256:sha(fs.readFileSync(me)),fixture_sha256:sha(source),frozen_sha256_before_and_after:hashes,
    score_tolerance:tol,max_abs_score_difference:maxDiff,ordered_candidates:6,category_counts:{FC:1,AU:3,PU:1,AE:1},
    successful_fixture_requests:5,successful_saved_ui_requests:4,accepted_boundaries:boundaries,
    text_only_control:{directive,source_sha256:sha(control),http:200,wire_calls:1,matching_candidates:6,
      max_abs_score_difference:controlDiff,shifted_lines_verified:true},
    complete_wire_result_matches:digests.length,strict_http_rejections:cases,tool_error_http:502,timeout_http:504,
    disconnected_http:503,timeout_config_ms:15000,timeout_trace_ms:observedMs,timeout_http_ms:externalMs,
    lifecycles:workers.map(z=>({probe:z.mode,child_pid:z.values('pid')[0],discoveries:z.values('list').length,
      tool_calls:z.values('call').length,exit_code:z.exit.code,child_exit_verified:true})),
    call_counts_checked_per_request:true,health_tool_calls:0,retries:0,discovery_before_listen:true,
    fixed_port_conflict_rejected:true,bad_schema_rejected:true,active_request_drained:true,port_released:true,
    fault_method:'Verifier-only SDK reply alteration/withholding; real transport close for disconnect.',
    shutdown_method:'Invoked installed SIGINT handler through verifier IPC; observed HTTP drain and both process exits.',
    traces,test_dataset_opened:false};

  const tmp=dest+'.'+randomUUID()+'.tmp';
  fs.writeFileSync(tmp,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  try{fs.linkSync(tmp,dest);}finally{fs.unlinkSync(tmp);}
  console.log('STAGE3_HOST_PARITY_PASS | 6 ordered candidates | all four categories | max score delta '+maxDiff);
  console.log('Main backend: 1 discovery | 1 child | 7 calls for 7 dispatched requests | timeout '+observedMs+' ms');
  console.log('262144 bytes: declared PASS | chunked PASS | #error control: PASS (6 candidates)');
  console.log('Report: '+dest);
}

if(process.argv[2]==='worker') {
  process.on('message',cmd=>{if(cmd==='barrier')process.send({type:'barrier'});});
  await worker(process.argv[3]);
} else {
  try {await verify();}
  catch(e) {process.exitCode=1; console.error('STAGE3 GATE STOPPED:',e.message);}
  finally {
    for(const w of workers) if(!w.exit) {
      if(w.p.connected) {w.p.send('shutdown');w.p.send('release');}
      try{await until(()=>w.exit,'cleanup',20000);}catch{w.p.kill();}
    }
  }
}
