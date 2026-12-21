// Local component check, not the HTTP gate. Run with the backend's SDK constructor.
// The wire tap is confined to THIS verifier process. Neither child nor core is edited.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createHash,randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import {connectAnalysisClient,AnalysisClientError,TOOL_TIMEOUT_MS} from '../../apps/backend/analysis-client.mjs';

const path = name => fileURLToPath(new URL('../../'+name,import.meta.url));
const read = name => fs.readFileSync(path(name));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const json = name => JSON.parse(read(name).toString('utf8'));
const jhash = value => sha(JSON.stringify(value));
const eq=assert.deepStrictEqual;
const lock='apps/backend/package-lock.json', server='servers/sevc-analysis/server.mjs';
const fixture='baseline/parity_report.json', component='apps/backend/analysis-client.mjs';
const out=path('reports/stage3-analysis-client.json');

function checkTrace(t,outcome) {
  eq(Object.keys(t).sort(),['elapsedMs','outcome','requestId','server','tool']);
  eq([t.server,t.tool,t.outcome],['sevc-analysis','analyze_source',outcome]);
  assert.match(t.requestId,/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  assert.ok(Number.isInteger(t.elapsedMs) && t.elapsedMs>=0);
}
function compare(analysis,ref) {
  eq(Object.keys(analysis),['candidates']);
  eq(analysis.candidates.length,6);
  let worst=0;
  for (const [i,c] of analysis.candidates.entries()) {
    const r=ref.fixture_comparisons[i];
    eq([c.id,c.category,c.trigger,c.lineNumber,c.lineIndex],
       [r.id,r.category,r.trigger,r.line,r.line-1],'candidate identity/order/location');
    eq(jhash(c.slice),r.slice_sha256,'slice order, roles or text');
    eq(jhash(c.tokens),r.tokens_sha256,'full tokens');
    eq(jhash(c.ids),r.visible_ids_sha256,'visible IDs');
    eq(c.flag,r.flag,'verdict');
    const diff=Math.abs(c.score-r.core_score);
    assert.ok(diff<=1e-5,'score outside Stage 2 tolerance');
    worst=Math.max(worst,diff);
  }
  return worst;
}

// Observe actual JSON-RPC sends without storing params or result payloads. For two
// fault probes only, change/drop the response AFTER the real child sends it.
function observe(T) {
  const send=T.prototype.send, counts={list:0,call:0}, sockets=new Set(), faults=new Map();
  let tap, oldCallback, mode='normal', altered=0, dropped=0;
  T.prototype.send=function(message,...rest) {
    if(message.method==='tools/list') counts.list++;
    if(message.method==='tools/call') {
      counts.call++; sockets.add(this);
      if(mode!=='normal') {
        if(!tap) {
          tap=this; oldCallback=this.onmessage;
          assert.equal(typeof oldCallback,'function','Missing SDK response handler');
          this.onmessage=function(reply,...extra) {
            if(faults.has(reply.id) && Object.hasOwn(reply,'result')) {
              const action=faults.get(reply.id); faults.delete(reply.id);
              if(action==='drop') { dropped++; return; }
              altered++;
              const result={...reply.result,isError:true,content:[{type:'text',text:'private-upstream-canary'}]};
              delete result.structuredContent;
              return oldCallback.call(this,{...reply,result},...extra);
            }
            return oldCallback.call(this,reply,...extra);
          };
        }
        faults.set(message.id,mode);
      }
    }
    return send.call(this,message,...rest);
  };
  return {counts,sockets,set mode(v){mode=v;},get altered(){return altered;},get dropped(){return dropped;},
    restore(){T.prototype.send=send;if(tap)tap.onmessage=oldCallback;}
  };
}

export async function verify(StdioTransport) {
  assert.ok(!fs.existsSync(out),'A component report already exists. Refusing to overwrite it.');
  eq(sha(read(lock)),'2c7b0665c4f0693202aa2ec15b9f808bad4b80c03678e20c7ffffd7e22f1031c');
  const ref=json('reports/stage2-mcp-stdio.json');
  eq(ref.status,'STAGE2_MCP_STDIO_PASS'); eq(ref.test_dataset_opened,false);
  eq(sha(read(server)),ref.input_sha256[server]); eq(sha(read(fixture)),ref.input_sha256[fixture]);
  eq(ref.fixture_comparisons.length,6); eq(TOOL_TIMEOUT_MS,15000);
  const source=json(fixture).fixture_inputs.program.join('\n');
  eq(sha(source),ref.saved_ui_program_sha256);
  const wire=observe(StdioTransport), traces=[];
  let link, transport, pid, worst=0, timeoutMs;
  try {
    link=await connectAnalysisClient();
    assert.equal(link.ready,true); eq(wire.counts,{list:1,call:0});
    console.log('1/3 Startup discovery verified. Sending the saved fixture twice ...');
    for(let i=1;i<=2;i++) {
      const {analysis,trace}=await link.analyze(source);
      checkTrace(trace,'ok'); traces.push(trace);
      worst=Math.max(worst,compare(analysis,ref));
      eq(wire.sockets.size,1); transport=[...wire.sockets][0];
      if(i===1) {pid=transport.pid;assert.ok(Number.isInteger(pid)&&pid>0,'Missing child PID');}
      eq(transport.pid,pid); eq(wire.counts,{list:1,call:i});
    }
    console.log('2/3 Same child and matching findings. Checking tool failure and the 15 s deadline ...');
    for(const [mode,status,outcome] of [['tool-error',502,'tool_error'],['drop',504,'timeout']]) {
      wire.mode=mode;
      const count=wire.counts.call;
      await assert.rejects(link.analyze(source),e=>{
        assert.ok(e instanceof AnalysisClientError);
        eq(e.status,status); checkTrace(e.trace,outcome); traces.push(e.trace);
        assert.ok(!e.message.includes('private-upstream-canary'),'Upstream text leaked');
        if(status===504) {
          timeoutMs=e.trace.elapsedMs;
          // Allow scheduling jitter on Windows; the configured timeout is exactly 15,000 ms.
          assert.ok(timeoutMs>=14500 && timeoutMs<22000,'Unexpected deadline measurement: '+timeoutMs);
        }
        return true;
      });
      eq(wire.counts.call,count+1,'A submission was retried or skipped');
    }
    eq(wire.altered,1); eq(wire.dropped,1); eq(new Set(traces.map(t=>t.requestId)).size,4);
    eq(transport.pid,pid); eq(wire.sockets.size,1);
    wire.mode='normal';
    await transport.close(); // Deliberate connection loss, only this verifier's own child.
    for(let i=0;i<30 && link.ready;i++) await sleep(100);
    eq(link.ready,false);
    await assert.rejects(link.analyze(source),e=>e instanceof AnalysisClientError && e.status===503);
    eq(wire.counts,{list:1,call:4},'Unexpected discovery, retry or post-close call');
  } finally {
    try { if(link) await link.close(); } finally { wire.restore(); }
  }
  const report={status:'STAGE3_ANALYSIS_CLIENT_PASS',utc:new Date().toISOString(),transport:'stdio',
    node:process.version,child_pid_during_check:pid,distinct_child_connections:wire.sockets.size,
    tools_list_messages:wire.counts.list,tools_call_messages:wire.counts.call,
    normal_fixture_calls:2,ordered_candidates_per_fixture:6,max_abs_diff_vs_stage2_core:worst,
    fault_injection:'Client verifier only: changed one real reply to a tool error, withheld one real reply.',
    error_statuses_checked:[502,504,503],tool_timeout_ms:TOOL_TIMEOUT_MS,observed_timeout_ms:timeoutMs,
    server_sha256:sha(read(server)),backend_lock_sha256:sha(read(lock)),analysis_client_sha256:sha(read(component)),
    traces,http_server_started:false,test_dataset_opened:false,stage3_http_parity:'pending'};
  const tmp=out+'.'+randomUUID()+'.tmp';
  fs.writeFileSync(tmp,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  try {fs.linkSync(tmp,out);} finally {fs.unlinkSync(tmp);}
  console.log('3/3 STAGE3_ANALYSIS_CLIENT_PASS | 1 discovery | 1 child | 2 matching fixture calls');
  console.log('Tool error: 502 | Timeout: 504 ('+timeoutMs+' ms) | Disconnected: 503 | No retries');
  console.log('Max score difference:',worst,'| analysis-client.mjs SHA-256:',report.analysis_client_sha256);
  console.log('Report:',out,'| HTTP verification pending');
}
