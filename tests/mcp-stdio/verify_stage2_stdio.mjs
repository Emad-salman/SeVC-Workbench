// Install here: SeVC_MCP/tests/mcp-stdio/verify_stage2_stdio.mjs
// Client and server are separate Node processes. No dataset directory is used.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const root = fileURLToPath(new URL('../../', import.meta.url));
const abs = p => path.join(root, p);
const sha = b => createHash('sha256').update(b).digest('hex');
const hash = p => sha(fs.readFileSync(abs(p)));
const json = p => JSON.parse(fs.readFileSync(abs(p), 'utf8'));
const jhash = x => sha(JSON.stringify(x));
const eq = assert.deepStrictEqual;
const S = 'servers/sevc-analysis/', C = 'packages/analysis-core/', T = 'tests/mcp-stdio/';
const W = 'artifacts/model/model_weights.json', F = 'baseline/parity_report.json';
const A = 'reports/stage1-core-parity.json', H = 'baseline/vuln-slicer-kfu.html';
const out = abs('reports/stage2-mcp-stdio.json'), tol = 1e-5;
const toolName = 'analyze_source';

function verifySchema(schema) {
  assert.ok(schema, 'Missing inputSchema');
  eq(schema.type, 'object');
  eq(Object.keys(schema.properties || {}), ['source']);
  eq(schema.properties.source.type, 'string');
  eq(schema.required, ['source']);
  eq(schema.additionalProperties, false, 'Schema does not reject extra fields');
}

function equalFindingSets(actual, expected, label) {
  assert.ok(actual && typeof actual === 'object', label + ': missing structuredContent');
  // JSON is the wire contract; prototype differences between SDK and plain objects do not matter.
  const wire = JSON.parse(JSON.stringify(actual));
  eq(Object.keys(wire).sort(), Object.keys(expected).sort(), label + ': result fields');
  assert.ok(Array.isArray(wire.candidates), label + ': candidate list missing');
  eq(wire.candidates.length, expected.candidates.length, label + ': candidate count');
  return wire.candidates.map((c, i) => {
    const { score, ...fields } = c;
    const { score: direct, ...reference } = expected.candidates[i];
    // Includes ID/order, category, trigger, zero- and one-based line numbers,
    // each slice's ordered (line, role, raw, clean), full tokens, IDs and boolean flag.
    eq(fields, reference, label + ': non-score fields, candidate ' + (i+1));
    for (const s of [score,direct]) assert.ok(Number.isFinite(s) && s >= 0 && s <= 1);
    eq(typeof c.flag, 'boolean');
    eq(c.flag, score >= 0.650, label + ': frozen threshold');
    const diff = Math.abs(score-direct);
    assert.ok(diff <= tol, label + ': candidate ' + c.id + ' score difference ' + diff);
    return {id:c.id, category:c.category, trigger:c.trigger, line:c.lineNumber,
      slice:c.slice.map(l=>[l.lineNumber,l.role]), slice_sha256:jhash(c.slice),
      tokens_sha256:jhash(c.tokens), visible_ids_sha256:jhash(c.ids),
      core_score:direct, mcp_score:score, abs_diff:diff, flag:c.flag};
  });
}

async function verify() {
  assert.ok(!fs.existsSync(out), 'Existing Stage 2 report will not be overwritten');
  const stage1 = json(A);
  eq(stage1.status, 'STAGE1_CORE_PARITY_PASS');
  eq(stage1.test_dataset_opened, false);
  const pins = {
    [S+'server.mjs']:'f26c34d35a3bf9224c389aa5ef05f527086c52e3f116fd6927c83dca231334b3',
    [S+'package-lock.json']:'0b981a1291b4acad05e2717662b386f8dd3cba7716aad3f65d3bd1a215a298fd',
    [W]:'8126fd7e86c593c3122aff46b7d73a2a723c753db10ff7614c130a03f665fc9a'
  };
  for (const f of [H,F,...['index','slicing','scoring','normalization'].map(n=>C+n+'.mjs')])
    pins[f]=stage1.input_sha256[f];
  const evidenceFiles = [...Object.keys(pins), A, T+'verify_stage2_stdio.mjs', T+'package-lock.json'];
  const hashes = () => Object.fromEntries(evidenceFiles.map(f=>[f,hash(f)]));
  const before = hashes();
  for (const [f,h] of Object.entries(pins)) eq(before[f],h,'Frozen input mismatch: '+f);
  eq(json(T+'package-lock.json').packages['node_modules/@modelcontextprotocol/client'].version,'2.4.0');
  const fx=json(F).fixture_inputs;
  eq(jhash(fx), stage1.fixture_inputs_sha256, 'Saved fixture inputs changed');
  assert.ok(Array.isArray(fx.program) && fx.program.every(l=>typeof l==='string'));
  const source=fx.program.join('\n');
  const {createAnalyzer} = await import(pathToFileURL(abs(C+'index.mjs')).href);
  const direct = createAnalyzer(json(W)); // independent reference; not sent to the server
  const expected = direct.analyzeSource(source);
  const anchors = [[1,'AU','local[2]',2],[2,'FC','memcpy()',4],[3,'AU','local[0]',6],
                   [4,'PU','*data',6],[5,'AU','local[0]',8],[6,'AE','] + 1',8]];
  eq(expected.candidates.map(c=>[c.id,c.category,c.trigger,c.lineNumber]), anchors);

  const readRoots = [S,C,W,'package.json','packages/package.json','servers/package.json'];
  const transport = new StdioClientTransport({
    command:process.execPath, cwd:abs(S), stderr:'inherit',
    args:['--permission',...readRoots.map(p=>'--allow-fs-read='+abs(p)),abs(S+'server.mjs')],
    env:{NODE_OPTIONS:'',NODE_PATH:''}
  });
  const client = new Client({name:'sevc-stage2-verifier',version:'1.0.0'});
  const trace=[], protocolErrors=[];
  client.onerror = error => protocolErrors.push(error.message);
  const call = async args => client.callTool({name:toolName,arguments:args});
  async function checkedCall(input, reference, label) {
    const r=await call({source:input});
    assert.notEqual(r.isError,true,label+': '+(r.content?.[0]?.text || 'tool error'));
    const rows=equalFindingSets(r.structuredContent,reference,label);
    const flagged=rows.filter(x=>x.flag).length;
    assert.ok(r.content?.some(b=>b.type==='text' &&
      b.text==='Candidate slices: '+rows.length+'; flagged: '+flagged+'.'),label+': summary mismatch');
    trace.push({operation:'tools/call',name:toolName,fixture:label,candidates:rows.length});
    return rows;
  }
  let schema, rows, guardRows;
  try {
    console.log('Connecting the official MCP client to server.mjs over stdio ...');
    await client.connect(transport);
    trace.push({operation:'connect',transport:'stdio'});
    const listing=await client.listTools();
    eq(listing.tools.map(t=>t.name),[toolName],'Expected exactly one tool');
    schema=listing.tools[0].inputSchema;
    verifySchema(schema);
    trace.push({operation:'tools/list',tools:[toolName]});
    console.log('Advertised tool:',toolName,'| input schema:',JSON.stringify(schema));

    // Actual negative calls: a timeout, crash, or arbitrary exception is never a pass.
    for (const [label,args] of [
      ['missing source',{}],['non-string source',{source:42}],
      ['extra path',{source:'',path:'unused.c'}],['extra URL',{source:'',url:'unused'}],
      ['extra command',{source:'',command:'unused'}]
    ]) {
      let rejection;
      try {
        const r=await call(args);
        assert.equal(r.isError,true,'Invalid arguments were accepted: '+label);
        const msg=(r.content||[]).filter(b=>b.type==='text').map(b=>b.text).join(' ');
        assert.match(msg,/invalid|validat|required|expected|unrecognized|additional propert|unknown key/i,
                     'Expected a validation error for '+label+', got: '+msg);
        rejection='tool validation error';
      } catch(e) {
        if(e.code!==-32602) throw e;
        rejection='JSON-RPC invalid params';
      }
      trace.push({operation:'tools/call',name:toolName,input:label,rejection});
    }
    rows=await checkedCall(source,expected,'saved UI program');
    const counts=Object.fromEntries(['FC','AU','PU','AE'].map(k=>[k,rows.filter(r=>r.category===k).length]));
    eq(counts,{FC:1,AU:3,PU:1,AE:1});
    console.log('Saved UI fixture matched | 6 ordered candidates | FC=1 AU=3 PU=1 AE=1');

    // An ordinary C/C++ build would stop at this directive. The analyzer must still
    // process the literal lines. No compiler is launched, even for this control.
    const control='#error SEVC_NON_TEST_TEXT_ONLY\n'+source;
    const controlRef=direct.analyzeSource(control);
    eq(controlRef.candidates.map(c=>c.lineNumber),anchors.map(a=>a[3]+1));
    guardRows=await checkedCall(control,controlRef,'noncompilable text control');
  } finally {
    await client.close();
  }
  eq(protocolErrors,[],'Unexpected client/stdio protocol errors');
  eq(hashes(),before,'A verified file changed during the gate');
  const maxDiff=Math.max(...rows.map(r=>r.abs_diff),...guardRows.map(r=>r.abs_diff));
  const result={status:'STAGE2_MCP_STDIO_PASS',finished_utc:new Date().toISOString(),
    node:process.version,client_sdk:'2.4.0',server_sdk:'2.4.0',transport:'stdio',input_schema:schema,
    saved_ui_program_sha256:sha(source),category_counts:{FC:1,AU:3,PU:1,AE:1},
    score_abs_tolerance:tol,max_abs_score_difference:maxDiff,fixture_comparisons:rows,
    text_only_control:{directive:'#error SEVC_NON_TEST_TEXT_ONLY',matching_candidates:guardRows.length},
    server_permissions:{fs_read_allowlist:readRoots,fs_write:false,child_process:false,network:false},
    test_dataset_opened:false,baseline_and_core_unchanged:true,input_sha256:before,
    trace:[...trace,{operation:'close'}]};
  // Publish the completed report without replacing an earlier one.
  const tmp=out+'.'+randomUUID()+'.tmp';
  fs.writeFileSync(tmp,JSON.stringify(result,null,2)+'\n',{flag:'wx'});
  try { fs.linkSync(tmp,out); } finally { fs.unlinkSync(tmp); }
  console.log('STAGE2_MCP_STDIO_PASS | analyze_source | 6 saved UI candidates | all 4 categories');
  console.log('Maximum absolute score difference:',maxDiff);
  console.log('Strict input checks passed | text-only control passed | Test not opened');
  console.log('Report:',out);
}
verify().catch(e=>{console.error('STAGE2 VERIFICATION STOPPED:',e.stack||e);process.exitCode=1;});
