import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { readFile } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { SNAPSHOT_LIMIT, SNAPSHOT_TTL_MS } from './github/snapshot-store.mjs';
import { verifySourceResource, MAX_SOURCE_BYTES } from './github/source-integrity.mjs';

const owner='Emad-salman', repo='sevc-mcp-demo', branch='main', repository=`${owner}/${repo}`;
const tools=['get_file_contents','get_repository_tree','list_branches'];
const opts={timeout:15000};
const root=new URL('../../',import.meta.url);
const pinHash='5baae05c73f7c5b2a57f9b78929ebe3f945bb766b186eb9d0cc2648d738fce59';
const discoveryHash='ba55c29b4441eca27f34ae772a870a167f908aaa3abef88219799d70d32be32f';
const exeHash='69f1ad367f0404e6e193520b18821f49e7d6eb4a3dfad8288cc6b12ca826a3e4';
const oid=s=>typeof s==='string' && /^[0-9a-f]{40}$/.test(s);
const ext=/\.(?:c|h|cc|hh|cpp|hpp|cxx|hxx)$/i;
function need(v,code) { if(!v) throw Error(code); }
async function pinned(relative,expected) {
  const b=await readFile(new URL(relative,root));
  need(createHash('sha256').update(b).digest('hex')===expected,'FROZEN_INPUT_CHANGED');
  return b;
}
function json(r) {
  if(r.structuredContent!=null) return r.structuredContent;
  need(r.content?.length===1 && r.content[0].type==='text','UNKNOWN_JSON_ENVELOPE');
  try { return JSON.parse(r.content[0].text); } catch { throw Error('INVALID_TOOL_JSON'); }
}
function complete(o) {
  for(const k of ['truncated','partial','incomplete'])
    need(o?.[k]===undefined || o[k]===false,'INCOMPLETE_RESPONSE');
}

// Hash immediate entries. Git uses raw object IDs and sorts directory names
// as if they ended in '/'. No filesystem checkout or Git command is used.
function directoryId(rows) {
  const seen=new Set();
  const modes={tree:['040000','40000'],blob:['100644','100755','120000'],commit:['160000']};
  const parts=rows.map(e=>{
    need(typeof e?.path==='string' && e.path.length && e.path.isWellFormed() &&
         !/[\/\\\u0000-\u001f\u007f]/u.test(e.path) && !['.','..'].includes(e.path) &&
         !seen.has(e.path) && oid(e.sha) && Object.hasOwn(modes,e.type) &&
         modes[e.type].includes(e.mode),'INVALID_TREE_ENTRY');
    complete(e); seen.add(e.path);
    return {key:Buffer.from(e.path+(e.type==='tree'?'/':'')),
      data:Buffer.concat([Buffer.from(`${e.mode.replace(/^0+/,'')} ${e.path}\0`),
                          Buffer.from(e.sha,'hex')])};
  }).sort((a,b)=>Buffer.compare(a.key,b.key));
  const raw=Buffer.concat(parts.map(x=>x.data));
  return createHash('sha1').update(`tree ${raw.length}\0`,'ascii').update(raw).digest('hex');
}

function verifiedFile(reply,entry) {
  const views=[];
  function inspect(blocks) {
    need(Array.isArray(blocks) && blocks.every(b=>['text','resource'].includes(b?.type)),
         'UNSUPPORTED_FILE_BLOCK');
    const resources=blocks.filter(b=>b.type==='resource');
    need(resources.length===1,'EXPECTED_ONE_EMBEDDED_FILE');
    for(const b of blocks) {
      complete(b);
      if(b.type==='text') {
        need(typeof b.text==='string','INVALID_FILE_STATUS');
        for(const m of b.text.matchAll(/\bSHA(?:-?1)?\s*[:=]\s*([0-9a-f]{40})\b/gi))
          need(m[1].toLowerCase()===entry.sha,'FILE_STATUS_SHA_MISMATCH');
      }
    }
    views.push(verifySourceResource(entry,resources[0].resource));
  }
  complete(reply);
  if(reply.structuredContent!=null) {
    const s=reply.structuredContent;
    complete(s); complete(s.result);
    inspect(Array.isArray(s)?s:s.content??s.result?.content);
  }
  if(reply.content!=null) {
    need(Array.isArray(reply.content) &&
         reply.content.every(b=>['text','resource'].includes(b?.type)),'UNSUPPORTED_FILE_BLOCK');
    for(const b of reply.content) complete(b);
    if(reply.content.some(b=>b.type==='resource')) inspect(reply.content);
  }
  need(views.length && views.every(v=>v.source===views[0].source),'NO_AGREEING_FILE_VIEW');
  return views[0];
}

// analysisClient is the already-connected Stage 3 client. Its owner closes it.
// The token is an in-memory argument; never assign it to process.env.
export async function connectGithubSource({token,analysisClient}) {
  need(typeof token==='string' && token.length>0,'GITHUB_TOKEN_REQUIRED');
  need(analysisClient?.ready && typeof analysisClient.analyze==='function','SEVC_UNAVAILABLE');
  const manifest=JSON.parse(await pinned('reports/stage4d-verified-pins.json',pinHash));
  const discovery=JSON.parse(await pinned('reports/stage4b-github-discovery.json',discoveryHash));
  const exe='tools/github-mcp/v2.3.0/github-mcp-server.exe';
  await pinned(exe,exeHash);
  need(manifest.status==='STAGE4D_PIN_ENROLLMENT_PASS' &&
       manifest.owner===owner && manifest.repo===repo && manifest.branch===branch &&
       manifest.pins.length===2 && isDeepStrictEqual(manifest.production_tools,tools),
       'ENROLLMENT_INVALID');
  const pins=new Map(manifest.pins.map(p=>[p.commitSha,p.rootTreeSha]));
  need(pins.size===2 && [...pins].every(([c,t])=>oid(c)&&oid(t)&&c!==t),'INVALID_PINS');

  const gh=new Client({name:'sevc-github-source',version:'1.0.0'});
  const transport=new StdioClientTransport({
    command:fileURLToPath(new URL(exe,root)),
    args:['stdio','--read-only','--tools',tools.join(',')],
    env:{GITHUB_PERSONAL_ACCESS_TOKEN:token},stderr:'ignore'
  });
  token=undefined;
  const live=new Map(); // One shared pool across both pins, not 32 per revision.
  let ready=false;
  gh.onclose=()=>{ready=false; live.clear();};
  try {
    await gh.connect(transport,opts);
    const listing=await gh.listTools({},opts);
    need(!listing.nextCursor &&
         isDeepStrictEqual(listing.tools.map(t=>t.name).sort(),tools),'TOOL_ALLOWLIST_MISMATCH');
    for(const t of listing.tools) {
      const actual={inputSchema:t.inputSchema,outputSchema:t.outputSchema??null,
                    readOnlyHint:t.annotations?.readOnlyHint??null};
      need(isDeepStrictEqual(JSON.parse(JSON.stringify(actual)),discovery.schemas[t.name]),
           'GITHUB_SCHEMA_CHANGED');
    }
    ready=true;
  } catch(e) { await gh.close().catch(()=>{}); throw e; }

  function prune() {
    const t=performance.now();
    for(const [id,s] of live) if(t>=s.deadline) live.delete(id);
  }
  function snapshot(id) {
    prune(); const s=live.get(id); need(s,'SNAPSHOT_EXPIRED_OR_UNKNOWN'); return s;
  }
  async function call(name,args,id,trace) {
    need(ready,'GITHUB_UNAVAILABLE');
    const start=performance.now();
    let outcome='error';
    try {
      const r=await gh.callTool({name,arguments:{owner,repo,...args}},opts);
      need(!r.isError,'GITHUB_TOOL_ERROR');
      outcome='ok'; return r;
    } finally {
      trace.push({requestId:id,server:'github',tool:name,outcome,
                  elapsedMs:Math.round(performance.now()-start)});
    }
  }
  async function readDir(ref,expectedRoot,id,trace) {
    let t=json(await call('get_repository_tree',{tree_sha:ref,recursive:false},id,trace));
    if(!Array.isArray(t?.tree) && t?.result) t=t.result;
    need(t?.owner?.toLowerCase()===owner.toLowerCase() && t.repo===repo &&
         t.tree_sha===ref && t.recursive===false && t.truncated===false &&
         Array.isArray(t.tree) && (t.count==null || t.count===t.tree.length),'INVALID_TREE_REPLY');
    need(t.sha===ref || t.sha===expectedRoot,'UNEXPECTED_REPORTED_SHA');
    // A commit echo may pass the preceding check. It cannot pass this one.
    need(directoryId(t.tree)===expectedRoot,'TREE_HASH_MISMATCH');
    return t.tree;
  }
  function remember(s,dir,rows) {
    const dirs=[], files=[];
    for(const e of rows) {
      const path=dir?`${dir}/${e.path}`:e.path;
      if(e.type==='tree') { dirs.push(path); s.dirs.set(path,e.sha); continue; }
      if(e.type!=='blob' || !['100644','100755'].includes(e.mode) || !ext.test(path)) continue;
      if(e.size!==undefined) {
        need(Number.isSafeInteger(e.size) && e.size>=0,'INVALID_TREE_SIZE');
        if(e.size===0 || e.size>MAX_SOURCE_BYTES) continue;
      }
      s.files.set(path,Object.freeze({...e,path}));
      files.push(Object.freeze({path,sizeBytes:e.size??null}));
    }
    s.listings.set(dir,Object.freeze({directories:Object.freeze(dirs),files:Object.freeze(files)}));
  }
  async function mainTip() {
    const id=randomUUID(), trace=[];
    const j=json(await call('list_branches',{},id,trace));
    const rows=Array.isArray(j)?j:j?.branches??j?.items??j?.result;
    need(Array.isArray(rows),'BAD_BRANCH_LIST');
    const b=rows.filter(x=>x.name===branch);
    need(b.length===1,'MAIN_NOT_UNIQUE');
    const ids=[b[0].sha,b[0].commit?.sha].filter(x=>x!=null);
    need(ids.length && ids.every(x=>oid(x)&&x===ids[0]),'INVALID_BRANCH_TIP');
    return {repository,branch,commitSha:ids[0],enrolled:pins.has(ids[0]),trace};
  }
  async function openSnapshot(commitSha) {
    const expected=pins.get(commitSha);
    need(expected,'UNVERIFIED_REVISION'); // No MCP call for an unknown commit.
    prune(); need(live.size<SNAPSHOT_LIMIT,'SNAPSHOT_CAPACITY');
    const trace=[], rows=await readDir(commitSha,expected,randomUUID(),trace);
    const s={commitSha,dirs:new Map([['',expected]]),files:new Map(),listings:new Map()};
    remember(s,'',rows);
    prune(); need(live.size<SNAPSHOT_LIMIT,'SNAPSHOT_CAPACITY'); // Concurrent opens.
    let snapshotId; do { snapshotId=randomUUID(); } while(live.has(snapshotId));
    s.deadline=performance.now()+SNAPSHOT_TTL_MS;
    live.set(snapshotId,s);
    return {snapshotId,branch,commitSha,trace};
  }
  async function listDirectory(snapshotId,directory='') {
    const s=snapshot(snapshotId), ref=s.dirs.get(directory);
    need(ref,'DIRECTORY_NOT_LISTED');
    const trace=[];
    if(!s.listings.has(directory)) {
      const rows=await readDir(ref,ref,randomUUID(),trace);
      snapshot(snapshotId); remember(s,directory,rows);
    }
    return {commitSha:s.commitSha,directory,...s.listings.get(directory),trace};
  }
  async function analyzeFile(snapshotId,path) {
    const s=snapshot(snapshotId), entry=s.files.get(path);
    need(entry,'FILE_NOT_LISTED');
    need(analysisClient.ready,'SEVC_UNAVAILABLE');
    const id=randomUUID(), trace=[];
    try {
      const r=await call('get_file_contents',{path,sha:s.commitSha},id,trace);
      const v=verifiedFile(r,entry);
      snapshot(snapshotId); // Expiry during fetch/verification blocks dispatch.
      const {analysis,trace:ev}=await analysisClient.analyze(v.source);
      need(ev?.server==='sevc-analysis' && ev.tool==='analyze_source' && ev.outcome==='ok' &&
           Number.isSafeInteger(ev.elapsedMs) && ev.elapsedMs>=0,'INVALID_SEVC_TRACE');
      // Use one host request ID; tool, outcome and duration come from the real client.
      trace.push({requestId:id,server:ev.server,tool:ev.tool,outcome:ev.outcome,elapsedMs:ev.elapsedMs});
      return {provenance:{repository,branch,commitSha:s.commitSha,path,blobSha:v.blobSha,
                          byteLength:v.byteLength,sourceSha256:v.sourceSha256},analysis,trace};
    } catch(e) {
      const ev=e?.trace;
      if(ev?.server==='sevc-analysis' && ev.tool==='analyze_source' &&
         ['error','timeout','unavailable'].includes(ev.outcome) && Number.isFinite(ev.elapsedMs))
        trace.push({requestId:id,server:ev.server,tool:ev.tool,outcome:ev.outcome,elapsedMs:ev.elapsedMs});
      // Preserve the Stage 3 client's status/code. Never expose raw exceptions over HTTP.
      if(e instanceof Error) e.hostTrace=trace;
      throw e;
    }
  }
  return Object.freeze({mainTip,openSnapshot,listDirectory,analyzeFile,
    get ready(){return ready;},
    async close(){ready=false; live.clear(); await gh.close();}
  });
}
