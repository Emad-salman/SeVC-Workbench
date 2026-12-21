// Stage 4 HTTP host; generated from the hash-verified Stage 3 handlers.
// Install as apps/backend/server.mjs. Stage 3 HTTP host; one verified MCP client.
import { createServer } from 'node:http';
import { connectAnalysisClient, AnalysisClientError, TOOL_TIMEOUT_MS } from './analysis-client.mjs';

const HOST = '127.0.0.1', PORT = 8765;
const AUTHORITY = HOST + ':' + PORT, ORIGIN = 'http://' + AUTHORITY;
const MAX_BODY = 256 * 1024;
const JSON_TYPE = /^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i;

class BadRequest extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}

function reply(res, status, body, headers = {}) {
  if (res.destroyed || res.writableEnded) return;
  const data = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...headers
  });
  res.end(data);
}

function checkOrigin(req) {
  const h = req.headersDistinct;
  if (h.host?.length !== 1 || h.host[0] !== AUTHORITY)
    throw new BadRequest(403, 'HOST_FORBIDDEN');
  if (h.origin && (h.origin.length !== 1 || h.origin[0] !== ORIGIN))
    throw new BadRequest(403, 'ORIGIN_FORBIDDEN');
  // A normal local CLI sends neither Origin nor Fetch Metadata.
  if (h['sec-fetch-site']?.some(v => v !== 'none' && v !== 'same-origin'))
    throw new BadRequest(403, 'ORIGIN_FORBIDDEN');
}

async function readJsonWire(req) {
  const h = req.headersDistinct;
  if (h['content-type']?.length !== 1 || !JSON_TYPE.test(h['content-type'][0]) ||
      (h['content-encoding'] && (h['content-encoding'].length !== 1 ||
        h['content-encoding'][0].toLowerCase() !== 'identity')))
    throw new BadRequest(415, 'EXPECTED_UTF8_JSON');

  const chunks = [];
  let size = 0;
  // Keep the socket writable when rejecting an oversized chunked upload with 413.
  for await (const chunk of req.iterator({destroyOnReturn: false})) {
    size += chunk.length;
    if (size > MAX_BODY) throw new BadRequest(413, 'BODY_TOO_LARGE');
    chunks.push(chunk);
  }

  let text, obj;
  try {
    text = new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks, size));
    obj = JSON.parse(text);
  } catch {
    throw new BadRequest(400, 'INVALID_JSON');
  }
  return {text, obj};
}

async function readSource(req) {
  const {text, obj} = await readJsonWire(req);
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj) ||
      Object.keys(obj).length !== 1 || !Object.hasOwn(obj, 'source') || typeof obj.source !== 'string')
    throw new BadRequest(400, 'EXPECTED_SOURCE_STRING');

  // JSON.parse keeps only the last duplicate key. After the shape check above,
  // a comma outside a JSON string proves the wire object had an extra member.
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted && ch === '\\') i++;
    else if (ch === '"') quoted = !quoted;
    else if (!quoted && ch === ',') throw new BadRequest(400, 'EXPECTED_SINGLE_SOURCE');
  }
  return obj.source; // Preserve the submitted text, including whitespace.
}

// Only these five fields leave the client as trace metadata.
function traceFields({requestId, server, tool, outcome, elapsedMs}) {
  return {requestId, server, tool, outcome, elapsedMs};
}

async function handle(req, res, link, isStopping) {
  try {
    checkOrigin(req);
    const health = req.url === '/api/health';
    if (!health && req.url !== '/api/analyze') throw new BadRequest(404, 'NOT_FOUND');
    const method = health ? 'GET' : 'POST';
    if (req.method !== method) {
      res.setHeader('Allow', method);
      throw new BadRequest(405, 'METHOD_NOT_ALLOWED');
    }
    if (Number(req.headers['content-length'] ?? 0) > MAX_BODY)
      throw new BadRequest(413, 'BODY_TOO_LARGE');
    if (health) {
      if (req.headers['transfer-encoding'] || Number(req.headers['content-length'] ?? 0) !== 0)
        throw new BadRequest(400, 'UNEXPECTED_BODY');
      const ready = link.ready && !isStopping();
      return reply(res, ready ? 200 : 503, {status: ready ? 'ok' : 'unavailable', ready});
    }

    const source = await readSource(req);
    if (res.destroyed) return;
    if (isStopping() || !link.ready) throw new AnalysisClientError(503, 'MCP_UNAVAILABLE');
    // Exactly one dispatch. The verified client owns the tool deadline and its error mapping.
    const {analysis, trace} = await link.analyze(source);
    reply(res, 200, {analysis, trace: traceFields(trace)});
  } catch (err) {
    // Unread/oversized bodies aren't needed. Do not retain them or reset the
    // socket before the HTTP error is sent. Close this connection after the reply.
    if (!req.readableEnded) { res.shouldKeepAlive = false; req.resume(); }
    if (err instanceof AnalysisClientError || err instanceof BadRequest) {
      const body = {error: err.code};
      if (err instanceof AnalysisClientError && err.trace) body.trace = traceFields(err.trace);
      reply(res, err.status, body);
    } else {
      reply(res, 500, {error: 'INTERNAL_ERROR'}); // No raw exceptions or request data.
    }
  }
}


import { randomUUID } from 'node:crypto';
import { SdkError, SdkErrorCode } from '@modelcontextprotocol/client';

const REPO = 'Emad-salman/sevc-mcp-demo';
const STATUS   = '/api/github/status';
const BRANCHES = '/api/github/branches';
const FILES    = '/api/github/files';
const ANALYZE  = '/api/github/analyze';
const PINS     = '/api/github/snapshots';
const routes = new Set([STATUS, BRANCHES, FILES, ANALYZE, PINS]);

// The four approved routes retain their contracts. The fifth is a small
// historical-selection route: main can truthfully point to B while the user
// explicitly opens enrolled A. It cannot enroll commits or override a handle.
const fields = new Map([
  [BRANCHES, [['repository'], ['page']]],
  [FILES,    [['snapshotId','directory'], []]],
  [ANALYZE,  [['snapshotId','path'], []]],
  [PINS,     [['repository','commitSha'], []]],
]);

function bad(status, code) { throw new BadRequest(status, code); }

async function readSelection(req, route) {
  const {text, obj} = await readJsonWire(req);
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj))
    bad(400,'EXPECTED_SELECTION_OBJECT');

  const [required, optional] = fields.get(route);
  const keys = Object.keys(obj);
  if (!required.every(k => Object.hasOwn(obj,k)) ||
      !keys.every(k => required.includes(k) || optional.includes(k)))
    bad(400,'INVALID_SELECTION_FIELDS');

  // Every supported payload is flat. JSON.parse collapses duplicate keys,
  // including escape-equivalent keys; count the wire members before use.
  let quoted = false, commas = 0;
  for (let i=0; i<text.length; i++) {
    const c=text[i];
    if (quoted && c==='\\') i++;
    else if (c==='"') quoted=!quoted;
    else if (!quoted && c===',') commas++;
  }
  if (commas+1 !== keys.length) bad(400,'DUPLICATE_OR_NESTED_FIELD');
  for (const k of keys) {
    if (k==='page') {
      if (!Number.isSafeInteger(obj.page) || obj.page<1) bad(400,'INVALID_PAGE');
    } else if (typeof obj[k]!=='string') bad(400,'EXPECTED_STRING_FIELD');
  }

  if (Object.hasOwn(obj,'repository')) {
    const r = obj.repository.toLowerCase();
    const slug = REPO.toLowerCase();
    if (r!==slug && r!==`https://github.com/${slug}` && r!==`https://github.com/${slug}/`)
      bad(403,'REPOSITORY_FORBIDDEN');
  }
  if (Object.hasOwn(obj,'commitSha') && !/^[0-9a-f]{40}$/.test(obj.commitSha))
    bad(400,'INVALID_COMMIT_SHA');
  if (Object.hasOwn(obj,'snapshotId') &&
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(obj.snapshotId))
    bad(400,'INVALID_SNAPSHOT_ID');

  for (const k of ['directory','path']) {
    if (!Object.hasOwn(obj,k)) continue;
    const s=obj[k];
    if (k==='directory' && s==='') continue; // Root directory.
    if (!s.isWellFormed() || /[\\\u0000-\u001f\u007f]/u.test(s) ||
        s.split('/').some(p=>!p || p==='.' || p==='..'))
      bad(400,'INVALID_REPOSITORY_PATH');
  }
  return obj;
}

const eventTools = new Map([
  ['github',new Set(['list_branches','get_repository_tree','get_file_contents'])],
  ['sevc-analysis',new Set(['analyze_source'])],
]);
const outcomes = new Set(['ok','error','timeout','unavailable','disconnected','tool_error']);

// Retain actual tool events and timings, correlating them to one HTTP request.
// No arguments, repository paths, source text or tool output enter the trace.
function addEvents(trace, events, requestId) {
  if (!Array.isArray(events) || events.length>8) bad(502,'INVALID_MCP_TRACE');
  for (const e of events) {
    if (!eventTools.get(e?.server)?.has(e.tool) || !outcomes.has(e.outcome) ||
        !Number.isSafeInteger(e.elapsedMs) || e.elapsedMs<0)
      bad(502,'INVALID_MCP_TRACE');
    trace.push({requestId,server:e.server,tool:e.tool,outcome:e.outcome,elapsedMs:e.elapsedMs});
  }
}

function publicError(e) {
  if (e instanceof BadRequest) return [e.status,e.code];
  if (e instanceof AnalysisClientError) {
    switch (e.status) {
      case 400: return [400,'INVALID_ANALYSIS_INPUT'];
      case 503: return [503,'SEVC_UNAVAILABLE'];
      case 504: return [504,'SEVC_TIMEOUT'];
      default:  return [502,'SEVC_TOOL_ERROR'];
    }
  }
  switch (e?.message) {
    case 'UNVERIFIED_REVISION':          return [409,'REVISION_NOT_ENROLLED'];
    case 'SNAPSHOT_EXPIRED_OR_UNKNOWN':  return [409,'SNAPSHOT_EXPIRED_OR_UNKNOWN'];
    case 'SNAPSHOT_CAPACITY':            return [429,'SNAPSHOT_CAPACITY'];
    case 'FILE_NOT_LISTED':              return [404,'FILE_NOT_LISTED'];
    case 'DIRECTORY_NOT_LISTED':         return [404,'DIRECTORY_NOT_LISTED'];
    case 'SOURCE_TOO_LARGE':             return [413,'SOURCE_TOO_LARGE'];
    case 'BINARY_CONTENT':
    case 'INVALID_UTF8':
    case 'INVALID_TEXT':
    case 'UNSUPPORTED_MEDIA':
    case 'EMPTY_SOURCE':
    case 'UNSUPPORTED_SOURCE_PATH':
    case 'NOT_REGULAR_BLOB':
    case 'GIT_LFS_POINTER':              return [415,'UNSUPPORTED_SOURCE'];
    case 'GITHUB_UNAVAILABLE':           return [503,'GITHUB_UNAVAILABLE'];
    case 'SEVC_UNAVAILABLE':             return [503,'SEVC_UNAVAILABLE'];
  }
  if (e instanceof SdkError && e.code === SdkErrorCode.RequestTimeout) return [504,'GITHUB_TIMEOUT'];
  if (e?.code===-32001 || e?.code==='ETIMEDOUT') return [504,'GITHUB_TIMEOUT'];
  if (e?.code===-32000 || e?.code==='EPIPE') return [503,'GITHUB_UNAVAILABLE'];
  // Honor a specific upstream status only if one actually survived the bridge.
  // A generic MCP tool error cannot distinguish denial, missing file or rate limit.
  switch (e?.status ?? e?.statusCode) {
    case 401: case 403: return [403,'GITHUB_ACCESS_DENIED'];
    case 404: return [404,'GITHUB_NOT_FOUND'];
    case 429: return [429,'GITHUB_RATE_LIMITED'];
    case 504: return [504,'GITHUB_TIMEOUT'];
    default:  return [502,'GITHUB_VERIFICATION_OR_TOOL_ERROR'];
  }
}

async function githubHttp(req,res,ctx) {
  const requestId=randomUUID(), trace=[];
  try {
    checkOrigin(req);
    const route=req.url, method=route===STATUS?'GET':'POST';
    if (req.method!==method) {
      res.setHeader('Allow',method);
      bad(405,'METHOD_NOT_ALLOWED');
    }
    if (Number(req.headers['content-length']??0)>MAX_BODY) bad(413,'BODY_TOO_LARGE');

    const gh=ctx.github;
    if (route===STATUS) {
      if (req.headers['transfer-encoding'] || Number(req.headers['content-length']??0)!==0)
        bad(400,'UNEXPECTED_BODY');
      return reply(res,200,{enabled:ctx.enabled,ready:!!gh?.ready && !ctx.stopping});
    }

    const q=await readSelection(req,route);
    if (res.destroyed) return;
    if (ctx.stopping || !gh?.ready) bad(503,'GITHUB_UNAVAILABLE');

    if (route===BRANCHES) {
      const page=q.page??1;
      // The approved repository selection exposes exactly one branch: main.
      if (page>1) return reply(res,200,{repository:REPO,branches:[],page,trace});
      const tip=await gh.mainTip();
      addEvents(trace,tip.trace,requestId);
      if (!tip.enrolled) bad(409,'REVISION_NOT_ENROLLED');
      // Open exactly the SHA just displayed, even if main moves during this call.
      const s=await gh.openSnapshot(tip.commitSha);
      addEvents(trace,s.trace,requestId);
      return reply(res,200,{repository:REPO,page,branches:[
        {name:tip.branch,commitSha:s.commitSha,snapshotId:s.snapshotId}
      ],trace});
    }

    if (route===PINS) {
      const s=await gh.openSnapshot(q.commitSha);
      addEvents(trace,s.trace,requestId);
      return reply(res,200,{repository:REPO,branch:s.branch,commitSha:s.commitSha,
                           snapshotId:s.snapshotId,trace});
    }

    if (route===FILES) {
      const d=await gh.listDirectory(q.snapshotId,q.directory);
      addEvents(trace,d.trace,requestId); // Cached directory: zero new events.
      return reply(res,200,{commitSha:d.commitSha,directory:d.directory,
                           directories:d.directories,files:d.files,trace});
    }

    // The verified bridge performs one pinned read, validates the tree entry,
    // blob and source bytes, and only then calls the shared SeVC client.
    const r=await gh.analyzeFile(q.snapshotId,q.path);
    addEvents(trace,r.trace,requestId);
    return reply(res,200,{provenance:r.provenance,analysis:r.analysis,trace});
  } catch (e) {
    if (!req.readableEnded) { res.shouldKeepAlive=false; req.resume(); }
    if (Array.isArray(e?.hostTrace)) {
      try { addEvents(trace,e.hostTrace,requestId); }
      catch { return reply(res,502,{error:'INVALID_MCP_TRACE'}); }
    }
    const [status,error]=publicError(e);
    reply(res,status,trace.length?{error,trace}:{error});
  }
}

// Offline is the default. With --github-stdin the local launcher must send
// the masked credential through a private pipe and close it. Never prompt
// on an echoing terminal or accept a credential in an HTTP request or argv.
async function readPrivateToken() {
  if (process.stdin.isTTY) throw Error('PRIVATE_PIPE_REQUIRED');
  const chunks=[];
  let size=0, all;
  try {
    for await (const part of process.stdin) {
      const b=Buffer.isBuffer(part)?part:Buffer.from(part);
      size+=b.length;
      if (size>1024) throw Error('INVALID_TOKEN_INPUT');
      chunks.push(b);
    }
    all=Buffer.concat(chunks,size);
    const value=new TextDecoder('utf-8',{fatal:true}).decode(all).replace(/\r?\n$/,'');
    if (!/^[\x21-\x7e]{1,512}$/.test(value)) throw Error('INVALID_TOKEN_INPUT');
    return value;
  } finally {
    all?.fill(0);
    for (const b of chunks) b.fill(0);
  }
}

async function main4() {
  const args=process.argv.slice(2);
  if (args.length && !(args.length===1 && args[0]==='--github-stdin')) {
    console.error('Usage: server-stage4.mjs [--github-stdin]');
    process.exitCode=1; return;
  }
  const ctx={enabled:args.length===1,github:null,stopping:false};
  const active=new Set();
  let server,link,wake,token,phase='startup';
  const stopped=new Promise(resolve=>{wake=resolve;});
  const stop=()=>{ctx.stopping=true; wake();};
  const onMessage=m=>{if (m==='shutdown') stop();}; // Optional local supervisor IPC.
  process.on('SIGINT',stop);
  process.on('SIGTERM',stop);
  if (process.channel) {
    process.on('message',onMessage);
    process.on('disconnect',stop);
  }
  try {
    if (ctx.enabled) {
      phase='private credential input';
      token=await readPrivateToken();
    }
    // This affects only the new host's process environment. The token stays
    // in memory and is handed only to connectGithubSource after SeVC starts.
    for (const [k,v] of Object.entries(process.env)) {
      if (/^(?:GH_|GITHUB_|SEVC_SECRET$|SEVC_INCOMING$)/i.test(k) ||
          (token && v?.includes(token))) delete process.env[k];
    }

    phase='SeVC discovery';
    link=await connectAnalysisClient();
    if (!link.ready) throw Error('SEVC_NOT_READY');
    if (ctx.stopping) return;

    if (ctx.enabled) {
      try {
        const {connectGithubSource}=await import('./github-source.mjs');
        ctx.github=await connectGithubSource({token,analysisClient:link});
      } catch {
        console.error('GitHub MCP unavailable; local paste/upload remains available.');
      } finally { token=undefined; }
    }
    if (ctx.stopping) return;
    if (!link.ready) throw Error('SEVC_NOT_READY');

    phase='HTTP listen';
    server=createServer({headersTimeout:15000,requestTimeout:30000},(req,res)=>{
      const task=(routes.has(req.url)
        ? githubHttp(req,res,ctx)
        : handle(req,res,link,()=>ctx.stopping)).catch(()=>res.destroy());
      active.add(task);
      task.finally(()=>active.delete(task));
    });
    await new Promise((resolve,reject)=>{
      server.once('error',reject);
      server.listen({host:HOST,port:PORT,exclusive:true},()=>{
        server.off('error',reject); resolve();
      });
    });
    server.on('error',()=>{console.error('Stage 4 HTTP listener error.');process.exitCode=1;stop();});
    if (!link.ready) throw Error('SEVC_NOT_READY');
    if (!ctx.stopping) {
      const state=ctx.github?.ready?'ready':ctx.enabled?'unavailable':'disabled';
      console.log(`SEVC_STAGE4_HTTP_READY | ${ORIGIN} | github=${state}`);
    }
    await stopped;
  } catch (e) {
    process.exitCode=1;
    console.error(e?.code==='EADDRINUSE'
      ? `Stage 4 startup failed: ${AUTHORITY} is already in use.`
      : `Stage 4 stopped during ${phase}.`);
  } finally {
    token=undefined;
    ctx.stopping=true;
    try {
      if (server?.listening) {
        const timer=setTimeout(()=>server.closeAllConnections(),2*TOOL_TIMEOUT_MS+1000);
        timer.unref();
        try { await new Promise(resolve=>server.close(resolve)); }
        finally { clearTimeout(timer); }
      }
      // A disconnected HTTP caller may still have an in-flight MCP operation.
      await Promise.allSettled([...active]);
    } finally {
      try { await ctx.github?.close(); }
      finally {
        try { await link?.close(); }
        finally {
          process.off('SIGINT',stop); process.off('SIGTERM',stop);
          process.off('message',onMessage); process.off('disconnect',stop);
          if (process.connected) process.disconnect();
        }
      }
    }
  }
}
main4().catch(()=>{ process.exitCode=1; console.error('Stage 4 shutdown failed.'); });
