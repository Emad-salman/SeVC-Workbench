// The host's ONLY analysis path: an official MCP client and a fixed local child.
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { createHash, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const SERVER = 'sevc-analysis', TOOL = 'analyze_source';
export const TOOL_TIMEOUT_MS = 15_000;
const SERVER_HASH = 'f26c34d35a3bf9224c389aa5ef05f527086c52e3f116fd6927c83dca231334b3';
const local = name => fileURLToPath(new URL('../../' + name, import.meta.url));
const serverFile = local('servers/sevc-analysis/server.mjs');
const serverDir = local('servers/sevc-analysis/');
const readGrants = ['servers/sevc-analysis/', 'packages/analysis-core/',
  'artifacts/model/model_weights.json', 'package.json', 'packages/package.json', 'servers/package.json'];

export class AnalysisClientError extends Error {
  constructor(status, code, trace) {
    super(code); // Fixed public codes only. Never attach raw upstream errors or source.
    this.name = 'AnalysisClientError';
    this.status = status;
    this.code = code;
    if (trace) this.trace = trace;
  }
}

const record = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const integer = Number.isSafeInteger;
function validFinding(c) {
  return record(c) && integer(c.id) && c.id > 0 &&
    ['FC','AU','PU','AE'].includes(c.category) && typeof c.trigger === 'string' &&
    integer(c.lineIndex) && c.lineIndex >= 0 && c.lineNumber === c.lineIndex+1 &&
    Array.isArray(c.slice) && c.slice.every(l => record(l) && integer(l.lineIndex) &&
      l.lineIndex >= 0 && l.lineNumber === l.lineIndex+1 &&
      typeof l.role === 'string' &&
      typeof l.raw === 'string' && typeof l.clean === 'string') &&
    Array.isArray(c.tokens) && c.tokens.every(t => typeof t === 'string') &&
    Array.isArray(c.ids) && c.ids.every(id => integer(id) && id >= 0) &&
    Number.isFinite(c.score) && c.score >= 0 && c.score <= 1 && typeof c.flag === 'boolean';
}

// Call ONCE at host startup and await it BEFORE listening. Importing spawns nothing.
export async function connectAnalysisClient() {
  const ref = JSON.parse(await readFile(local('reports/stage2-mcp-stdio.json'), 'utf8'));
  if (ref.status !== 'STAGE2_MCP_STDIO_PASS' ||
      createHash('sha256').update(await readFile(serverFile)).digest('hex') !== SERVER_HASH)
    throw Error('SeVC startup refused: Stage 2 record or server hash mismatch.');

  const transport = new StdioClientTransport({
    command: process.execPath, cwd: serverDir,
    args: ['--permission', ...readGrants.map(p => '--allow-fs-read='+local(p)), serverFile],
    env: { NODE_OPTIONS: '', NODE_PATH: '' }, stderr: 'inherit'
  });
  const client = new Client({name:'sevc-local-backend',version:'0.1.0'},
                            {inputRequired:{autoFulfill:false}});
  let closed = false, verified = false, closing;
  const ready = () => verified && !closed;
  client.onclose = () => { closed = true; };
  client.onerror = () => { console.error('[sevc-host] MCP protocol or transport error.'); };
  function close() {
    closed = true;
    return closing ??= client.close();
  }

  let phase = 'connect';
  try {
    await client.connect(transport);
    phase = 'listTools';
    const {tools, nextCursor} = await client.listTools(); // Fresh client; one startup discovery.
    phase = 'verify analyze_source input schema';
    const s = tools[0]?.inputSchema;
    if (nextCursor != null || tools.length !== 1 || tools[0].name !== TOOL || s?.type !== 'object' ||
        !isDeepStrictEqual(Object.keys(s.properties ?? {}), ['source']) ||
        s.properties.source?.type !== 'string' ||
        !isDeepStrictEqual(s.required, ['source']) || s.additionalProperties !== false ||
        !isDeepStrictEqual(JSON.parse(JSON.stringify(s)), ref.input_schema) || closed)
      throw Error('Discovery did not match the verified Stage 2 tool.');
    verified = true;
  } catch {
    try { await close(); } catch { /* preserve the original startup phase */ }
    throw Error('SeVC startup failed during '+phase+'; no ready connection.');
  }

  async function analyze(source) {
    if (typeof source !== 'string') throw new AnalysisClientError(400,'INVALID_SOURCE');
    if (!ready()) throw new AnalysisClientError(503,'MCP_UNAVAILABLE'); // no call, no trace
    const id = randomUUID(), start = performance.now();
    const trace = outcome => ({requestId:id,server:SERVER,tool:TOOL,outcome,
                                elapsedMs:Math.round(performance.now()-start)});
    const deadline = AbortSignal.timeout(TOOL_TIMEOUT_MS);
    let r;
    try {
      r = await client.callTool({name:TOOL, arguments:{source}}, {
        timeout:TOOL_TIMEOUT_MS, maxTotalTimeout:TOOL_TIMEOUT_MS,
        resetTimeoutOnProgress:false, signal:deadline
      }); // One call. No retry, cache of findings, fallback, or automatic reconnect.
    } catch (e) {
      if (deadline.aborted || e?.code === 'REQUEST_TIMEOUT')
        throw new AnalysisClientError(504,'MCP_TIMEOUT',trace('timeout'));
      if (!ready() || ['CONNECTION_CLOSED','NOT_CONNECTED','EPIPE'].includes(e?.code)) {
        closed = true;
        throw new AnalysisClientError(503,'MCP_UNAVAILABLE',trace('unavailable'));
      }
      throw new AnalysisClientError(502,'MCP_TOOL_FAILED',trace('tool_error'));
    }
    const analysis = r?.structuredContent;
    if (r?.isError || !record(analysis) || !Array.isArray(analysis.candidates) ||
        !analysis.candidates.every(validFinding))
      throw new AnalysisClientError(502,'MCP_BAD_RESULT',trace('tool_error'));
    return {analysis,trace:trace('ok')}; // Preserve the exact upstream findings.
  }
  return Object.freeze({get ready() {return ready();}, analyze, close});
}
