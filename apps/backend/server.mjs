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

async function readSource(req) {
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

async function drain(server) {
  if (!server?.listening) return;
  await new Promise(resolve => {
    server.close(resolve); // Stop new connections and let in-flight work finish.
    const timer = setTimeout(() => server.closeAllConnections(), TOOL_TIMEOUT_MS + 1000);
    timer.unref();
    server.once('close', () => clearTimeout(timer));
  });
}

async function main() {
  let server, link, stopping = false, wake;
  const stopped = new Promise(resolve => { wake = resolve; });
  function stop() { stopping = true; wake(); }
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  let phase = 'MCP discovery';
  try {
    link = await connectAnalysisClient(); // Verifies the sole tool and its schema before returning.
    if (stopping) return;
    if (!link.ready) throw Error('MCP_NOT_READY');
    phase = 'HTTP listen';
    server = createServer({headersTimeout: 15_000, requestTimeout: 30_000}, (req, res) => {
      void handle(req, res, link, () => stopping).catch(() => res.destroy());
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen({host: HOST, port: PORT, exclusive: true}, () => {
        server.off('error', reject);
        resolve();
      });
    });
    server.on('error', () => {
      console.error('SeVC HTTP listener error. Shutting down.');
      process.exitCode = 1; stop();
    });
    if (!stopping && link.ready) console.log('SEVC_HTTP_READY | ' + ORIGIN + ' | analyze_source over stdio');
    else if (!stopping) throw Error('MCP_DISCONNECTED');
    await stopped;
  } catch (err) {
    process.exitCode = 1;
    console.error(err?.code === 'EADDRINUSE'
      ? 'SeVC startup failed: ' + AUTHORITY + ' is already in use.'
      : 'SeVC startup failed during ' + phase + '.');
  } finally {
    stopping = true;
    try { await drain(server); }
    finally {
      try { await link?.close(); }
      finally { process.off('SIGINT', stop); process.off('SIGTERM', stop); }
    }
  }
}

main().catch(() => { process.exitCode = 1; console.error('SeVC backend shutdown failed.'); });
