import {postAnalysis,isPostRoute} from './post-5c.mjs';
import http from 'node:http';
import { readFile, readdir } from 'node:fs/promises';

const host = '127.0.0.1';
const authority = `${host}:8766`;
const origin = `http://${authority}`;
const upstream = `${host}:8765`;
const routes = new Set(['/api/health', '/api/github/status']);
const dist = new URL('../dist/workbench-5c/', import.meta.url);

// Only the built HTML, JavaScript and CSS become public. Request paths are
// looked up in this map; no browser-supplied path is passed to the filesystem.
const assets = new Map();
assets.set('/', ['text/html; charset=utf-8', await readFile(new URL('workbench-5c.html', dist))]);
for (const f of await readdir(new URL('assets/', dist), {withFileTypes:true})) {
  if (!f.isFile() || !/^[A-Za-z0-9_.-]+\.(js|css)$/.test(f.name)) continue;
  const type = f.name.endsWith('.js') ? 'text/javascript' : 'text/css';
  assets.set('/assets/' + f.name, [type + '; charset=utf-8', await readFile(new URL('assets/' + f.name, dist))]);
}
const security = {
  'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff',
  'Referrer-Policy':'no-referrer', 'X-Frame-Options':'DENY',
  'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
};
function send(res, status, type, body) {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(status, {...security, 'Content-Type':type, 'Content-Length':Buffer.byteLength(body)});
  res.end(body);
}
const json = (res, status, value) =>
  send(res, status, 'application/json; charset=utf-8', JSON.stringify(value));

function permitted(h) {
  const one = (k,v) => h[k]?.length === 1 && h[k][0] === v;
  if (!one('host',authority) || (h.origin && !one('origin',origin))) return false;
  if (h['sec-fetch-site'] && !(one('sec-fetch-site','same-origin') || one('sec-fetch-site','none'))) return false;
  if (h.referer) {
    try { if (h.referer.length !== 1 || new URL(h.referer[0]).origin !== origin) return false; }
    catch { return false; }
  }
  return true;
}

function readStatus(route) {
  return new Promise((resolve,reject) => {
    // Fresh headers, fixed upstream and fixed paths. No Cookie, Authorization,
    // proxy credentials, forwarded headers or browser identifiers are copied.
    const r = http.get({
      hostname:host, port:8765, path:route, agent:false,
      headers:{Host:upstream, Origin:`http://${upstream}`, Accept:'application/json'},
      signal:AbortSignal.timeout(4500)
    }, s => {
      const parts = []; let size = 0;
      s.on('error',reject);
      s.on('data',b => {
        size += b.length;
        if (size > 4096) s.destroy(Error('invalid-status'));
        else parts.push(b);
      });
      s.on('end',() => {
        try {
          if (!/^application\/json\b/i.test(s.headers['content-type'] ?? '')) throw Error();
          const x = JSON.parse(Buffer.concat(parts).toString('utf8'));
          if (route === '/api/health' &&
              ((s.statusCode===200 && x.status==='ok' && x.ready===true) ||
               (s.statusCode===503 && x.status==='unavailable' && x.ready===false))) {
            return resolve([s.statusCode,{status:x.status,ready:x.ready}]);
          }
          if (route === '/api/github/status' && s.statusCode===200 &&
              typeof x.enabled==='boolean' && typeof x.ready==='boolean' && (!x.ready || x.enabled)) {
            return resolve([200,{enabled:x.enabled,ready:x.ready}]);
          }
          throw Error();
        } catch { reject(Error('invalid-status')); }
      });
    });
    r.on('error',reject);
  });
}

const server = http.createServer({headersTimeout:10000,requestTimeout:15000}, async (req,res) => {
  const deny = (status,error) => {
    if (!req.readableEnded) { res.shouldKeepAlive=false; req.resume(); }
    json(res,status,{error});
  };
  const h = req.headersDistinct;
  if (!permitted(h)) return deny(403,'REQUEST_ORIGIN_FORBIDDEN');
  if (isPostRoute(req.url)) return postAnalysis(req,res,{origin,security,deny});
  if (req.method !== 'GET') return deny(405,'METHOD_NOT_ALLOWED');
  if (h['transfer-encoding'] || (h['content-length'] && h['content-length'][0] !== '0'))
    return deny(400,'UNEXPECTED_BODY');

  const route = req.url;
  if (assets.has(route)) {
    const [type,bytes] = assets.get(route);
    return send(res,200,type,bytes);
  }
  if (route === '/favicon.ico') { res.writeHead(204,security); return res.end(); }
  if (!routes.has(route)) return deny(404,'NOT_FOUND');

  try {
    const [status,body] = await readStatus(route);
    json(res,status,body);
  } catch (e) {
    if (e?.message === 'invalid-status') return json(res,502,{error:'INVALID_BACKEND_STATUS'});
    json(res,503,{error:'BACKEND_UNREACHABLE'});
  }
});

let stopping = false;
function stop() {
  if (stopping) return;
  stopping=true;
  server.close(() => { if (process.connected) process.disconnect(); });
}
process.on('SIGINT',stop);
process.on('SIGTERM',stop);
process.on('message',m => { if (m==='shutdown') stop(); });
process.on('disconnect',stop);
server.once('error',() => {
  console.error('Workbench could not listen on 127.0.0.1:8766.');
  process.exitCode=1;
  if (process.connected) process.disconnect();
});
server.listen({host,port:8766,exclusive:true},() => console.log('WORKBENCH_UI_READY'));
