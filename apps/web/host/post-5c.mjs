import http from 'node:http';
import { pipeline } from 'node:stream/promises';

const limit = 262144;
const postRoutes = new Set([
  '/api/analyze','/api/github/branches','/api/github/snapshots',
  '/api/github/files','/api/github/analyze'
]);
export const isPostRoute = url => postRoutes.has(url);
export async function postAnalysis(req,res,{origin,security,deny}) {
  if (!isPostRoute(req.url)) return deny(404,'NOT_FOUND');
  const h=req.headersDistinct;
  if(req.method!=='POST') return deny(405,'METHOD_NOT_ALLOWED');
  if(h.origin?.length!==1 || h.origin[0]!==origin) return deny(403,'REQUEST_ORIGIN_FORBIDDEN');
  if(h['content-type']?.length!==1 ||
     !/^application\/json(?:\s*;\s*charset\s*=\s*(?:"utf-8"|utf-8))?$/i.test(h['content-type'][0]) ||
     (h['content-encoding'] && !(h['content-encoding'].length===1 && h['content-encoding'][0].toLowerCase()==='identity')))
    return deny(415,'EXPECTED_UTF8_JSON');
  if(Number(h['content-length']?.[0]??0)>limit) return deny(413,'BODY_TOO_LARGE');

  let upstream;
  try {
    const chunks=[]; let n=0;
    for await(const b of req.iterator({destroyOnReturn:false})) {
      n+=b.length; if(n>limit) return deny(413,'BODY_TOO_LARGE');
      chunks.push(b);
    }
    if(res.destroyed) return;
    const incoming=await new Promise((yes,no)=>{
      upstream=http.request({
        hostname:'127.0.0.1',port:8765,method:'POST',path:req.url,agent:false,
        // Fresh headers only. No browser Cookie, Authorization or forwarded fields.
        headers:{Host:'127.0.0.1:8765',Origin:'http://127.0.0.1:8765',
          'Content-Type':'application/json; charset=utf-8','Content-Length':n},
        signal:AbortSignal.timeout(35000)
      },yes);
      upstream.on('error',no);
      res.once('close',()=>{if(!res.writableEnded) upstream?.destroy();});
      upstream.end(Buffer.concat(chunks,n));
    });
    if(!/^application\/json(?:;|$)/i.test(incoming.headers['content-type']??'')) {
      incoming.resume(); return deny(502,'INVALID_BACKEND_RESPONSE');
    }
    res.writeHead(incoming.statusCode,{...security,'Content-Type':'application/json; charset=utf-8'});
    await pipeline(incoming,res);
  } catch(e) {
    if(res.headersSent || res.destroyed) {res.destroy(); return;}
    if(e?.code==='ABORT_ERR') return deny(504,'UI_UPSTREAM_TIMEOUT');
    return deny(503,'BACKEND_UNREACHABLE');
  }
}
