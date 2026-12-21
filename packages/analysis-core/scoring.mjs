export function createScorer(MODEL_DATA) {
function b64f32(s){const bin=atob(s),u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return new Float32Array(u.buffer);}
const MODEL=(()=>{const M=MODEL_DATA,o={emb:M.emb,hid:M.hid,th:M.th,maxlen:M.maxlen,stoi:Object.create(null)};
 M.itos.forEach((w,i)=>o.stoi[w]=i);
 for(const k of ['e','wih','whh','bih','bhh','wihr','whhr','bihr','bhhr','wo','bo'])o[k]=b64f32(M[k]);return o;})();
const sig=x=>1/(1+Math.exp(-x));
function gruDir(ids,E,H,wih,whh,bih,bhh,rev){
 const T=ids.length,out=new Float32Array(T*H);let h=new Float32Array(H);
 for(let s=0;s<T;s++){const t=rev?T-1-s:s,x=ids[t];const nh=new Float32Array(H);
  for(let j=0;j<H;j++){
   let r=bih[j]+bhh[j],z=bih[H+j]+bhh[H+j],ni=bih[2*H+j],nhh=bhh[2*H+j];
   const ri=j*E,zi=(H+j)*E,ni_=(2*H+j)*E;
   for(let k=0;k<E;k++){const v=MODEL.e[x*E+k];r+=wih[ri+k]*v;z+=wih[zi+k]*v;ni+=wih[ni_+k]*v;}
   const rh=j*H,zh=(H+j)*H,nh_=(2*H+j)*H;
   for(let k=0;k<H;k++){const v=h[k];r+=whh[rh+k]*v;z+=whh[zh+k]*v;nhh+=whh[nh_+k]*v;}
   r=sig(r);z=sig(z);const n=Math.tanh(ni+r*nhh);nh[j]=(1-z)*n+z*h[j];}
  h=nh;out.set(h,t*H);}
 return out;}
function encodeTokens(tokens){return tokens.slice(0,MODEL.maxlen).map(w=>MODEL.stoi[w] ?? 1);}
function flagScore(score){return score>=MODEL.th;}
function scoreTokens(tokens){
 const M=MODEL,E=M.emb,H=M.hid;
 const ids=encodeTokens(tokens);
 if(!ids.length)return 0;
 const f=gruDir(ids,E,H,M.wih,M.whh,M.bih,M.bhh,false),b=gruDir(ids,E,H,M.wihr,M.whhr,M.bihr,M.bhhr,true);
 const T=ids.length;let s=M.bo[0];
 for(let j=0;j<H;j++){let mf=-Infinity,mb=-Infinity;for(let t=0;t<T;t++){mf=Math.max(mf,f[t*H+j]);mb=Math.max(mb,b[t*H+j]);}
  s+=M.wo[j]*mf+M.wo[H+j]*mb;}
 return sig(s);
}


return Object.freeze({ encodeTokens, scoreTokens, flagScore });
}
