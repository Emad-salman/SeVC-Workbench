const KW=new Set('if else for while do switch case break continue return sizeof int char long short unsigned signed float double void struct union enum const static extern typedef volatile goto default NULL'.split(' '));
const TYPE=/^(u?int\d*_t|size_t|ssize_t|bool|FILE|wchar_t)$/;
const NOTDECL=new Set(['return','else','goto','case','sizeof','if','while','for','switch','do']);
const RISK={
strcpy:['CWE-119','Copies until the source string ends, with no limit tied to the destination size.','Use snprintf, or strncpy with the destination size, and terminate the result.'],
strcat:['CWE-119','Appends without checking how much room is left in the destination.','Use strncat or snprintf with the remaining space.'],
sprintf:['CWE-119','Writes formatted output with no size limit.','Use snprintf with the buffer size.'],
vsprintf:['CWE-119','Writes formatted output with no size limit.','Use vsnprintf with the buffer size.'],
gets:['CWE-119','Reads a line of any length; the buffer size can’t be given.','Use fgets with the buffer size.'],
memcpy:['CWE-119','Copies a number of bytes that nothing here ties to the destination size.','Check the length against both buffer sizes first.'],
memmove:['CWE-119','Moves a number of bytes that nothing here ties to the destination size.','Check the length against both buffer sizes first.'],
strncpy:['CWE-119','Doesn’t add a terminator when the source fills the limit, and the limit may be wrong.','Pass sizeof(dest) - 1 and terminate the result by hand.'],
scanf:['CWE-119','A %s conversion without a width reads past the end of the target.','Give every %s a maximum width.'],
sscanf:['CWE-119','A %s conversion without a width reads past the end of the target.','Give every %s a maximum width.'],
read:['CWE-119','The byte count may be larger than the buffer.','Cap the count at the buffer size.'],
recv:['CWE-119','The byte count may be larger than the buffer.','Cap the count at the buffer size.'],
malloc:['CWE-399','The size may overflow, and the result may be NULL.','Check the size calculation and test the result for NULL.'],
free:['CWE-399','The pointer may be freed twice or used after this call.','Set the pointer to NULL after freeing and check later uses.'],
alloca:['CWE-399','Stack allocation of a size that may be large or attacker-controlled.','Use a bounded size, or heap allocation with a check.']};
const GEN={AU:['CWE-119','An array element is read or written. The slice shows whether the index is bounded.','Check the index against the array size before use.'],
PU:['CWE-476','A pointer is dereferenced. It may be NULL or point outside its object.','Test for NULL and confirm the offset stays in range.'],
AE:['CWE-190','An arithmetic result may overflow or wrap, especially if it feeds a size or index.','Validate operand ranges, or use a wider type or checked arithmetic.']};
const CATN={FC:'function call',AU:'array usage',PU:'pointer usage',AE:'arithmetic expression'};
const MOD={strcpy:[0],strcat:[0],strncpy:[0],strncat:[0],memcpy:[0],memmove:[0],memset:[0],sprintf:[0],snprintf:[0],vsprintf:[0],gets:[0],fgets:[0],fread:[0],read:[1],recv:[1],scanf:'*',sscanf:'*',fscanf:'*'};
const DECL=/^((?:(?:const|static|unsigned|signed|struct|volatile)\s+)*[A-Za-z_]\w*[\s*]+)(?=\**\s*[A-Za-z_]\w*\s*(?:\[[^\]]*\])?\s*(?:=|;|,))/;
const HDR=/^\s*(?:[A-Za-z_][\w\s*]*?)\b([A-Za-z_]\w*)\s*\(([^;]*)\)\s*(\{)?\s*$/;
const CTL=/^(if|else\s+if|while|for|switch|else|do)\b/;

function splitArgs(t){const o=[];let d=0,c='';for(const ch of t){if(ch==='('||ch==='[')d++;if(ch===')'||ch===']')d--;if(ch===','&&!d){o.push(c);c='';}else c+=ch;}if(c.trim())o.push(c);return o;}
function declOf(s){if(NOTDECL.has(s.split(/\W/)[0]))return null;const m=s.match(DECL);if(!m)return null;const rest=s.slice(m[0].length);const n=rest.match(/^\**\s*([A-Za-z_]\w*)/);return n?{name:n[1],rest}:null;}

function parse(s,hm){
 const defs=new Set(),calls=[],cn=new Set();
 const body=s.replace(/(->|\.)\s*[A-Za-z_]\w*/g,'$1');
 for(const m of body.matchAll(/([A-Za-z_]\w*)\s*\(/g)){cn.add(m[1]);if(KW.has(m[1]))continue;
  let d=1,j=m.index+m[0].length;const st=j;
  while(j<body.length&&d){const ch=body[j++];if(ch==='(')d++;else if(ch===')')d--;}
  calls.push({n:m[1],args:splitArgs(body.slice(st,d?j:j-1))});}
 const vars=new Set((body.match(/[A-Za-z_]\w*/g)||[]).filter(n=>!KW.has(n)&&!cn.has(n)&&!TYPE.test(n)));
 if(hm){hm[2].split(',').forEach(p=>{const ids=(p.match(/[A-Za-z_]\w*/g)||[]).filter(n=>!KW.has(n)&&!TYPE.test(n));if(ids.length)defs.add(ids[ids.length-1]);});
  return {vars,defs,mods:new Set(),calls:[],hdr:true,s};}
 const dc=declOf(s);if(dc)defs.add(dc.name);
 const a=s.match(/^\**\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:(?:->|\.)\s*\w+\s*)*(?:=(?!=)|[-+*\/%&|^]=|<<=|>>=|\+\+|--)/);
 if(a&&!KW.has(a[1]))defs.add(a[1]);
 const f=s.match(/^for\s*\(\s*(?:[A-Za-z_]\w*[\s*]+)?([A-Za-z_]\w*)\s*=/);if(f)defs.add(f[1]);
 const mods=new Set(defs);
 calls.forEach(c=>{if(!Object.hasOwn(MOD,c.n))return;const m=MOD[c.n];
  (m==='*'?c.args.slice(1):m.map(k=>c.args[k]).filter(Boolean)).forEach(x=>{
   const n=(x.match(/[A-Za-z_]\w*/g)||[]).find(w=>!KW.has(w));if(n){mods.add(n);defs.add(n);}});});
 return {vars,defs,mods,calls,dc,s};
}

function detect(p){
 const out=[];if(p.hdr)return out;
 p.calls.forEach(c=>{if(Object.hasOwn(RISK,c.n))out.push({cat:'FC',tok:c.n+'()'});});
 const st=p.dc?p.dc.rest:p.s;
 if(p.dc&&!/=/.test(st))return out;
 const am=st.match(/[A-Za-z_]\w*\s*\[[^\]]+\]/);if(am)out.push({cat:'AU',tok:am[0].replace(/\s+/g,'')});
 const pm=st.match(/(?:^|[=(,;{+\-*\/&|!<>?:])\s*(\*\s*[A-Za-z_(]\w*)/);
 if(pm||/->/.test(st))out.push({cat:'PU',tok:pm?pm[1].replace(/\s+/g,''):'->'});
 const ab=st.replace(/->|\+\+|--/g,' ');
 const em=ab.match(/[\w)\]]\s*(?:<<|>>|[+\-*\/%])\s*[\w(]/)||ab.match(/[\w\]]\s*(?:\+=|-=|\*=|\/=|%=|<<=|>>=)/);
 if(em)out.push({cat:'AE',tok:em[0].replace(/\s+/g,' ')});
 return out;
}

function analyze(src){
 const clean=src.replace(/\/\*[\s\S]*?\*\//g,m=>m.replace(/[^\n]/g,' ')).replace(/\/\/.*$/gm,'').replace(/"(?:\\.|[^"\\\n])*"/g,'""');
 const raw=src.split('\n'),L=clean.split('\n'),info=[],ctl=[],fn=[],userFns=new Set();
 let depth=0,stack=[],pend=null,cur=-1,fd=0;
 L.forEach((t,i)=>{
  let s=t.trim();const m=s.match(/^(\}\s*)+/);let lead=0;
  if(m){lead=(m[0].match(/\}/g)).length;depth-=lead;while(stack.length&&stack[stack.length-1].d>=depth)stack.pop();s=s.slice(m[0].length).trim();}
  const isCtl=CTL.test(s);
  ctl[i]=stack.map(f=>f.h).concat(pend!==null?[pend]:[]);
  const had=pend;pend=null;let hm=null;
  if(cur<0&&!isCtl&&!NOTDECL.has(s.split(/\W/)[0])&&(hm=s.match(HDR))){cur=i;fd=depth;userFns.add(hm[1]);}
  fn[i]=cur;
  const o=(s.match(/\{/g)||[]).length,c=(s.match(/\}/g)||[]).length;
  if(isCtl){if(o>c)stack.push({h:i,d:depth});else if(!/[;}]\s*$/.test(s))pend=i;}
  else if(had!==null&&s[0]==='{')stack.push({h:had,d:depth});
  depth+=o-c;
  if(c>0)while(stack.length&&stack[stack.length-1].d>=depth)stack.pop();
  info[i]=parse(s,hm);
  if(cur>=0&&i>cur&&depth<=fd&&(c>0||lead>0)){cur=-1;}
 });
 const cands=[];
 info.forEach((p,i)=>detect(p).forEach(d=>{if(cands.length<60)cands.push({id:cands.length+1,line:i,...d});}));
 const A={raw,clean:L,info,ctl,fn,userFns,cands};
 cands.forEach(k=>{k.sl=makeSlice(A,k);k.tok=k.tok;});
 return A;
}

function makeSlice(A,k){
 const {info,ctl,fn}=A,o=k.line,ok=i=>fn[i]===fn[o]||fn[i]===-1;
 const S=new Map([[o,'origin']]),V=new Set(info[o].vars);
 let ch=true,g=0;
 while(ch&&g++<30){ch=false;
  for(const l of [...S.keys()])for(const h of ctl[l])if(!S.has(h)&&ok(h)){S.set(h,'control');info[h].vars.forEach(v=>V.add(v));ch=true;}
  for(let i=o-1;i>=0;i--){if(S.has(i)||!ok(i))continue;
   if([...info[i].defs].some(v=>V.has(v))){S.set(i,'data');info[i].vars.forEach(v=>V.add(v));ch=true;}}}
 const M=new Set(info[o].mods);
 for(let i=o+1;i<info.length;i++){if(!ok(i)||S.has(i))continue;
  if([...info[i].vars].some(v=>M.has(v))){S.set(i,'forward');info[i].defs.forEach(v=>M.add(v));}}
 for(const l of [...S.keys()])for(const h of ctl[l])if(!S.has(h)&&ok(h))S.set(h,'control');
 return [...S.entries()].sort((a,b)=>a[0]-b[0]);
}


export { analyze as sliceSource };
