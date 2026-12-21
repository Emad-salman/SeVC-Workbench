export const MAX = 262144;
export const categories: Record<string,string> = {
  FC:"Function call", AU:"Array usage", PU:"Pointer usage", AE:"Arithmetic expression"
};
export type Event = {requestId:string;server:string;tool:string;outcome:string;elapsedMs:number};
export type Activity = {event:Event|null; events?:Event[]; count:number|null; failed:boolean};
export type Line = {n:number;role:string;text:string};
export type Finding = {id:number|string;category:string;trigger:string;lineNumber:number;
  score:number;flag:boolean;tokens:string[];ids:number[];slice:Line[]};
export type ReviewResult = {items:Finding[];event:Event};

type Obj = Record<string,unknown>;
const obj=(v:unknown):Obj=>v!==null && typeof v==="object" ? v as Obj : {};
const int=(v:unknown):v is number=>typeof v==="number" && Number.isSafeInteger(v);
function invalid():never {throw Error("The backend returned an unexpected analysis format.");}
export function eventOf(v:unknown):Event|null {
  const e=obj(v);
  if(typeof e.requestId!=="string" || e.server!=="sevc-analysis" || e.tool!=="analyze_source" ||
     typeof e.outcome!=="string" || !int(e.elapsedMs) || e.elapsedMs<0) return null;
  return {requestId:e.requestId,server:e.server,tool:e.tool,outcome:e.outcome,elapsedMs:e.elapsedMs};
}
export function decodeResult(value:unknown,source:string|null):ReviewResult {
  const body=obj(value), a=obj(body.analysis), event=eventOf(body.trace);
  if(!event || !Array.isArray(a.candidates)) return invalid();
  const lines=source===null?null:source.split("\n");
  const items=a.candidates.map((v:unknown):Finding=>{
    const c=obj(v);
    if(!(typeof c.id==="string"||int(c.id)) || typeof c.category!=="string" ||
       !Object.hasOwn(categories,c.category) || typeof c.trigger!=="string" ||
       !int(c.lineNumber) || c.lineNumber<1 || (lines!==null && c.lineNumber>lines.length) ||
       typeof c.flag!=="boolean" || typeof c.score!=="number" || !Number.isFinite(c.score) ||
       !Array.isArray(c.tokens) || !c.tokens.every(x=>typeof x==="string") ||
       !Array.isArray(c.ids) || !c.ids.every(int) || c.ids.length>200 || !Array.isArray(c.slice)) return invalid();
    const origin=c.lineNumber;
    // Resolve ambiguous "line" fields from the actual origin row. Never infer
    // a slice dependency from the text or guess between zero/one-based numbering.
    const rows=c.slice.map((s:unknown)=>Array.isArray(s)?{line:s[0],role:s[1],text:s[2]} as Obj:obj(s));
    const anchor=rows.find(s=>s.role==="origin");
    const offset=anchor?.line===origin ? 0 : anchor?.line===origin-1 ? 1 : undefined;
    const slice=rows.map(s=>{
      const n=int(s.lineNumber)?s.lineNumber:int(s.lineIndex)?s.lineIndex+1:
        int(s.line)&&offset!==undefined?s.line+offset:int(s.index)?s.index+1:0;
      if(n<1 || (lines!==null && n>lines.length) || typeof s.role!=="string") return invalid();
      const text=s.text??s.raw??s.code;
      return {n,role:s.role,text:typeof text==="string"?text:lines!==null?lines[n-1]:invalid()};
    });
    if(!slice.some(s=>s.n===origin && s.role==="origin")) return invalid();
    return {id:c.id,category:c.category,trigger:c.trigger,lineNumber:origin,score:c.score,
      flag:c.flag,tokens:c.tokens as string[],ids:c.ids as number[],slice};
  });
  return {items,event};
}
export class ReviewError extends Error {
  event:Event|null;
  constructor(message:string,event:Event|null=null){super(message);this.event=event;}
}
export async function analyze(source:string):Promise<ReviewResult> {
  if(!source.trim()) throw new ReviewError("Enter C/C++ source before analyzing.");
  const body=JSON.stringify({source});
  if(new TextEncoder().encode(body).length>MAX)
    throw new ReviewError("The encoded JSON request exceeds 256 KiB. Choose a smaller input.");
  const response=await fetch("/api/analyze",{method:"POST",headers:{"Content-Type":"application/json"},
    body,credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(40000)});
  const x=await response.json();
  if(!response.ok) {
    const messages:Record<number,string>={400:"The backend rejected the submitted source.",
      403:"The UI origin was rejected.",413:"The request exceeds 256 KiB.",
      415:"The request encoding was rejected.",502:"The analysis tool could not return a valid result.",
      503:"The analysis service is unavailable.",504:"The analysis request timed out. It was not retried."};
    throw new ReviewError(messages[response.status]??"The request failed.",eventOf(obj(x).trace));
  }
  return decodeResult(x,source);
}
export async function readFileSource(file:File):Promise<string> {
  if(!/\.(?:c|h|cc|hh|cpp|hpp|cxx|hxx)$/i.test(file.name)) throw Error("Choose a C/C++ source or header file.");
  if(file.size>MAX) throw Error("The file exceeds 256 KiB.");
  let s:string;
  try {s=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer());}
  catch {throw Error("The file could not be read as valid UTF-8.");}
  if(/[\u0000-\u0008\u000e-\u001f\u007f]/.test(s)) throw Error("The file contains binary control characters.");
  if(!s.trim()) throw Error("The file contains no source text.");
  return s; // Keep BOM, CRLF and final newline. Never round-trip a file through a textarea.
}
