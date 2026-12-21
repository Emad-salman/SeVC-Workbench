import {CopyId,Icon,Legend,roleKey} from '../final5d/UI';
import {useRef,useState} from "react";
import {enrollment as en} from "../data/enrolled5c";
import {decodeResult,type Event as McpEvent,type ReviewResult,type Finding} from "../api/review5c";
import {color} from "./color5c";
import "../styles/github5c.css";

type Dict=Record<string,unknown>;
function record(x:unknown):Dict {
  if(!x || typeof x!=="object" || Array.isArray(x)) throw Error("Unexpected backend response.");
  return x as Dict;
}
function str(x:unknown):string {if(typeof x!=="string")throw Error("Missing backend field.");return x;}
function list(x:unknown):unknown[]{if(!Array.isArray(x))throw Error("Missing backend list.");return x;}
function events(v:unknown):McpEvent[]{
  return list(v).map(x=>{
    const e=record(x);
    if(typeof e.elapsedMs!=="number" || !Number.isFinite(e.elapsedMs) || e.elapsedMs<0)
      throw Error("Invalid MCP timing.");
    return {requestId:str(e.requestId),server:str(e.server),tool:str(e.tool),outcome:str(e.outcome),elapsedMs:e.elapsedMs};
  });
}
export type Provenance={repository:string;branch:string;commitSha:string;path:string;blobSha:string;byteLength:number;sourceSha256:string};
type Snapshot={id:string;sha:string};
type Listing={directory:string;dirs:string[];files:string[]};
const empty:Listing={directory:"",dirs:[],files:[]};
const messages:Record<string,string>={
  SNAPSHOT_EXPIRED_OR_UNKNOWN:"This snapshot expired or is no longer known. Open the same pinned revision again.",
  REVISION_NOT_ENROLLED:"Current main is not enrolled. Choose a verified commit explicitly; no substitute was selected.",
  SNAPSHOT_CAPACITY:"All snapshot slots are occupied. Reuse an open snapshot or wait for expiry.",
  GITHUB_RATE_LIMITED:"GitHub rate-limited this request. No retry was sent.",
  GITHUB_UNAVAILABLE:"GitHub is unavailable. Paste and local file analysis are still available.",
  GITHUB_ACCESS_DENIED:"The read-only GitHub connection cannot access this selection.",
  GITHUB_TIMEOUT:"GitHub did not respond before its deadline. No retry was sent.",
  SEVC_TIMEOUT:"The analysis deadline expired. No retry was sent.",
  SEVC_UNAVAILABLE:"The analysis service is unavailable."
};
class Failure extends Error{
  constructor(public code:string,public trace:McpEvent[],status:number){
    super(messages[code]??`Request failed (HTTP ${status}). No analysis result was accepted.`);
  }
}
async function post(route:"branches"|"snapshots"|"files"|"analyze",payload:Dict){
  const r=await fetch("/api/github/"+route,{method:"POST",credentials:"omit",cache:"no-store",
    redirect:"error",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload),signal:AbortSignal.timeout(40000)});
  const b=record(await r.json());
  if(!r.ok)throw new Failure(typeof b.error==="string"?b.error:"REQUEST_FAILED",b.trace===undefined?[]:events(b.trace),r.status);
  return b;
}
export function TraceRows({rows}:{rows:McpEvent[]}){
  return <div>{rows.map((e,i)=><div className="eventline gh-event" key={i}
    data-server={e.server} data-tool={e.tool} data-outcome={e.outcome} data-id={e.requestId} data-ms={e.elapsedMs}>
    <b>{String(i+1).padStart(2,"0")}</b><div><strong>{e.server}</strong><code>{e.tool}</code>
    <small>Request <code>{e.requestId}</code></small></div><span>{e.outcome}</span><span>{e.elapsedMs} ms</span>
  </div>)}</div>;
}
export function ProvenancePanel({p}:{p:Provenance}){
  const pin=en.pins.find(x=>x.commitSha===p.commitSha);
  return <section className="panel gh-provenance"><span className="kicker">Source integrity</span><h2>Verified source provenance</h2>
    <dl>{Object.entries(p).map(([k,v])=><div key={k}><dt>{({repository:"Repository",branch:"Selected branch",commitSha:"Pinned commit",path:"Source path",blobSha:"Git blob ID",byteLength:"Verified bytes",sourceSha256:"Source SHA-256"} as Record<string,string>)[k]??k}</dt><dd><code data-prov={k}>{String(v)}</code>{["commitSha","blobSha","sourceSha256"].includes(k)&&<CopyId label={k} value={String(v)}/>}</dd></div>)}
    <div><dt>Enrolled root tree · manifest</dt><dd><code>{pin?.rootTreeSha}</code>{pin&&<CopyId label="rootTreeSha" value={pin.rootTreeSha}/>}</dd></div></dl></section>;
}
export function VerifiedSlice({finding:c}:{finding:Finding|undefined}){
  return <section className="panel codepanel"><span className="kicker">GitHub / verified slice</span><h2>Source evidence</h2>
    <p className="footnote">Original file line numbers. Gaps are omitted lines; this is not a full-file preview.</p>
    <Legend/><div className="codebox" aria-label="Verified GitHub slice">{c?.slice.map((l,i)=>
      <div className={"coderow in-slice "+(l.role==="origin"?"origin":"")} key={i} data-palette={roleKey(l.role)} data-gh-line={l.n} data-role={l.role}>
        <span className="gutter">{l.n}</span><span className="linemeta">{l.role}</span>
        <code>{color(l.text).flatMap((row,j)=>[j>0?"\n":"",...row.map((p,k)=>
          <span key={`${j}-${k}`} className={p.k?"lex-"+p.k:undefined}>{p.s}</span>)])}</code>
      </div>)}</div></section>;
}
type Props={status:string;onReset:()=>void;onBusy:(s:string)=>void;
  onDone:(r:ReviewResult,p:Provenance,t:McpEvent[])=>void;onFailure:(t:McpEvent[])=>void};
export function GitHubInput({status,onReset,onBusy,onDone,onFailure}:Props){
  const [choice,setChoice]=useState("main"),[snap,setSnap]=useState<Snapshot|null>(null);
  const [dir,setDir]=useState<Listing>(empty),[file,setFile]=useState(""),[msg,setMsg]=useState("");
  const [loading,setLoading]=useState(false),lock=useRef(false);
  const [browse,setBrowse]=useState<{op:string;t:McpEvent[]}[]>([]);
  function log(op:string,t:McpEvent[]){setBrowse(old=>[...old.slice(-9),{op,t}]);}
  function clear(){setSnap(null);setDir(empty);setFile("");setBrowse([]);setMsg("");onReset();}
  async function run(op:string,work:()=>Promise<void>){
    if(lock.current)return;
    lock.current=true;setLoading(true);onBusy(op);setMsg("");onReset();
    try{await work();}
    catch(e){
      const t=e instanceof Failure?e.trace:[];
      if(e instanceof Failure && e.code==="SNAPSHOT_EXPIRED_OR_UNKNOWN"){
        if(snap)setChoice(snap.sha);setSnap(null);setDir(empty);setFile("");
      }
      if(op==="Analyzing pinned file")onFailure(t);else if(t.length)log(op,t);
      setMsg(e instanceof Failure?`${e.code}: ${e.message}`:e instanceof Error?e.message:"Request failed.");
    } finally{lock.current=false;setLoading(false);onBusy("");}
  }
  async function listing(s:Snapshot,d:string){
    const b=await post("files",{snapshotId:s.id,directory:d});
    if(b.commitSha!==s.sha || b.directory!==d)throw Error("Directory provenance did not match the snapshot.");
    const dirs=list(b.directories).map(str),files=list(b.files).map(x=>str(record(x).path));
    const t=events(b.trace);
    setDir({directory:d,dirs,files});setFile("");log("Browse /"+d,t);
  }
  async function open(){
    clear();
    const b=choice==="main"?await post("branches",{repository:en.repository}):
      await post("snapshots",{repository:en.repository,commitSha:choice});
    if(b.repository!==en.repository)throw Error("Repository mismatch.");
    const row=choice==="main"?record(list(b.branches).find(x=>record(x).name===en.branch)):b;
    const sha=str(row.commitSha),id=str(row.snapshotId);
    if(!id || !en.pins.some(p=>p.commitSha===sha) || (choice!=="main" && (sha!==choice || row.branch!==en.branch)))
      throw Error("Snapshot did not match an enrolled revision.");
    const s={id,sha};setSnap(s);log("Open revision",events(b.trace));await listing(s,"");
  }
  async function analyze(){
    if(!snap||!file)return;
    const b=await post("analyze",{snapshotId:snap.id,path:file}),t=events(b.trace);
    if(t.length!==2 || t[0].server!=="github" || t[0].tool!=="get_file_contents" ||
       t[1].server!=="sevc-analysis" || t[1].tool!=="analyze_source" ||
       !t[0].requestId || t[0].requestId!==t[1].requestId || t.some(e=>e.outcome!=="ok"))
      throw Error("The backend did not return the expected ordered two-server trace.");
    const x=record(b.provenance);
    if(x.repository!==en.repository || x.branch!==en.branch || x.commitSha!==snap.sha || x.path!==file ||
       !/^[0-9a-f]{40}$/.test(str(x.blobSha)) || !/^[0-9a-f]{64}$/.test(str(x.sourceSha256)) ||
       typeof x.byteLength!=="number" || !Number.isSafeInteger(x.byteLength) || x.byteLength<1)
      throw Error("Returned source provenance did not match the selection.");
    const p:Provenance={repository:en.repository,branch:en.branch,commitSha:snap.sha,path:file,
      blobSha:str(x.blobSha),sourceSha256:str(x.sourceSha256),byteLength:x.byteLength};
    onDone(decodeResult({analysis:b.analysis,trace:t[1]},null),p,t);
  }
  const disabled=loading||status!=="ready";
  return <div className="gh-input">
    <div className="section-head"><strong>Read-only repository workspace</strong><span id="gh-status" className="tag">{status}</span></div>
    {status!=="ready"&&<p className="notice">GitHub is {status}. Paste code and Local file do not require GitHub.</p>}
    <div className="gh-fields">
      <label>Approved repository<select aria-label="Approved repository"><option>{en.repository}</option></select></label>
      <label>Revision<select id="gh-revision" value={choice} disabled={loading} onChange={e=>{clear();setChoice(e.target.value);}}>
        <option value="main">Current main · resolve and pin</option>
        {en.pins.map(p=><option key={p.commitSha} value={p.commitSha}>Enrolled · {p.commitSha.slice(0,12)}</option>)}
      </select></label>
      <button id="gh-open" className="action" disabled={disabled} onClick={()=>void run("Opening verified revision",open)}>Open revision</button>
    </div>
    <p className="footnote">Only enrolled commits can be opened. A snapshot stays pinned if main moves and expires after 15 minutes.</p>
    {snap&&<><p>Pinned commit: <code id="gh-pin">{snap.sha}</code></p>
      <div className="toolbar"><strong>/{dir.directory}</strong>
        {dir.directory&&<button disabled={disabled} onClick={()=>void run("Browsing parent",()=>listing(snap,dir.directory.split("/").slice(0,-1).join("/")))}>Up one directory</button>}
        <button disabled={disabled} onClick={()=>void run("Reading directory",()=>listing(snap,dir.directory))}>Refresh directory</button></div>
      <div className="toolbar">{dir.dirs.map(d=><button key={d} data-dir={d} disabled={disabled}
        onClick={()=>void run("Reading directory",()=>listing(snap,d))}><Icon name="folder"/>{d.split("/").pop()}</button>)}</div>
      <label>C/C++ file<select id="gh-file" value={file} disabled={disabled} onChange={e=>{onReset();setMsg("");setFile(e.target.value);}}>
        <option value="">Select a file ({dir.files.length} available here)</option>
        {dir.files.map(f=><option key={f} value={f}>{f}</option>)}</select></label>
      <button id="gh-analyze" className="action" disabled={disabled||!file} onClick={()=>void run("Analyzing pinned file",analyze)}>Analyze verified file</button></>}
    {msg&&<p id="gh-error" role="alert" className="notice">{msg}</p>}
    {!!browse.length&&<details><summary>Repository browsing activity</summary>{browse.map((x,i)=>
      <div key={i}><strong>{x.op}</strong>{x.t.length?<TraceRows rows={x.t}/>:<p className="footnote">No new MCP call reported.</p>}</div>)}</details>}
  </div>;
}
