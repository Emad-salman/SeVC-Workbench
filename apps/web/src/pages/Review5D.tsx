import {pct,roleKey} from '../final5d/UI';
import {GitHubInput,TraceRows,ProvenancePanel,VerifiedSlice,type Provenance} from '../components/GitHub5D';
import { useRef, useState } from "react";
import { analyze, categories, readFileSource, ReviewError, type Activity, type ReviewResult } from "../api/review5c";
import { SourceReview } from "../components/SourceReview5D";
import { example } from "../data/review-example";
import "../styles/review.css";

export function Execution({activity}:{activity:Activity|null}){
  const rows=activity?.events??(activity?.event?[activity.event]:[]);
  return <section className="panel trace-panel analysis-trace"><span className="kicker">Execution evidence</span>
    <h2>Multiple MCP execution trace</h2>{rows.length?<TraceRows rows={rows}/>:
    <p className="muted">{activity?.failed?"No MCP events were reported for this failure.":"No analysis request to display."}</p>}</section>;
}
export function Review({activity,notify,github}:{github:string;activity:Activity|null;notify:(a:Activity|null)=>void}) {
  const [mode,setMode]=useState<"paste"|"file"|"github">("paste");
  const [prov,setProv]=useState<Provenance|null>(null);
  const [text,setText]=useState(""),[name,setName]=useState(""),[message,setMessage]=useState("");
  const [busy,setBusy]=useState(""),[result,setResult]=useState<ReviewResult|null>(null),[idx,setIdx]=useState(0);
  const lock=useRef(false),picker=useRef<HTMLInputElement>(null);
  function invalidate(){setProv(null);setResult(null);setIdx(0);setMessage("");notify(null);}
  function reset(next=mode){if(lock.current)return;invalidate();setText("");setName("");setMode(next);if(picker.current)picker.current.value="";}
  async function load(file:File|undefined){
    if(!file || lock.current)return;
    lock.current=true;invalidate();setText("");setName("");setBusy("Reading file…");
    try {const s=await readFileSource(file);setText(s);setName(file.name);}
    catch(e){setMessage(e instanceof Error?e.message:"Could not read file.");}
    finally {lock.current=false;setBusy("");}
  }
  async function submit(){
    if(lock.current||!text.trim())return;
    lock.current=true;invalidate();setBusy("Waiting for the analysis backend…");
    try {const r=await analyze(text);setResult(r);notify({event:r.event,count:r.items.length,failed:false});}
    catch(e){
      setMessage(e instanceof Error && (e.name==="TimeoutError" || e.name==="AbortError")?
        "The response deadline expired. No retry was sent.":e instanceof Error?e.message:"Analysis failed.");
      notify({event:e instanceof ReviewError?e.event:null,count:null,failed:true});
    } finally {lock.current=false;setBusy("");}
  }
  const c=result?.items[idx];
  return <div className="review"><section className="reviewhead"><span className="kicker">Source review</span>
    <h1>Analyze</h1><p>Inspect candidate slices in C/C++ source. A flag calls for review; it does not confirm a vulnerability.</p></section>
    <section className="panel inputpanel"><div className="section-head"><h2>Source input</h2><div className="switch">
      <button disabled={!!busy} aria-pressed={mode==="paste"} onClick={()=>mode!=="paste"&&reset("paste")}>Paste code</button>
      <button id="file-mode" disabled={!!busy} aria-pressed={mode==="file"} onClick={()=>mode!=="file"&&reset("file")}>Local file</button>
      <button id="github-mode" disabled={!!busy} aria-pressed={mode==="github"} onClick={()=>mode!=="github"&&reset("github")}>GitHub</button></div></div>
      {mode==="github"?<GitHubInput status={github} onReset={invalidate}
        onBusy={s=>{lock.current=!!s;setBusy(s);}}
        onFailure={t=>notify({event:null,events:t,count:null,failed:true})}
        onDone={(r,p,t)=>{setResult(r);setIdx(0);setName(p.path);setProv(p);notify({event:r.event,events:t,count:r.items.length,failed:false});}}/>:
      mode==="paste"?<><label htmlFor="paste-source">C/C++ source</label>
        <textarea id="paste-source" spellCheck={false} disabled={!!busy} value={text} placeholder="Paste one C/C++ source file here…"
          onChange={e=>{invalidate();setText(e.target.value);}}/></>:
        <><label htmlFor="local-source">Choose a UTF-8 C/C++ source or header file</label>
        <input ref={picker} id="local-source" type="file" disabled={!!busy} accept=".c,.h,.cc,.hh,.cpp,.hpp,.cxx,.hxx" onChange={e=>void load(e.target.files?.[0])}/>
        {name&&<p className="footnote">Selected: {name} · {new TextEncoder().encode(text).length.toLocaleString()} bytes</p>}</>}
      {mode!=="github"&&<div className="toolbar"><button id="submit-source" className="action" disabled={!!busy||!text.trim()} onClick={()=>void submit()}>Analyze source</button>
        {mode==="paste"&&<button id="load-example" disabled={!!busy} onClick={()=>{invalidate();setText(example);}}>Load review example</button>}
        <button disabled={!!busy} onClick={()=>reset()}>Clear session</button>
        <span className="footnote">UTF-8 JSON request limit: 256 KiB</span></div>}
      <div role="status">{busy}</div>{message&&<p role="alert" className="notice">{message}</p>}
    </section>
    <Execution activity={activity}/>{result&&<><div className="resultbar" aria-live="polite"><strong>{result.items.length} candidate{result.items.length===1?"":"s"}</strong>
      <span>{result.items.filter(x=>x.flag).length} flagged for review</span><span>{name||"Pasted source"}</span></div>
      {!result.items.length?<p className="panel">No candidate patterns detected. No slices were scored. This does not establish that the source is safe.</p>:
       !result.items.some(x=>x.flag)&&<p className="panel">Candidates were scored; none reached the frozen threshold.</p>}
      <div className="reviewgrid">
        <section className="panel findingpanel"><span className="kicker">Backend order</span><h2>Findings</h2>
          <div className="findinglist">{result.items.map((x,i)=><button key={x.id} data-finding={String(x.id)} aria-pressed={i===idx} onClick={()=>setIdx(i)}>
            <strong>#{x.id} · {x.category}</strong><span className="cand-pct" data-candidate-score={String(x.score)} title={"Raw score: "+String(x.score)}>{pct(x.score)}</span><span>Line {x.lineNumber}</span><code>{x.trigger}</code>
            <small>{x.flag?"Flagged for review":"Below threshold"}</small></button>)}</div>
        </section>
        {prov?<VerifiedSlice finding={c}/>:<SourceReview source={text} items={result.items} index={idx} select={setIdx}/>}
        <section className="panel inspector"><span className="kicker">Finding inspector</span>
          {c?<><h2>#{c.id} · {categories[c.category]}</h2><p className="muted">Line {c.lineNumber} · <code>{c.trigger}</code></p>
            <div className={c.flag?"verdict flagged":"verdict"} data-verdict>{c.flag?"Flagged for review":"Below threshold"}</div>
            <dl><dt>Model score</dt><dd className="primary-score" data-score-pct>{pct(c.score)}</dd><dt>Raw score</dt><dd><code data-score>{String(c.score)}</code></dd><dt>Frozen threshold</dt><dd>0.650</dd></dl>
            <details open><summary>Slice roles · {c.slice.length} lines</summary><ol className="rolelist">
              {c.slice.map((l,i)=><li key={i} data-palette={roleKey(l.role)}><span>Line {l.n}</span><code>{l.role}</code></li>)}</ol></details>
            <details><summary>Normalized tokens · {c.tokens.length}</summary><pre data-tokens>{c.tokens.join(" ")}</pre></details>
            <details><summary>Model-visible token IDs · {c.ids.length}</summary><pre data-ids>{c.ids.join(" ")}</pre></details>
            {c.tokens.length>200&&<p className="footnote">Model input ends after token 200. The normalized sequence above is retained in full.</p>}
          </>:<p className="muted">No candidate selected.</p>}
        </section></div></>}
    {prov&&<ProvenancePanel p={prov}/>}
  </div>;
}
