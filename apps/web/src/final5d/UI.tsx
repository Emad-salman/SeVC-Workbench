import {useEffect,useState} from "react";
import type {Activity} from "../api/review5c";
import {history,historySha} from "../data/history5d";

const paths:Record<string,string>={
 shield:"M12 2 21 6v6c0 5-3.7 8-9 10-5.3-2-9-5-9-10V6z M8 12l3 3 5-6",
 dashboard:"M3 3h7v8H3z M14 3h7v5h-7z M14 12h7v9h-7z M3 15h7v6H3z",
 analyze:"m7 7-5 5 5 5 M17 7l5 5-5 5 M14 4l-4 16",
 model:"M3 3v18h18 M6 15l4-5 4 2 6-8",
 folder:"M2 6h7l2 2h11v12H2z",copy:"M8 8h12v13H8z M16 5V2H3v14h2",
 trace:"M6 5v14 M6 7h7l4 4h4 M6 17h7",arrow:"M4 12h15 M13 6l6 6-6 6"
};
export function Icon({name}:{name:string}){return <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false"><path d={paths[name]}/></svg>}
export function pct(n:number){return (n*100).toFixed(2)+"%";}
export function Legend(){return <div className="role-legend" aria-label="Slice role legend">{["origin","data","control","forward"].map(r=><span key={r} data-palette={r}><i/>{r}</span>)}</div>}
export function roleKey(role?:string){const r=(role??"").toLowerCase();if(r==="ctrl")return "control";if(r==="fwd")return "forward";return ["origin","forward","control","data"].find(k=>r.includes(k))??"other";}
export function CopyId({value,label}:{value:string;label:string}){
 const [msg,set]=useState("");useEffect(()=>set(""),[value]);
 return <><button className="copyid" type="button" title={"Copy "+label} aria-label={"Copy "+label} data-copy={label} onClick={async()=>{
   try{await navigator.clipboard.writeText(value);set("Copied");}catch{set("Select the value to copy");}
 }}><Icon name="copy"/></button><small className="copy-msg" role="status">{msg}</small></>;
}
export function useSession(){
 const [activity,setActivity]=useState<Activity|null>(null),[last,setLast]=useState<Activity|null>(null);
 const [stats,setStats]=useState({reviews:0,findings:0,calls:0,failures:0});
 function notify(a:Activity|null){
   setActivity(a);if(!a)return;setLast(a);
   setStats(s=>({reviews:s.reviews+(a.failed?0:1),findings:s.findings+(a.count??0),
     calls:s.calls+(a.events?.length??(a.event?1:0)),failures:s.failures+(a.failed?1:0)}));
 }return {activity,last,stats,notify};
}
export function SessionPanel({s}:{s:ReturnType<typeof useSession>["stats"]}){
 return <div className="session-grid" aria-label="This tab's session totals">{[
   ["Reviews completed",s.reviews],["Candidates returned",s.findings],["Analysis-trace events",s.calls],["Failed reviews",s.failures]
 ].map(([k,v])=><div key={k}><span>{k}</span><strong data-stat={k}>{v}</strong></div>)}</div>;
}
export function Architecture(){return <section className="panel arch"><span className="kicker">System design · static reference</span><h2>How a review reaches the model</h2>
 <dl><dt>01 · Workbench</dt><dd>Paste, local upload, or one C/C++ file at an enrolled revision.</dd>
 <dt>02 · Local host</dt><dd>Validates the request and coordinates two independent MCP connections.</dd>
 <dt>03 · GitHub MCP</dt><dd>Repository input only. The backend verifies commit, tree, blob and source bytes before analysis.</dd>
 <dt>04 · SeVC MCP</dt><dd>Finds candidates, builds slices and scores the first 200 normalized tokens using the frozen BiGRU.</dd></dl>
 </section>}
function Plot({kind}:{kind:"loss"|"quality"}){
 const quality=kind==="quality",names=quality?["precision","recall","f1"] as const:["train","val"] as const;
 const ceiling=quality?1:Math.max(.1,Math.ceil(10*Math.max(...history.flatMap(r=>[r.train,r.val])))/10);
 const X=(i:number)=>42+i*430/(history.length-1),Y=(v:number)=>140-v*116/ceiling;
 const title=quality?"Validation precision, recall and F1":"Training and validation loss";
 const label=(k:string)=>(({train:"Train BCE",val:"Validation BCE",precision:"Precision",recall:"Recall",f1:"F1"} as Record<string,string>)[k]??k);
 return <section className="panel plot"><span className="kicker">Epoch history</span><h2>{title}</h2>
 <svg viewBox="0 0 496 170" role="img" aria-label={title+" across twelve epochs; exact values in the table below."}>
 {[0,.5,1].map(f=><g key={f}><line x1="42" x2="472" y1={Y(f*ceiling)} y2={Y(f*ceiling)} className="gridline"/>
 <text x="36" y={Y(f*ceiling)+4} textAnchor="end">{quality?f*100+"%":(f*ceiling).toFixed(2)}</text></g>)}
 <line x1={X(9)} x2={X(9)} y1="20" y2="140" className="epochmark"/>
 {[0,3,6,9,11].map(i=><text key={i} x={X(i)} y="160" textAnchor="middle">{i+1}</text>)}
 {names.map((k,i)=><polyline key={k} className={"curve curve"+i} points={history.map((r,j)=>X(j)+","+Y(r[k])).join(" ")}/>)}</svg>
 <div className="plotkey">{names.map((k,i)=><span key={k} className={"key"+i}>{label(k)}</span>)}<small>Dashed vertical: selected epoch 10</small></div></section>;
}
export function Evaluation(){return <div className="eval"><section className="hero"><span className="kicker">Experiment record / SeVC</span><h1>Model &amp; Evaluation</h1>
 <p>Frozen epoch 10 · decision threshold 0.650 · one held-out evaluation after selection.</p></section>
 <div className="session-grid">{[["Accuracy","94.85%"],["Precision · label 1","86.33%"],["Recall · label 1","87.46%"],["F1 · label 1","86.89%"]].map(([l,v])=><div key={l}><span>{l}</span><strong>{v}</strong></div>)}</div>
 <div className="evalgrid"><section className="panel"><span className="kicker">Held-out slices · n = 12,577</span><h2>Confusion matrix</h2>
 <table className="matrix"><caption>Rows: dataset label. Columns: model verdict.</caption><thead><tr><th>Actual / predicted</th><th>Label 0</th><th>Label 1</th></tr></thead>
 <tbody><tr><th>Label 0</th><td className="hit">TN <b>9,781</b></td><td>FP <b>340</b></td></tr>
 <tr><th>Label 1</th><td>FN <b>308</b></td><td className="hit">TP <b>2,148</b></td></tr></tbody></table>
 <p>Of 2,456 slices labeled positive, 2,148 were flagged and 308 were missed.</p></section>
 <section className="panel"><span className="kicker">Interpretation</span><h2>What these numbers measure</h2>
 <p>These are classification metrics on labeled, pre-existing SeVC slices. They do not measure end-to-end vulnerability detection accuracy on entire files or repositories.</p>
 <p>The application first has to find a candidate and build a useful slice. It can miss code at either step. A high score calls for human review; a low score does not establish safety. Scores are not calibrated risk probabilities.</p>
 <p>Case and relatedness grouping reduces leakage; it does not establish that every related example was identified.</p></section>
 <Plot kind="loss"/><Plot kind="quality"/>
 <section className="panel"><span className="kicker">Dataset preparation</span><h2>From release to split</h2>
 <p>420,627 released slices → normalized tokens → conflicting full sequences excluded and equal-label duplicates collapsed → 163,326 representatives. Quarantining cross-family full sequences and visible prefixes left 125,768.</p>
 <p>Train 100,614 · Validation 12,577 · Held-out 12,577. Family groups stayed together. The 689-entry vocabulary was fitted on Train only.</p></section>
 <section className="panel"><span className="kicker">Model architecture</span><h2>How a slice is scored</h2>
 <p>Up to 200 token IDs → 48-dimensional embeddings → bidirectional GRU (64 per direction) → masked max pooling → dropout 0.30 during training → one output logit.</p>
 <p>76,977 parameters · FP32 · RTX 3060 · Adam 0.002 · batch 64 · weighted BCE. Validation selected the checkpoint and threshold; epoch 10 validation F1 was 88.04%.</p></section></div>
 <details className="panel"><summary>Exact epoch aggregates and history fingerprint</summary><div className="table-wrap"><table>
 <thead><tr>{["Epoch","Train BCE","Validation BCE","Precision","Recall","F1"].map(x=><th key={x}>{x}</th>)}</tr></thead>
 <tbody>{history.map(r=><tr key={r.epoch}>{[r.epoch,r.train,r.val,r.precision,r.recall,r.f1].map((x,i)=><td key={i}>{String(x)}</td>)}</tr>)}</tbody></table></div>
 <p>History SHA-256: <code>{historySha}</code>. Loss is weighted BCE. Quality curves use the validation threshold recorded at each epoch; the deployed threshold stays fixed.</p></details></div>}
