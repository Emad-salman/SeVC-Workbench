import { useEffect, useRef, useState } from "react";
import { readServices, type Services, type State } from "./api/services";
import "./styles/workbench.css";

const pages = ["Dashboard", "Analyze", "Model & Evaluation"] as const;
type Page = typeof pages[number];
const links: Record<Page,string> = {
  Dashboard:"#/dashboard", Analyze:"#/analyze", "Model & Evaluation":"#/model"
};
function current(): Page {
  return pages.find(page => links[page] === window.location.hash) ?? "Dashboard";
}
const labels: Record<State,string> = {
  checking:"Checking", ready:"Ready", disabled:"Disabled", unavailable:"Unavailable",
  unknown:"Status unknown", unreachable:"Backend unreachable"
};

function TracePanel() {
  return <section className="panel trace-panel" aria-labelledby="trace-title">
    <div className="section-head"><span className="kicker">Execution evidence</span><span className="tag">MCP</span></div>
    <h2 id="trace-title">Multiple MCP execution trace</h2>
    <p className="trace-empty">No analysis request in this session.</p>
    <p className="muted">Service status checks do not call analysis tools. Tool names, outcomes and elapsed times belong here only when a backend response supplies a trace.</p>
  </section>;
}
function ServiceCard({title,kind,value}:{title:string;kind:string;value:State}) {
  return <article className="service">
    <span className="kicker">{kind}</span><h3>{title}</h3>
    <span className={"badge state-"+value}><i aria-hidden="true"/>{labels[value]}</span>
  </article>;
}
function ModelPage() {
  return <><section className="hero"><span className="kicker">Experiment record</span>
    <h1>Model &amp; Evaluation</h1><p>The frozen epoch-10 BiGRU scores candidate slices at a threshold of 0.650.</p></section>
    <section className="panel"><h2>Held-out slice classification</h2>
    <p className="muted">These figures measure classification of labeled SeVC slices. They do not measure how often the application finds vulnerabilities in whole files.</p>
    <div className="table-wrap"><table><caption>Positive class: label 1</caption>
      <thead><tr>{["Split","Accuracy","Precision","Recall","F1"].map(x=><th key={x} scope="col">{x}</th>)}</tr></thead>
      <tbody><tr><th scope="row">Validation</th><td>95.42%</td><td>89.80%</td><td>86.36%</td><td>88.04%</td></tr>
      <tr><th scope="row">Held-out Test</th><td>94.85%</td><td>86.33%</td><td>87.46%</td><td>86.89%</td></tr></tbody>
    </table></div>
    <p className="footnote">100,614 training · 12,577 validation · 12,577 held-out slices. Checkpoint and threshold selected on validation.</p></section></>;
}
export function App() {
  const [page,setPage] = useState<Page>(current);
  const [status,setStatus] = useState<Services>({analysis:"checking",github:"checking",checked:null});
  const [busy,setBusy] = useState(false);
  const running = useRef(false);
  async function refresh() {
    if (running.current) return;
    running.current=true; setBusy(true);
    try { setStatus(await readServices()); }
    finally { running.current=false; setBusy(false); }
  }
  useEffect(() => {
    const change=()=>setPage(current());
    window.addEventListener("hashchange",change);
    void refresh();
    return ()=>window.removeEventListener("hashchange",change);
  },[]);
  useEffect(()=>{ document.title = `${page} · SeVC Workbench`; },[page]);
  const detail = status.github==="disabled" ? "GitHub was not enabled for this backend session." :
    status.github==="unavailable" ? "GitHub is enabled, but its MCP connection is unavailable." :
    status.github==="unreachable" ? "The UI host could not reach the backend." :
    status.github==="ready" ? "The backend reports a ready GitHub MCP connection." :
    status.github==="unknown" ? "A valid GitHub status response was not received." : "Reading backend status.";
  return <div className="layout">
    <a className="skip" href="#main-content" onClick={e=>{e.preventDefault();document.getElementById("main-content")?.focus();}}>Skip to content</a>
    <aside className="rail">
      <div className="brand"><b aria-hidden="true">SV</b><span>SeVC<strong>Workbench</strong></span></div>
      <nav aria-label="Main navigation">{pages.map((p,i)=><a key={p} href={links[p]} aria-current={page===p?"page":undefined}>
        <span aria-hidden="true">0{i+1}</span>{p}</a>)}</nav>
      <div className="rail-note">King Faisal University<br/><strong>Computer Science</strong></div>
    </aside>
    <main id="main-content" tabIndex={-1} className="content">
      <header className="top"><span>Workbench <span aria-hidden="true">/</span> <strong>{page}</strong></span><span className="tag">Local workspace</span></header>
      {page==="Dashboard" ? <>
        <section className="hero"><span className="kicker">Source review console</span><h1>Dashboard</h1>
          <p>Review C/C++ candidate slices and follow the evidence from source to model verdict.</p>
        </section>
        <section className="panel" aria-labelledby="services-title">
          <div className="section-head"><div><span className="kicker">Connections</span><h2 id="services-title">Service status</h2></div>
            <button type="button" onClick={()=>void refresh()} disabled={busy}>{busy?"Checking…":"Refresh status"}</button></div>
          <div className="services" aria-live="polite">
            <ServiceCard kind="Local inference" title="Analysis service" value={status.analysis}/>
            <ServiceCard kind="Repository source" title="GitHub connection" value={status.github}/>
          </div><p className="footnote">{detail} {status.checked && `Last checked ${status.checked}.`}</p>
        </section>
        <TracePanel/>
        <a className="action" href={links.Analyze}>Open analysis workspace <span aria-hidden="true">→</span></a>
      </> : page==="Analyze" ? <>
        <section className="hero"><span className="kicker">Source review</span><h1>Analyze</h1>
          <p>One candidate is one review item. A flagged slice needs human review; it is not a confirmed vulnerability.</p></section>
        <section className="panel"><h2>Analysis inputs</h2><p className="muted">Submission controls are not connected in this shell build.</p>
          <dl><dt>Paste or local file</dt><dd>Review C/C++ source text without compiling or executing it.</dd>
          <dt>GitHub file</dt><dd>Only enrolled commits of Emad-salman/sevc-mcp-demo are eligible. Moving the main branch does not enroll a new revision.</dd></dl>
        </section><TracePanel/>
      </> : <ModelPage/>}
    </main></div>;
}
