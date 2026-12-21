import {Review,Execution} from './pages/Review5D';
import {Architecture,Evaluation,Icon,SessionPanel,useSession} from './final5d/UI';
import { useEffect, useRef, useState } from "react";
import { readServices, type Services, type State } from "./api/services";
import "./styles/workbench.css";
import "./styles/final5d.css";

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

function ServiceCard({title,kind,value}:{title:string;kind:string;value:State}) {
  return <article className="service">
    <span className="kicker">{kind}</span><h3>{title}</h3>
    <span className={"badge state-"+value}><i aria-hidden="true"/>{labels[value]}</span>
  </article>;
}

export function App() {
  const {activity,last,stats,notify}=useSession();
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
    const timer=window.setInterval(()=>{if(!document.hidden)void refresh();},30000); return ()=>{clearInterval(timer);window.removeEventListener("hashchange",change);};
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
      <div className="brand"><b aria-hidden="true"><Icon name="shield"/></b><span>SeVC<strong>Workbench</strong></span></div>
      <nav aria-label="Main navigation">{pages.map((p,i)=><a key={p} href={links[p]} aria-current={page===p?"page":undefined}>
        <Icon name={["dashboard","analyze","model"][i]}/>{p}</a>)}</nav>
      <div className="rail-note">King Faisal University<br/><strong>Computer Science</strong></div>
    </aside>
    <main id="main-content" tabIndex={-1} className="content">
      <header className="top"><span>Workbench <span aria-hidden="true">/</span> <strong>{page}</strong></span><span className="tag">Local workspace</span></header>
      {page==="Dashboard" ? <>
        <section className="hero"><span className="kicker">Research operations / overview</span><h1>Security workbench</h1>
          <p>Review C/C++ candidate slices and follow the evidence from source to model verdict.</p>
        </section>
        <p className="footnote">This tab since load · analysis responses only; status checks and repository browsing are excluded.</p><SessionPanel s={stats}/><div className="dashboard-grid"><section className="panel" aria-labelledby="services-title">
          <div className="section-head"><div><span className="kicker">Connections</span><h2 id="services-title">Service status</h2></div>
            <button type="button" onClick={()=>void refresh()} disabled={busy}>{busy?"Checking…":"Refresh status"}</button></div>
          <div className="services" aria-live="polite">
            <ServiceCard kind="Local inference" title="Analysis service" value={status.analysis}/>
            <ServiceCard kind="Repository source" title="GitHub connection" value={status.github}/>
          </div><p className="footnote">{detail} {status.checked && `Last checked ${status.checked}.`}</p>
        </section>
        <Architecture/></div><Execution activity={last}/>
<a className="action" href={links.Analyze}>Open analysis workspace <span aria-hidden="true">→</span></a>
      </> : page==="Model & Evaluation" ? <Evaluation/> : null}
    <div hidden={page!=="Analyze"}><Review github={status.github} activity={activity} notify={notify}/></div></main></div>;
}
