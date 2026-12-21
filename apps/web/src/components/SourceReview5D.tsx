import {Legend,roleKey} from '../final5d/UI';
import { useEffect, useMemo, useRef, useState } from "react";
import { type Finding } from "../api/review";

const words=new Set(("alignas auto bool break case catch char class const constexpr continue default delete do double else enum explicit extern false float for goto if inline int long namespace new nullptr operator private protected public register reinterpret_cast return short signed sizeof static static_cast struct switch template this throw true try typedef typename union unsigned using virtual void volatile wchar_t while").split(" "));
type Piece={s:string;k:string};
function color(source:string) {
  const rows:Piece[][]=[[]];
  function put(s:string,k:string) {
    const parts=s.split("\n");
    parts.forEach((p,i)=>{if(i)rows.push([]);if(p)rows[rows.length-1].push({s:p,k});});
  }
  // Display lexer only. It never feeds the classifier and emits React text, not HTML.
  const re=/\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*|"(?:\\[^\n]|[^"\\\n])*"?|'(?:\\[^\n]|[^'\\\n])*'?|#[A-Za-z_]\w*|\b(?:0[xX][\da-fA-F]+|\d+(?:\.\d+)?)\w*|[A-Za-z_]\w*/g;
  let pos=0;
  for(const m of source.matchAll(re)){
    if(m.index>pos)put(source.slice(pos,m.index),"");
    const t=m[0], k=t.startsWith("/")?"comment":/^["']/.test(t)?"str":
      t.startsWith("#")?"directive":/^\d/.test(t)?"num":words.has(t)?"kw":"";
    put(t,k);pos=m.index+t.length;
  }
  if(pos<source.length)put(source.slice(pos),"");
  return rows;
}
const display=(s:string)=>s.replace(/\r$/,"");
export function SourceReview({source,items,index,select}:{source:string;items:Finding[];index:number;select:(n:number)=>void}) {
  const rows=useMemo(()=>color(source),[source]);
  const [mode,setMode]=useState<"source"|"slice">("source");
  const item=items[index];
  const [page,setPage]=useState(0);
  const box=useRef<HTMLDivElement>(null);
  const pageSize=60;
  useEffect(()=>{setPage(Math.floor(((item?.lineNumber??1)-1)/pageSize));},[item]);
  useEffect(()=>{
    const el=box.current?.querySelector<HTMLElement>('[data-origin="true"]');
    if(el && box.current) box.current.scrollTop+=el.getBoundingClientRect().top-box.current.getBoundingClientRect().top-65;
  },[item,page,mode]);
  const roles=new Map(item?.slice.map(l=>[l.n,l.role]));
  const onLine=useMemo(()=>{
    const m=new Map<number,number[]>();
    items.forEach((c,i)=>m.set(c.lineNumber,[...(m.get(c.lineNumber)??[]),i]));return m;
  },[items]);
  const sliceMode=mode==="slice" && !!item;
  const numbers=sliceMode?item.slice.map(l=>l.n):Array.from({length:Math.min(pageSize,Math.max(0,rows.length-page*pageSize))},(_,i)=>page*pageSize+i+1);
  return <section className="panel codepanel"><div className="section-head"><h2>Source evidence</h2>
    <div className="switch"><button aria-pressed={!sliceMode} onClick={()=>setMode("source")}>Source</button>
    <button disabled={!item} aria-pressed={sliceMode} onClick={()=>setMode("slice")}>Slice</button></div></div>
    <p className="footnote">{sliceMode?"Only returned slice lines, in backend order.":"Original line numbers. Select a numbered finding beside its line."}</p>
    <Legend/><div className="codebox" ref={box} tabIndex={0} aria-label={sliceMode?"Selected slice":"Highlighted source"}>
      {numbers.map((n,j)=>{
        const role=roles.get(n);
        const returned=sliceMode?item.slice[j].text:null;
        const bits=rows[n-1]??[];
        const useOriginal=returned===null || display(returned)===display(bits.map(p=>p.s).join(""));
        return <div className={"coderow "+(role?"in-slice ":"")+(role==="origin"?"origin":"")} key={`${j}-${n}`} data-origin={role==="origin"} data-palette={roleKey(role)} data-line={n}>
          <span className="gutter">{n}</span><span className="linemeta">
          {(onLine.get(n)??[]).map(i=><button className="marker" key={i} aria-label={`Select finding ${items[i].id} on line ${n}`} onClick={()=>select(i)}>#{items[i].id}</button>)}
          {role&&<small>{role}</small>}</span>
          <code>{useOriginal?bits.map((p,k)=><span key={k} className={p.k?"lex-"+p.k:undefined}>{display(p.s)}</span>):display(returned!)}</code>
        </div>;
      })}
    </div>
    {!sliceMode && rows.length>pageSize && <div className="pager"><button disabled={!page} onClick={()=>setPage(page-1)}>Previous lines</button>
    <span>{page*pageSize+1}–{Math.min(rows.length,(page+1)*pageSize)} of {rows.length}</span>
    <button disabled={(page+1)*pageSize>=rows.length} onClick={()=>setPage(page+1)}>Next lines</button></div>}
  </section>;
}
