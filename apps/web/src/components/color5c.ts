const words=new Set(("alignas auto bool break case catch char class const constexpr continue default delete do double else enum explicit extern false float for goto if inline int long namespace new nullptr operator private protected public register reinterpret_cast return short signed sizeof static static_cast struct switch template this throw true try typedef typename union unsigned using virtual void volatile wchar_t while").split(" "));
type Piece={s:string;k:string};
export function color(source:string) {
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
