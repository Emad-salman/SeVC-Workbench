"""Slice normalisation shared by training and the web tool (mirror of model.js)."""
import re, json, fnmatch
from pathlib import Path

API = [a.strip().rstrip(".") for a in json.load(open(Path(__file__).resolve().parent / "api_list.json"))]
API_EXACT = set(a for a in API if "*" not in a)
API_WILD = [a for a in API if "*" in a]
KW = set("if else for while do switch case break continue return sizeof int char long short unsigned signed float double void struct union enum const static extern typedef volatile goto default NULL bool true false".split())
TYPE = re.compile(r"^(u?int\d*_t|size_t|ssize_t|wchar_t|FILE|time_t|off_t)$")
TOK = re.compile(r'[A-Za-z_]\w*|\d+(?:\.\d+)?|""|->|\+\+|--|<<=?|>>=?|[<>=!+\-*/%&|^]=|&&|\|\||\S')
DROP = {";", "{", "}"}

def is_api(w):
    return w in API_EXACT or any(fnmatch.fnmatchcase(w, p) for p in API_WILD)

def normalize(lines):
    """list of source lines of one slice -> list of tokens (VARn / FUNn for user names)."""
    m = {}; nv = nf = 0; out = []
    for t in lines:
        t = re.sub(r'"(?:\\.|[^"\\])*"', '""', t)
        t = re.sub(r"//.*$", "", t)
        toks = TOK.findall(t)
        for i, w in enumerate(toks):
            if w in DROP: continue
            if not re.match(r"[A-Za-z_]", w): out.append(w); continue
            if w in KW or TYPE.match(w): out.append(w); continue
            call = i + 1 < len(toks) and toks[i + 1] == "("
            if call and is_api(w): out.append(w); continue
            if w in m: out.append(m[w]); continue
            if call: nf += 1; m[w] = "FUN%d" % nf
            else: nv += 1; m[w] = "VAR%d" % nv
            out.append(m[w])
    return out
