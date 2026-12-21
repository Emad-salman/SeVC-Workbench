"""KFU SeVC preparation v1.1. Python 3.12 standard library. No network or training.
Save beside stage4_normalized.jsonl.gz; run once with the project's Python.
The experimental decisions (including eligibility and the split) live in this file.
"""
from __future__ import annotations
import csv
import gzip
import hashlib
import io
import json
import math
import platform
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEST = ROOT / "stage6_prepared_v1"
NAMES = ("train", "validation", "test")
RATIOS = (.8, .1, .1)
SEED, LIMIT, MIN_FREQ, SIZE_TOL = 7, 200, 3, .02
PAD, UNK = 0, 1
PIN = "e0e3e57ceb4792df11c16603dace3de2a21e97265918e99e475ca43846c5d91d"
CATS = ("API function call", "Arithmetic expression", "Array usage", "Pointer usage")
NORM = "stage4_normalized.jsonl.gz"
DEC = "stage5_exact_decisions/decisions.jsonl"
MEM = "stage5_exact_audit/members.sqlite"
PFX = "stage5_prefix200_audit/prefix_members.sqlite"
PATHS = "stage5_case_link_audit/candidate_case_paths.csv"
OPTIONAL = "stage5_verified_case_links.csv"
CVE = re.compile(r"(?<![A-Za-z0-9])CVE[-_](\d{4})[-_](\d{4,})(?![A-Za-z0-9])", re.I | re.ASCII)
# Strict scenario key: keep the entire CWE/behavior stem. Ignore only a terminal
# two-digit variant, optional translation-unit/role suffix, and C/C++ extension.
JULIET = re.compile(
    r"(CWE[0-9]+_[A-Za-z0-9_]+?__[A-Za-z0-9_]+)_"
    r"[0-9]{2}[a-z]?(?:_(?:bad|good(?:G2B|B2G)?)[0-9]*)?"
    r"\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)", re.ASCII)
CONFIG = dict(protocol="SeVC-prep-1.1", seed=SEED, ratios=dict(zip(NAMES,RATIOS)),
    maximum_absolute_split_fraction_error=SIZE_TOL, max_tokens=LIMIT, min_train_frequency=MIN_FREQ,
    pad_id=PAD, unk_id=UNK, vocabulary_order="frequency descending, then Unicode token ascending",
    full_conflict="exclude every member; other full groups use frozen representative",
    case_keys="verbatim keys from hashed candidate_case_paths.csv; numeric is not an origin label",
    hard_family_evidence=["same released case key", "same explicit CVE identifier",
                          "same specific Juliet-style scenario stem (conservative template guard)",
                          "optional documented, pre-existing case-pair CSV"],
    juliet_filename_fullmatch=JULIET.pattern, cve_filename_pattern=CVE.pattern,
    ambiguous_case="exclude sequences with any membership in a case with contradictory CVE metadata",
    hard_links_exclude=["shared normalized text alone", "generic basename", "CWE alone", "category", "label"],
    bridge_rule="before split: quarantine multi-family full groups, then all remaining members of multi-family visible prefixes",
    within_family_prefix="retain distinct full sequences, including mixed labels; never majority vote",
    split_allocator="whole families; largest first, weighted squared deviation in size/class totals; stable SHA-256 seed tie breaks; deterministic local moves",
    encoding_overlap_policy="keep Train intact. Quarantine Validation matching Train, then Test matching retained Train or Validation. No reallocation or vocabulary refit.",
    near_audit="distinct visible prefixes of equal length >=20, exactly one substitution anywhere; match a common half, verify the other half; skip mixed-split buckets above 64 distinct prefixes; descriptive only",
    test_policy="data custodian may stratify on aggregate pre-split labels and report class counts; no predictions, model selection or test-based retry",
    encoded_schema="variable-length ids, target only; right pad with 0 when batching; actual tokens never use 0",
    provenance="manifest group_id joins immutable members.sqlite, then category/block_1based joins normalized source; representative and all memberships preserved",
    test_seal="separate directory, no development loader; read-only guard and hashes, not encryption")

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def filehash(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def loadj(p):
    return json.loads(p.read_text(encoding="utf-8-sig"))

def wj(p, obj):
    p.write_text(json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")

def token_hash(ts):
    data = json.dumps(ts, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()

def tie(*xs):
    return hashlib.sha256(json.dumps([SEED,*xs],separators=(",",":")).encode()).digest()

@contextmanager
def jsonl_out(p):
    with p.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=3) as gz, io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as f:
        yield lambda obj: f.write(json.dumps(obj, ensure_ascii=False, separators=(",",":")) + "\n")

def read_csv(p):
    with p.open(encoding="utf-8-sig", newline="") as f:
        yield from csv.DictReader(f)

class Families:
    def __init__(self, keys):
        self.parents = {k:k for k in keys}
    def root(self, k):
        p = self.parents
        while p[k] != k:
            p[k] = p[p[k]]
            k = p[k]
        return k
    def join(self, a, b):
        a, b = self.root(a), self.root(b)
        if a != b:
            self.parents[max(a,b)] = min(a,b)

def allocate(eligible, fam, dec):
    """Use counts for stratification only. Neither tokens nor model scores enter."""
    groups = defaultdict(lambda: [0,0,0])
    for g in eligible:
        v = groups[fam[g]]
        v[0] += 1
        v[1+dec[g]["target"]] += 1
    total = [sum(v[i] for v in groups.values()) for i in range(3)]
    need(len(groups)>=3 and min(total)>0, "Not enough independent families or labels for three splits.")
    current = [[0,0,0] for _ in NAMES]
    order = sorted(groups, key=lambda k:(-groups[k][0],tie("order",k)))
    def delta(s,v,sign):
        r = RATIOS[s]
        return sum((((current[s][i]+sign*v[i])/total[i]-r)**2 -
                    (current[s][i]/total[i]-r)**2)/r for i in range(3))
    def add(s,v,sign):
        for i in range(3):
            current[s][i] += sign*v[i]
    assignment = {}
    for k in order:
        v = groups[k]
        s = min(range(3),key=lambda s:(delta(s,v,1),tie("dest",k,s)))
        assignment[k] = s
        add(s,v,1)
    for _ in range(6):
        changed = False
        for k in order:
            s, v = assignment[k], groups[k]
            if current[s][0] == v[0]:
                continue
            d = min((t for t in range(3) if t!=s), key=lambda t:(delta(t,v,1),tie("move",k,t)))
            if delta(s,v,-1)+delta(d,v,1) < -1e-15:
                add(s,v,-1); add(d,v,1); assignment[k]=d; changed=True
        if not changed:
            break
    return {g:NAMES[assignment[fam[g]]] for g in eligible}

def prepare(tmp):
    for folder in ("dev","manifests","sealed_test","audit"):
        (tmp/folder).mkdir()
    phases = ("stage4_normalization_report.json","stage5_exact_audit/report.json",
              "stage5_exact_decisions/report.json","stage5_prefix200_audit/report.json",
              "stage5_case_link_audit/report.json")
    n, x, d, p, c = [loadj(ROOT/i) for i in phases]
    need(all(v["status"]=="PASS" for v in (n,x,d,p)) and c["unresolved_paths"]==0
         and c["status"]=="AUDIT_COMPLETE_PROVISIONAL_KEYS", "Upstream audit incomplete.")
    hashes = {i:filehash(ROOT/i) for i in phases}
    expected = {NORM:n["normalized_sha256"], DEC:PIN, MEM:d["members_sqlite_sha256"],
                PFX:p["prefix_members_sqlite_sha256"], PATHS:c["path_inventory_sha256"]}
    need(expected[NORM]==x["input_sha256"]==d["normalized_sha256_as_recorded_in_audit"]==p["normalized_sha256"]
         and PIN==d["decisions_sha256"]==p["decisions_sha256"]
         and expected[MEM]==p["original_members_sha256"]==c["members_sqlite_sha256"]
         and expected[PFX]==c["prefix_members_sqlite_sha256"], "Audit hash chain mismatch.")
    for name, want in expected.items():
        hashes[name] = filehash(ROOT/name)
        need(hashes[name]==want, "Input SHA-256 mismatch: "+name)
    for opt in ("stage5_component_trace.json", OPTIONAL):
        if (ROOT/opt).exists():
            hashes[opt] = filehash(ROOT/opt)
    print("1/5  Frozen input hashes verified.", flush=True)

    dec, rep, conflicts = {}, {}, {}
    with (ROOT/DEC).open(encoding="utf-8") as f:
        for line in f:
            v=json.loads(line); g=v["group_id"]
            need(g not in dec and g not in conflicts,"Duplicate decision ID.")
            if v["decision"]=="exclude_conflict":
                conflicts[g]=v["member_count"]; continue
            need(v["decision"] in ("keep_one","keep_singleton") and v["target"] in (0,1),"Invalid decision.")
            r=v["representative"]; key=(r["category"],r["block_1based"])
            need(key not in rep,"Repeated representative locator.")
            dec[g]=v; rep[key]=g
    need(len(dec)==d["retained_total"]==163326 and len(conflicts)==d["conflict_groups"]
         and sum(conflicts.values())==d["conflict_rows"],"Exact decision counts differ.")
    paths={r["raw_source_path"]:r["candidate_case_key"] for r in read_csv(ROOT/PATHS)}
    need(len(paths)==c["distinct_source_paths"] and all(paths.values()),"Incomplete case inventory.")
    casekeys=set(paths.values()); ds=Families(casekeys)
    cv=defaultdict(set); stems=defaultdict(set); example_path={}
    for path,k in sorted(paths.items()):
        name=path.replace("\\","/").rsplit("/",1)[-1]
        for year,num in CVE.findall(name):
            ident="CVE-"+year+"-"+num
            cv[k].add(ident)
            example_path.setdefault((k,"CVE:"+ident),path)
        if k.startswith("cve:"):
            cv[k].add(k[4:].upper())
            example_path.setdefault((k,"CVE:"+k[4:].upper()),path)
        m=JULIET.fullmatch(name)
        if m and k.startswith("numeric:"):
            stems[k].add(m[1])
            example_path.setdefault((k,"TEMPLATE:"+m[1]),path)
    ambiguous={k for k in casekeys if len(cv[k])>1}
    anchor={}
    with jsonl_out(tmp/"audit/family_evidence.jsonl.gz") as emit:
        for k in sorted(casekeys):
            if k in ambiguous:
                emit(dict(case=k,ambiguous_cve_ids=sorted(cv[k]))); continue
            signals=sorted(["CVE:"+i for i in cv[k]]+["TEMPLATE:"+i for i in stems[k]])
            for sig in signals:
                other=anchor.setdefault(sig,k)
                ds.join(k,other)
                emit(dict(case=k,key=sig,anchor_case=other,example_source_path=example_path[k,sig]))
        if OPTIONAL in hashes:
            for r in read_csv(ROOT/OPTIONAL):
                a,b=r["case_a"],r["case_b"]; evidence=r["evidence"].strip()
                need(a in casekeys and b in casekeys and a not in ambiguous
                     and b not in ambiguous and evidence, "Invalid documented case pair.")
                ds.join(a,b); emit(dict(case=a,linked_case=b,evidence=evidence))
    family={k:ds.root(k) for k in casekeys if k not in ambiguous}
    with (tmp/"audit/case_families.csv").open("w",encoding="utf-8",newline="") as f:
        w=csv.writer(f); w.writerow(("case_key","family_id","ambiguous_cve"))
        w.writerows((k,family.get(k,""),int(k in ambiguous)) for k in sorted(casekeys))

    cases=defaultdict(set); cats=defaultdict(set); source_paths=defaultdict(set)
    prefix={}; length={}; member_check=Counter()
    uri=lambda name:(ROOT/name).resolve().as_uri()+"?mode=ro"
    with closing(sqlite3.connect(uri(MEM),uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS px",(uri(PFX),))
        db.execute("PRAGMA query_only=ON")
        for g,h,l,y in db.execute("SELECT group_id,prefix_sha256,full_token_count,target FROM px.prefix_members"):
            need(g in dec and dec[g]["target"]==y and l>0,"Prefix row inconsistent with decisions.")
            prefix[g]=h; length[g]=l
        for g,path,cat in db.execute("""SELECT m.group_id,m.source_path,m.category FROM main.members m
                   JOIN px.prefix_members p ON p.group_id=m.group_id"""):
            need(cat in CATS and path in paths,"Unrecognized provenance.")
            cases[g].add(paths[path]); cats[g].add(cat); source_paths[g].add(path); member_check[g]+=1
    need(prefix.keys()==dec.keys()==cases.keys() and
         all(member_check[g]==dec[g]["member_count"] for g in dec) and
         sum(member_check.values())==c["original_memberships_examined"], "Missing authorized memberships.")
    reason={}; fam={}; prefix_families=defaultdict(set)
    for g in sorted(dec):
        if cases[g]&ambiguous:
            reason[g]="ambiguous_CVE_metadata"; continue
        families={family[k] for k in cases[g]}
        if len(families)!=1:
            reason[g]="full_sequence_shared_across_families"; continue
        fam[g]=next(iter(families))
        prefix_families[prefix[g]].add(fam[g])
    for g in fam:
        if len(prefix_families[prefix[g]])>1:
            reason[g]="visible_prefix_shared_across_families"
    eligible=sorted(set(dec)-reason.keys())
    need(len(eligible)>0, "No eligible data after quarantining bridges.")
    assigned=allocate(eligible,fam,dec)
    with (tmp/"audit/assigned_families.csv").open("w",encoding="utf-8",newline="") as f:
        w=csv.writer(f); w.writerow(("family_id","assigned_split","rows_before_encoded_check"))
        family_sizes=Counter((fam[g],assigned[g]) for g in eligible)
        for (fk,split),cnt in sorted(family_sizes.items()):
            w.writerow((fk,split,cnt))
    print(f"2/5  Provenance grouped, {len(eligible):,} eligible before encoding. Families assigned once.",flush=True)

    # Interning reuses equal Python strings in memory only. No corpus-wide token IDs
    # or frequency information enter the vocabulary. Validate every retained rep.
    visible={}; raw_rows=0
    with gzip.open(ROOT/NORM,"rb") as f:
        for raw_rows,line in enumerate(f,1):
            r=json.loads(line); pv=r["provenance"]
            g=rep.pop((pv["category"],pv["block_1based"]),None)
            if g is None:
                continue
            ts=r["tokens"]
            need(isinstance(ts,list) and len(ts)==length[g] and r["target"]==dec[g]["target"]
                 and token_hash(ts)==dec[g]["token_sha256"] and token_hash(ts[:LIMIT])==prefix[g],
                 f"Representative, label, or token checksum mismatch: {g}")
            if g in assigned:
                visible[g]=tuple(sys.intern(t) for t in ts[:LIMIT])
    need(not rep and raw_rows==x["input_rows"]==420627 and visible.keys()==assigned.keys(),
         "Normalized stream did not reconcile.")
    before={s:[g for g in eligible if assigned[g]==s] for s in NAMES}
    freq=Counter(t for g in before["train"] for t in visible[g])
    ordered=sorted((t for t,nf in freq.items() if nf>=MIN_FREQ), key=lambda t:(-freq[t],t))
    ids={t:i for i,t in enumerate(ordered,2)}
    need(bool(ids),"Empty training vocabulary.")
    wj(tmp/"dev/vocab.json",dict(pad_id=PAD,unk_id=UNK,min_frequency=MIN_FREQ,
                                size_with_reserved=len(ids)+2,token_to_id=ids))
    # Zero is reserved for padding, never a source token. Tuple equality includes length.
    final={}; encoded={}; earlier=set(); pre_cross={}; mixed_inside={}
    for s in NAMES:
        inside={}; dropped=0; colliding=set(); final[s]=[]
        for g in before[s]:
            e=tuple(ids.get(t,UNK) for t in visible[g])
            if e in earlier:
                reason[g]="encoded_overlap_"+s; dropped+=1; colliding.add(e); continue
            inside[e]=inside.get(e,0) | (1<<dec[g]["target"])
            encoded[g]=e; final[s].append(g)
        pre_cross[s]=dict(quarantined_rows=dropped,distinct_overlapping_inputs=len(colliding))
        mixed_inside[s]=sum(mask==3 for mask in inside.values())
        earlier.update(inside.keys())
    del earlier, inside
    need(before["train"]==final["train"],"Train changed after vocabulary construction.")
    print("3/5  Train-only vocabulary fitted; encoded overlap quarantine complete.",flush=True)

    # Audit physical membership as well as the one representative used to fetch tokens.
    used={}; stats={}; all_final=set().union(*final.values())
    need(not (all_final & reason.keys()) and (all_final | reason.keys())==dec.keys(),
         "Final retained/quarantine partition is incomplete.")
    def cat_counts(gs):
        primary=Counter(dec[g]["representative"]["category"] for g in gs)
        any_member=Counter(k for g in gs for k in cats[g])
        return {"representative_category":{k:primary[k] for k in CATS},
                "any_membership_category_nonexclusive":{k:any_member[k] for k in CATS}}
    for s,gs in final.items():
        cs=set().union(*(cases[g] for g in gs)) if gs else set()
        ps=set().union(*(source_paths[g] for g in gs)) if gs else set()
        fs={fam[g] for g in gs}
        used[s]={"group_id":set(gs),"full_token_sha256":{dec[g]["token_sha256"] for g in gs},
                 "visible_prefix":{prefix[g] for g in gs},"encoded_input":{encoded[g] for g in gs},
                 "case":cs,"family":fs,"source_path":ps}
        n1=sum(dec[g]["target"] for g in gs)
        nt=sum(len(encoded[g]) for g in gs)
        stats[s]=dict(rows=len(gs),label_0=len(gs)-n1,label_1=n1,
            fraction_of_final=round(len(gs)/max(1,len(all_final)),6),
            before_encoded_check=len(before[s]),families=len(fs),cases=len(cs),
            source_paths=len(ps),distinct_prefixes=len(used[s]["visible_prefix"]),
            distinct_encoded_inputs=len(used[s]["encoded_input"]),
            truncated_rows=sum(length[g]>LIMIT for g in gs),
            **cat_counts(gs))
        # Detailed vocabulary feedback is for Train/Validation only.
        if s!="test":
            stats[s]["token_count"]=nt
            stats[s]["unknown_token_count"]=sum(e.count(UNK) for e in (encoded[g] for g in gs))
            stats[s]["unknown_token_fraction"]=stats[s]["unknown_token_count"]/max(1,nt)
        need(len(used[s]["full_token_sha256"])==len(gs),f"Repeated full sequence in {s}.")
    overlaps={f"{a}:{b}":{k:len(used[a][k]&used[b][k]) for k in used[a]}
              for a,b in combinations(NAMES,2)}
    need(all(v==0 for checks in overlaps.values() for v in checks.values()),
         f"Nonzero hard overlap: {overlaps}")
    need(all(stats[s]["label_0"] and stats[s]["label_1"] and
             abs(len(final[s])/max(1,len(all_final))-RATIOS[i])<=SIZE_TOL for i,s in enumerate(NAMES)),
         "Split size/support gate failed; no final set published. Do not reroll the seed. "
         +str({s:(stats[s]["rows"], stats[s]["label_0"], stats[s]["label_1"]) for s in NAMES}))
    del used

    # Restricted near-duplicate diagnostic. A one-substitution pair has exactly
    # one equal half. Check the other half directly; distinct identical inputs
    # cannot inflate this count. Cap quadratic work in generic buckets and
    # explicitly report the number of candidate comparisons skipped.
    distinct={}
    for i,s in enumerate(NAMES):
        for g in final[s]:
            distinct.setdefault(prefix[g],(visible[g],i))
    pair_hits=Counter(); skipped=checked=large_buckets=0
    for side in (0,1):
        buckets=defaultdict(list)
        for ts,i in distinct.values():
            if len(ts)>=20:
                mid=len(ts)//2
                same,other=(ts[:mid],ts[mid:]) if side==0 else (ts[mid:],ts[:mid])
                buckets[len(ts),same].append((i,other))
        for items in buckets.values():
            if len(items)<2:
                continue
            sizes=Counter(i for i,_ in items)
            if len(sizes)<2:
                continue
            pairs=sum(sizes[a]*sizes[b] for a,b in combinations(sorted(sizes),2))
            if len(items)>64:
                large_buckets+=1; skipped+=pairs; continue
            checked+=pairs
            for (i,left),(j,right) in combinations(items,2):
                if i==j:
                    continue
                diffs=0
                for a,b in zip(left,right):
                    if a!=b:
                        diffs+=1
                        if diffs>1:
                            break
                if diffs==1:
                    pair_hits[min(i,j),max(i,j)]+=1
        del buckets
    near={"eligible_distinct_prefixes":sum(len(ts)>=20 for ts,i in distinct.values()),
          "scope":CONFIG["near_audit"],"checked_cross_split_candidate_pairs":checked,
          "oversized_mixed_buckets_skipped":large_buckets,"candidate_pairs_skipped":skipped,
          "confirmed_cross_split_one_substitution_pairs":{
              f"{NAMES[a]}:{NAMES[b]}":pair_hits[a,b] for a,b in combinations(range(3),2)}}
    del distinct
    print("4/5  Hard overlaps are zero. Writing manifests and sealed Test.",flush=True)

    for s in NAMES:
        is_test=(s=="test")
        row_name="sealed_test/test_tokens.jsonl.gz" if is_test else f"dev/{s}.jsonl.gz"
        manifest_name="sealed_test/test_manifest.jsonl.gz" if is_test else f"manifests/{s}.jsonl.gz"
        # Files are in identical deterministic row order. Only the dev data file
        # belongs in a model loader. Train and Validation carry no metadata features.
        with jsonl_out(tmp/row_name) as rowout, jsonl_out(tmp/manifest_name) as manout:
            for i,g in enumerate(final[s]):
                rowout(dict(tokens=visible[g],target=dec[g]["target"]) if is_test
                       else dict(ids=encoded[g],target=dec[g]["target"]))
                manout(dict(row_1based=i+1,group_id=g,family_id=fam[g],
                    case_keys=sorted(cases[g]),full_token_sha256=dec[g]["token_sha256"],
                    prefix_sha256=prefix[g],representative=dec[g]["representative"],
                    original_member_count=member_check[g],categories=sorted(cats[g])))
    with jsonl_out(tmp/"audit/quarantine.jsonl.gz") as emit:
        for g in sorted(conflicts):
            emit(dict(group_id=g,reason="conflicting_full_labels",original_member_count=conflicts[g]))
        for g in sorted(reason):
            emit(dict(group_id=g,reason=reason[g],family_ids=sorted({family[k] for k in cases[g] if k in family}),
                      case_keys=sorted(cases[g]),prefix_sha256=prefix[g],original_member_count=member_check[g]))
    removals={}
    for why in ("ambiguous_CVE_metadata","full_sequence_shared_across_families",
                "visible_prefix_shared_across_families","encoded_overlap_validation","encoded_overlap_test"):
        gs=[g for g in reason if reason[g]==why]
        pos=sum(dec[g]["target"] for g in gs)
        removals[why]=dict(full_sequences=len(gs),label_0=len(gs)-pos,label_1=pos,
                          original_member_rows=sum(member_check[g] for g in gs),**cat_counts(gs))
    # All counts after frozen full dedup are in units of one unique full sequence.
    removed=sum(v["full_sequences"] for v in removals.values())
    need(len(all_final)+removed==len(dec) and
         len(dec)+d["conflict_rows"]+d["same_label_redundant_rows"]==raw_rows,
         "Cleaning losses do not reconcile.")
    for y in (0,1):
        field=f"label_{y}"
        need(sum(st[field] for st in stats.values())+sum(v[field] for v in removals.values())
             ==d[f"retained_label_{y}"],"Class ledger mismatch.")
    pos_weight=math.sqrt(stats["train"]["label_0"]/stats["train"]["label_1"])
    report=dict(status="PASS",raw_member_rows=raw_rows,
        exact_full_groups=x["unique_full_sequences"],full_conflict_groups=d["conflict_groups"],
        original_rows_in_full_conflicts=d["conflict_rows"],same_label_redundant_original_rows=d["same_label_redundant_rows"],
        frozen_exact_buckets=x["buckets"],after_exact_dedup=len(dec),
        before_encoded_quarantine=len(eligible),final_retained=len(all_final),
        final_label_0=sum(t["label_0"] for t in stats.values()),final_label_1=sum(t["label_1"] for t in stats.values()),
        split_counts=stats,quarantine_after_exact_dedup=removals,
        prefix_audit_before_quarantine=p["buckets"],encoded_overlap_before_quarantine=pre_cross,
        mixed_label_encoded_groups_within_final_splits=mixed_inside,hard_overlap_counts=overlaps,
        restricted_near_duplicate_audit=near,ambiguous_cases=len(ambiguous),
        earlier_case_plus_prefix_largest_component=c["five_largest_components"][0],
        source_cases=len(casekeys),identity_families_before_filtering=len(set(family.values())),
        families_with_final_samples=len({fam[g] for g in all_final}),
        largest_retained_family_size=max(Counter(fam[g] for g in all_final).values()),
        train_distinct_source_tokens=len(freq),train_vocab_with_reserved=len(ids)+2,
        train_pos_weight_sqrt_n0_over_n1=pos_weight,trained=False,test_evaluated=False,
        limitations=["Only supported case/family relations are protected; similarity and generic boilerplate are not proof of common lineage.",
                     "Quarantine changes the evaluation population. Results apply to the reported retained distribution.",
                     "Hard encoded novelty is enforced relative to earlier splits. Novel-input Test is not an unbiased estimate for all released slices.",
                     "The bounded near-match screen is descriptive, not an exhaustive clone detector."])
    wj(tmp/"report.json",report)
    # Training runner only needs dev/, including counts/config below.
    dev_summary=dict(status="READY_FOR_PARITY_AND_PILOT",seed=SEED,max_tokens=LIMIT,pad_id=PAD,unk_id=UNK,
                     vocabulary_size=len(ids)+2,train=stats["train"],validation_data=stats["validation"],
                     pos_weight_sqrt_n0_over_n1=pos_weight,
                     files={name:filehash(tmp/"dev"/name) for name in ("train.jsonl.gz","validation.jsonl.gz","vocab.json")})
    wj(tmp/"dev/metadata.json",dev_summary)
    wj(tmp/"configuration.json",{**CONFIG,"optional_case_link_file":OPTIONAL if OPTIONAL in hashes else None,
            "python":sys.version,"platform":platform.platform(),"sqlite":sqlite3.sqlite_version,
            "normalization_upstream_report":phases[0],"input_sha256":hashes})
    shutil.copyfile(Path(__file__),tmp/"audit/preparer_snapshot.py")
    # Write a content seal for every payload. PASS.json seals the checksum list;
    # the outer digest printed to the terminal can be kept in the experiment log.
    tracked=sorted((f for f in tmp.rglob("*") if f.is_file()),key=lambda f:f.relative_to(tmp).as_posix())
    with (tmp/"SHA256SUMS.txt").open("x",encoding="utf-8",newline="\n") as f:
        for path in tracked:
            f.write(filehash(path)+"  "+path.relative_to(tmp).as_posix()+"\n")
    wj(tmp/"PASS.json",dict(status="PASS",checksum_list_sha256=filehash(tmp/"SHA256SUMS.txt"),
                            training_started=False,test_evaluated=False))
    return {"status":"PASS","after_exact_dedup":len(dec),"retained":len(all_final),
            "quarantined_after_exact":removed,"quarantined_by_rule":{k:v["full_sequences"] for k,v in removals.items()},
            "splits":{s:{k:t[k] for k in ("rows","label_0","label_1","families","fraction_of_final")} for s,t in stats.items()},
            "largest_retained_family":report["largest_retained_family_size"],"hard_overlaps":0,
            "vocab_size_including_PAD_UNK":len(ids)+2,"train_pos_weight":pos_weight,
            "checksum_list_sha256":filehash(tmp/"SHA256SUMS.txt"),"test_evaluated":False}

def main():
    if DEST.exists():
        raise SystemExit(f"Refusing to replace existing output: {DEST}")
    tmp=Path(tempfile.mkdtemp(prefix=".sevc_prepare_",dir=ROOT))
    try:
        summary=prepare(tmp)
        for f in tmp.rglob("*"):
            if f.is_file():
                f.chmod(stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        if DEST.exists():
            raise FileExistsError(DEST)
        tmp.rename(DEST)  # same filesystem; publish as one directory
    except BaseException:
        for f in tmp.rglob("*"):
            if f.is_file():
                f.chmod(stat.S_IREAD | stat.S_IWRITE)
        shutil.rmtree(tmp)
        raise
    print("5/5  Published:",DEST)
    print(json.dumps(summary,indent=2))

if __name__=="__main__":
    main()
