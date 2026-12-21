import csv
import hashlib
import json
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path

root = Path(__file__).resolve().parent
case_dir = root / "stage5_case_link_audit"
inventory = case_dir / "candidate_case_paths.csv"
members = root / "stage5_exact_audit" / "members.sqlite"
prefixes = root / "stage5_prefix200_audit" / "prefix_members.sqlite"
out = root / "stage5_component_trace.json"

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def require(ok, message):
    if not ok:
        raise ValueError(message)

def readonly(path):
    return path.resolve().as_uri() + "?mode=ro"

if out.exists():
    raise SystemExit(f"Stopped: report already exists: {out}")

prior_file = case_dir / "report.json"
prior = json.loads(prior_file.read_text(encoding="utf-8-sig"))
require(prior["unresolved_paths"] == 0, "Prior audit has unresolved paths.")
for path, field in (
    (inventory, "path_inventory_sha256"),
    (members, "members_sqlite_sha256"),
    (prefixes, "prefix_members_sqlite_sha256"),
):
    require(sha(path) == prior[field], f"SHA-256 mismatch: {path.name}")

with inventory.open(encoding="utf-8-sig", newline="") as f:
    path_key = {r["raw_source_path"]: r["candidate_case_key"] for r in csv.DictReader(f)}
require(len(path_key) == prior["distinct_source_paths"] and all(path_key.values()),
        "Candidate case inventory does not reconcile.")

# Recover every case membership of each retained full sequence.
cases = defaultdict(set)
with closing(sqlite3.connect(readonly(members), uri=True)) as db:
    db.execute("ATTACH DATABASE ? AS px", (readonly(prefixes),))
    db.execute("PRAGMA query_only=ON")
    seq = {g: (p, y) for g, p, y in db.execute(
        "SELECT group_id, prefix_sha256, target FROM px.prefix_members")}
    member_rows = 0
    for g, path in db.execute("""
        SELECT m.group_id, m.source_path FROM main.members m
        JOIN px.prefix_members p ON p.group_id = m.group_id
    """):
        cases[g].add(path_key[path])
        member_rows += 1

require(member_rows == prior["original_memberships_examined"], "Membership count mismatch.")
require(cases.keys() == seq.keys() and len(seq) == prior["retained_full_sequences"],
        "Retained sequence coverage mismatch.")

parent = {g: g for g in seq}
size = dict.fromkeys(seq, 1)

def find(g):
    while g != parent[g]:
        parent[g] = parent[parent[g]]
        g = parent[g]
    return g

def join(a, b):
    a, b = find(a), find(b)
    if a == b:
        return
    if size[a] < size[b]:
        a, b = b, a
    parent[b] = a
    size[a] += size[b]

# First: case links, with ALL memberships of every full-duplicate group.
case_anchor = {}
footprint = Counter()
for g, keys in cases.items():
    for key in keys:
        footprint[key] += 1  # distinct retained sequences observed in this case
        join(g, case_anchor.setdefault(key, g))
before = {g: find(g) for g in seq}
before_sizes = Counter(before.values())

# Second: add prefix links. Keep the first partition for comparison.
prefix_anchor = {}
for g, (prefix, _) in seq.items():
    join(g, prefix_anchor.setdefault(prefix, g))
after = {g: find(g) for g in seq}
after_sizes = Counter(after.values())
giant, giant_n = after_sizes.most_common(1)[0]
inside = [g for g in seq if after[g] == giant]

expected = prior["five_largest_components"][0]
positives = sum(seq[g][1] for g in inside)
require(len(after_sizes) == prior["components_after_prefix_and_candidate_case_links"]
        and giant_n == expected["sequences"]
        and positives == expected["label_1"]
        and giant_n - positives == expected["label_0"],
        "Could not reproduce the preceding audit's largest component.")

pieces = Counter(before[g] for g in inside)
prefix_pieces = defaultdict(set)
inside_keys = set()
for g in inside:
    prefix_pieces[seq[g][0]].add(before[g])
    inside_keys.update(cases[g])

summary = {
    "case_and_full_duplicate_links_only": {
        "components_in_pool": len(before_sizes),
        "largest_component_in_pool": max(before_sizes.values()),
    },
    "after_adding_prefix_links": {
        "components_in_pool": len(after_sizes),
        "largest_component_in_pool": giant_n,
    },
    "inside_the_70498_component": {
        "number_of_pre_prefix_components": len(pieces),
        "five_largest_pre_prefix_piece_sizes": sorted(pieces.values(), reverse=True)[:5],
        "prefixes_linking_two_or_more_pre_prefix_components":
            sum(len(v) > 1 for v in prefix_pieces.values()),
        "max_pre_prefix_components_linked_by_one_prefix":
            max(map(len, prefix_pieces.values())),
        "full_sequences_observed_in_multiple_candidate_cases":
            sum(len(cases[g]) > 1 for g in inside),
        "distinct_numeric_case_keys": sum(k.startswith("numeric:") for k in inside_keys),
        "distinct_cve_case_keys": sum(k.startswith("cve:") for k in inside_keys),
        "largest_single_case_footprint": max(footprint[k] for k in inside_keys),
    },
    "split_created": False,
}
report = {
    "status": "PASS_COMPONENT_TRACE",
    **summary,
    "source_case_report_sha256": sha(prior_file),
    "runner_sha256": sha(Path(__file__)),
}
with out.open("x", encoding="utf-8") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

print("PASS: reproduced the previous component and traced its links")
print(json.dumps(summary, indent=2))
print("Saved:", out)
