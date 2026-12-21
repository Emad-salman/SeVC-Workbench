import csv
import hashlib
import json
import re
import shutil
import sqlite3
import tempfile
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path

root = Path(__file__).resolve().parent
exact_dir = root / "stage5_exact_decisions"
prefix_dir = root / "stage5_prefix200_audit"
members = root / "stage5_exact_audit" / "members.sqlite"
prefixes = prefix_dir / "prefix_members.sqlite"
out = root / "stage5_case_link_audit"

def read_report(directory):
    return json.loads((directory / "report.json").read_text(encoding="utf-8-sig"))

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def readonly(path):
    return path.resolve().as_uri() + "?mode=ro"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def candidate_key(raw_path):
    # Preserve raw paths separately. Do not merge by basename, CWE, or category.
    parts = raw_path.replace("\\", "/").split("/")
    if len(parts) != 2 or parts[1] in ("", ".", ".."):
        return None
    folder = parts[0]
    if re.fullmatch(r"[0-9]+", folder):
        return "numeric:" + folder  # preserve leading zeros
    if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", folder, re.ASCII | re.IGNORECASE):
        return "cve:" + folder.upper()
    return None

if out.exists():
    raise SystemExit(f"Stopped: output already exists: {out}")

exact = read_report(exact_dir)
prefix = read_report(prefix_dir)
require(exact["status"] == prefix["status"] == "PASS", "Prior audit did not pass.")
require(prefix["decisions_sha256"] == exact["decisions_sha256"],
        "Prefix audit refers to a different decision manifest.")
require(sha(members) == exact["members_sqlite_sha256"] == prefix["original_members_sha256"],
        "Original membership database SHA-256 mismatch.")
require(sha(prefixes) == prefix["prefix_members_sqlite_sha256"],
        "Prefix membership database SHA-256 mismatch.")

# A connected component contains every retained sequence linked directly
# or indirectly through a shared prefix or a recognized candidate case.
parent, size = {}, {}

def find(x):
    while x != parent[x]:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x

def join(a, b):
    a, b = find(a), find(b)
    if a == b:
        return
    if size[a] < size[b]:
        a, b = b, a
    parent[b] = a
    size[a] += size[b]

labels = {}
first_prefix, first_case = {}, {}
path_keys, path_rows = {}, Counter()

with closing(sqlite3.connect(readonly(members), uri=True)) as db:
    db.execute("ATTACH DATABASE ? AS px", (readonly(prefixes),))
    db.execute("PRAGMA query_only=ON")

    for gid, digest, target in db.execute(
        "SELECT group_id, prefix_sha256, target FROM px.prefix_members ORDER BY group_id"
    ):
        parent[gid], size[gid], labels[gid] = gid, 1, target
        join(gid, first_prefix.setdefault(digest, gid))

    require(len(labels) == exact["retained_total"], "Retained sequence count mismatch.")
    require(len(first_prefix) == prefix["distinct_prefixes"], "Prefix count mismatch.")

    for gid, path in db.execute("""
        SELECT m.group_id, m.source_path
        FROM main.members m JOIN px.prefix_members p ON p.group_id = m.group_id
    """):
        if path not in path_keys:
            path_keys[path] = candidate_key(path)
        path_rows[path] += 1
        key = path_keys[path]
        if key is not None:
            join(gid, first_case.setdefault(key, gid))

require(sum(path_rows.values()) == exact["member_rows"] - exact["conflict_rows"],
        "Original memberships of retained sequences did not reconcile.")

# Report label balance only now; labels played no part in the links.
components = defaultdict(lambda: [0, 0])
for gid, target in labels.items():
    components[find(gid)][target] += 1
require(sum(v[0] for v in components.values()) == exact["retained_label_0"]
        and sum(v[1] for v in components.values()) == exact["retained_label_1"],
        "Component label counts did not reconcile.")

largest = sorted(components.values(), key=lambda v: (-sum(v), -v[0]))[:5]
unresolved = sorted(p for p, k in path_keys.items() if k is None)
summary = {
    "status": "AUDIT_COMPLETE_PROVISIONAL_KEYS",
    "retained_full_sequences": len(labels),
    "original_memberships_examined": sum(path_rows.values()),
    "distinct_source_paths": len(path_keys),
    "numeric_candidate_keys": sum(k.startswith("numeric:") for k in first_case),
    "cve_candidate_keys": sum(k.startswith("cve:") for k in first_case),
    "unresolved_paths": len(unresolved),
    "memberships_with_unresolved_paths": sum(path_rows[p] for p in unresolved),
    "unresolved_examples": unresolved[:8],
    "components_after_prefix_and_candidate_case_links": len(components),
    "five_largest_components": [
        {"sequences": sum(v), "label_0": v[0], "label_1": v[1],
         "percent_of_retained": round(100 * sum(v) / len(labels), 2)}
        for v in largest
    ],
    "split_created": False,
}

tmp = Path(tempfile.mkdtemp(prefix="stage5_case_links_work_", dir=root))
try:
    inventory = tmp / "candidate_case_paths.csv"
    with inventory.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["raw_source_path", "candidate_case_key", "original_memberships"])
        for path in sorted(path_keys):
            writer.writerow([path, path_keys[path] or "", path_rows[path]])

    report = {
        **summary,
        "case_rule": "Direct numeric or CVE folder/file only; other shapes unresolved.",
        "members_sqlite_sha256": exact["members_sqlite_sha256"],
        "prefix_members_sqlite_sha256": prefix["prefix_members_sqlite_sha256"],
        "path_inventory_sha256": sha(inventory),
        "runner_sha256": sha(Path(__file__)),
    }
    (tmp / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    tmp.rename(out)
except BaseException:
    shutil.rmtree(tmp, ignore_errors=True)
    raise

print(json.dumps(summary, indent=2))
print("Saved:", out)
