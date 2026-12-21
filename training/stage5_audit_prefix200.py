import gzip
import hashlib
import json
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

root = Path(__file__).resolve().parent
dec_dir = root / "stage5_exact_decisions"
decisions = dec_dir / "decisions.jsonl"
frozen = json.loads((dec_dir / "report.json").read_text(encoding="utf-8-sig"))
normalized = root / "stage4_normalized.jsonl.gz"
members_db = root / "stage5_exact_audit" / "members.sqlite"
out = root / "stage5_prefix200_audit"
limit = 200
pinned_decisions = "e0e3e57ceb4792df11c16603dace3de2a21e97265918e99e475ca43846c5d91d"

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def pack(tokens):
    # Same token-array serialization used in the full-sequence audit.
    return json.dumps(tokens, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

def require(condition, message):
    if not condition:
        raise ValueError(message)

if out.exists():
    raise SystemExit(f"Stopped: output already exists: {out}")

require(frozen["status"] == "PASS", "Exact-decision report did not pass.")
require(sha(decisions) == frozen["decisions_sha256"] == pinned_decisions,
        "Decision manifest SHA-256 mismatch.")
require(sha(normalized) == frozen["normalized_sha256_as_recorded_in_audit"],
        "Normalized input SHA-256 mismatch.")
require(sha(members_db) == frozen["members_sqlite_sha256"],
        "Original membership database SHA-256 mismatch.")

# Locate one representative for each eligible full sequence.
wanted = {}
with decisions.open(encoding="utf-8") as f:
    for line in f:
        d = json.loads(line)
        if d["decision"] == "exclude_conflict":
            continue
        require(d["decision"] in ("keep_one", "keep_singleton"), "Unknown decision.")
        r = d["representative"]
        key = (r["category"], r["block_1based"])
        require(key not in wanted, f"Repeated representative: {key}")
        wanted[key] = (d["group_id"], d["token_sha256"], d["target"])
require(len(wanted) == frozen["retained_total"], "Representative count mismatch.")

tmp = Path(tempfile.mkdtemp(prefix="stage5_prefix200_work_", dir=root))
try:
    result_db = tmp / "prefix_members.sqlite"
    with closing(sqlite3.connect(result_db, uri=True)) as db:
        db.execute("""CREATE TABLE prefix_members (
            group_id INTEGER PRIMARY KEY, prefix_sha256 TEXT NOT NULL,
            full_token_count INTEGER NOT NULL, target INTEGER NOT NULL
        )""")
        seen_prefix = {}
        raw_rows = 0
        with db, gzip.open(normalized, "rb") as f:
            for raw_rows, line in enumerate(f, 1):
                row = json.loads(line)
                p = row["provenance"]
                hit = wanted.pop((p["category"], p["block_1based"]), None)
                if hit is None:
                    continue
                gid, expected_full_sha, target = hit
                tokens = row["tokens"]
                require(isinstance(tokens, list) and len(tokens) > 0,
                        f"Invalid tokens in group {gid}.")
                full = pack(tokens)
                require(row["target"] == target and
                        hashlib.sha256(full).hexdigest() == expected_full_sha,
                        f"Representative does not match frozen group {gid}.")

                prefix = full if len(tokens) <= limit else pack(tokens[:limit])
                digest = hashlib.sha256(prefix).hexdigest()
                # Equal digests must also have exactly equal serialized tokens.
                require(seen_prefix.setdefault(digest, prefix) == prefix,
                        "SHA-256 collision between different prefix token arrays.")
                db.execute("INSERT INTO prefix_members VALUES (?,?,?,?)",
                           (gid, digest, len(tokens), target))

        require(raw_rows == frozen["member_rows"] and not wanted,
                "Normalized row count mismatch or missing representatives.")
        del seen_prefix

        db.executescript("""
            CREATE INDEX members_by_prefix ON prefix_members(prefix_sha256);
            CREATE TABLE prefix_groups AS
            SELECT prefix_sha256, COUNT(*) AS n,
                   SUM(target=0) AS n0, SUM(target=1) AS n1,
                   SUM(full_token_count=200) AS at_200,
                   SUM(full_token_count>200) AS over_200
            FROM prefix_members GROUP BY prefix_sha256;
            CREATE UNIQUE INDEX groups_by_prefix ON prefix_groups(prefix_sha256);
        """)

        buckets = {
            name: {"prefix_groups": 0, "full_sequences": 0, "label_0": 0, "label_1": 0}
            for name in ("singleton", "same_label_collision", "mixed_label_collision")
        }
        long_rows = exact_plus_long = only_long = largest_collision = 0
        for n, n0, n1, at, over in db.execute(
                "SELECT n,n0,n1,at_200,over_200 FROM prefix_groups"):
            long_rows += over
            if n == 1:
                name = "singleton"
            else:
                # Distinct full sequences shorter than 200 cannot collide here.
                # At most one member can be exactly equal to the 200-token prefix.
                require(at + over == n and at <= 1 and over >= 1,
                        "Impossible collision lengths; check full deduplication.")
                name = "mixed_label_collision" if n0 and n1 else "same_label_collision"
                exact_plus_long += int(at == 1)
                only_long += int(at == 0)
                largest_collision = max(largest_collision, n)
            b = buckets[name]
            for key, value in zip(b, (1, n, n0, n1)):
                b[key] += value

        for key in ("label_0", "label_1"):
            require(sum(b[key] for b in buckets.values()) == frozen["retained_" + key],
                    f"Retained {key} count mismatch.")

        # Count provenance spans using ALL original members of the eligible groups.
        db.execute("ATTACH DATABASE ? AS original",
                   (members_db.resolve().as_uri() + "?mode=ro",))
        counted, cross_cat, cross_path = db.execute("""
            SELECT COUNT(*), COALESCE(SUM(multi_cat),0), COALESCE(SUM(multi_path),0)
            FROM (
                SELECT g.prefix_sha256, MIN(m.category)<>MAX(m.category) AS multi_cat,
                       MIN(m.source_path)<>MAX(m.source_path) AS multi_path
                FROM prefix_groups g
                JOIN prefix_members p ON p.prefix_sha256=g.prefix_sha256
                JOIN original.members m ON m.group_id=p.group_id
                WHERE g.n>1 GROUP BY g.prefix_sha256
            )
        """).fetchone()
        require(counted == exact_plus_long + only_long, "Provenance join lost groups.")

    summary = {
        "retained_full_sequences": frozen["retained_total"],
        "fit_within_200": frozen["retained_total"] - long_rows,
        "over_200": long_rows,
        "distinct_prefixes": sum(b["prefix_groups"] for b in buckets.values()),
        "buckets": buckets,
        "collision_groups_exactly_200_plus_longer": exact_plus_long,
        "collision_groups_only_longer_than_200": only_long,
        "largest_collision_group_full_sequences": largest_collision,
        "collision_groups_spanning_categories": cross_cat,
        "collision_groups_spanning_source_paths": cross_path,
        "rows_removed": 0,
    }
    report = {
        "status": "PASS", "prefix_policy": "first 200 normalized tokens, before vocabulary",
        **summary, "decisions_sha256": pinned_decisions,
        "normalized_sha256": frozen["normalized_sha256_as_recorded_in_audit"],
        "original_members_sha256": frozen["members_sqlite_sha256"],
        "prefix_members_sqlite_sha256": sha(result_db),
        "runner_sha256": sha(Path(__file__)),
    }
    (tmp / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    tmp.rename(out)
except BaseException:
    shutil.rmtree(tmp, ignore_errors=True)
    raise

print("PASS: 200-token-prefix audit reconciled with the frozen exact decisions")
print(json.dumps(summary, indent=2))
print("Saved:", out)
