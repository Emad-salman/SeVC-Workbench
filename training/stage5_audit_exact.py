import gzip
import hashlib
import json
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "stage4_normalized.jsonl.gz"
PREVIOUS = ROOT / "stage4_normalization_report.json"
OUT = ROOT / "stage5_exact_audit"

def main():
    if OUT.exists():
        raise SystemExit(f"STOP: {OUT.name} already exists; nothing overwritten.")
    previous = json.loads(PREVIOUS.read_bytes())
    if previous["status"] != "PASS" or previous["truncated"] or previous["deduplicated"]:
        raise SystemExit("STOP: expected the full, untruncated Stage 4 output.")

    with tempfile.TemporaryDirectory(dir=ROOT, prefix="exact_audit_") as tmp:
        draft = Path(tmp) / OUT.name
        draft.mkdir()

        with closing(sqlite3.connect(draft / "members.sqlite")) as db:
            db.executescript("""
                CREATE TABLE sequences (
                    group_id INTEGER PRIMARY KEY,
                    token_sha256 TEXT NOT NULL UNIQUE,
                    token_count INTEGER NOT NULL
                );
                CREATE TABLE members (
                    group_id INTEGER NOT NULL REFERENCES sequences(group_id),
                    category TEXT NOT NULL,
                    block_1based INTEGER NOT NULL,
                    target INTEGER NOT NULL CHECK(target IN (0,1)),
                    record_id TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    source_line INTEGER NOT NULL,
                    PRIMARY KEY (category, block_1based)
                );
                PRAGMA foreign_keys = ON;
            """)

            # The actual sequence bytes are the dictionary key. SHA-256 is a
            # portable identifier; a hash alone never decides equality here.
            seen = {}
            with SOURCE.open("rb") as raw:
                source_sha = hashlib.file_digest(raw, "sha256").hexdigest()
                if source_sha != previous["normalized_sha256"]:
                    raise SystemExit("STOP: normalized file differs from the Stage 4 report.")
                raw.seek(0)
                print("Normalized input SHA-256: MATCH", flush=True)

                with gzip.GzipFile(fileobj=raw, mode="rb") as src:
                    for number, line in enumerate(src, 1):
                        row = json.loads(line)
                        tokens, label, p = row["tokens"], row["target"], row["provenance"]
                        if not tokens or type(label) is not int or label not in (0, 1):
                            raise ValueError(f"Unexpected empty input or invalid label at row {number}")

                        # JSON arrays preserve token boundaries, order, and spelling.
                        key = json.dumps(tokens, ensure_ascii=False,
                                         separators=(",", ":")).encode("utf-8")
                        gid = seen.get(key)
                        if gid is None:
                            gid = len(seen) + 1
                            seen[key] = gid
                            db.execute("INSERT INTO sequences VALUES (?,?,?)",
                                       (gid, hashlib.sha256(key).hexdigest(), len(tokens)))
                        db.execute("INSERT INTO members VALUES (?,?,?,?,?,?,?)", (
                            gid, p["category"], p["block_1based"], label,
                            p["record_id"], p["source_path"], p["source_line"]
                        ))
                        if number % 100000 == 0:
                            print(f"Indexed {number:,} rows", flush=True)

            del seen
            observed = {
                cat: (n, n0, n1) for cat, n, n0, n1 in db.execute("""
                    SELECT category, COUNT(*), SUM(1-target), SUM(target)
                    FROM members GROUP BY category
                """)
            }
            expected = {cat: (s["rows"], s["label_0"], s["label_1"])
                        for cat, s in previous["categories"].items()}
            if observed != expected:
                raise ValueError("Membership counts differ from Stage 4 by category or label.")

            db.executescript("""
                CREATE INDEX members_by_group ON members(group_id);
                CREATE TABLE group_counts AS
                SELECT group_id, COUNT(*) AS n, SUM(1-target) AS n0, SUM(target) AS n1,
                       COUNT(DISTINCT category) AS categories,
                       COUNT(DISTINCT source_path) AS source_paths
                FROM members GROUP BY group_id;
                CREATE UNIQUE INDEX counts_by_group ON group_counts(group_id);
            """)

            buckets = {}
            for name, condition in (
                ("singletons", "n = 1"),
                ("same_label_duplicates", "n > 1 AND (n0 = 0 OR n1 = 0)"),
                ("conflicting_label_duplicates", "n0 > 0 AND n1 > 0"),
            ):
                g, n0, n1, cats, paths = db.execute(f"""
                    SELECT COUNT(*), COALESCE(SUM(n0),0), COALESCE(SUM(n1),0),
                           COALESCE(SUM(categories > 1),0),
                           COALESCE(SUM(source_paths > 1),0)
                    FROM group_counts WHERE {condition}
                """).fetchone()
                buckets[name] = dict(groups=g, rows=n0+n1, label_0=n0, label_1=n1,
                                     cross_category_groups=cats, cross_source_path_groups=paths)

            total = sum(b["rows"] for b in buckets.values())
            groups = sum(b["groups"] for b in buckets.values())
            if total != previous["rows"] or groups != db.execute(
                    "SELECT COUNT(*) FROM sequences").fetchone()[0]:
                raise ValueError("The three audit buckets do not reconcile.")

            # Projection only: no representative is selected and no row is removed.
            keep0, keep1 = db.execute("""
                SELECT SUM(n1 = 0), SUM(n0 = 0) FROM group_counts
            """).fetchone()
            same = buckets["same_label_duplicates"]
            conflict = buckets["conflicting_label_duplicates"]
            redundant = same["rows"] - same["groups"]
            if keep0 + keep1 + redundant + conflict["rows"] != total:
                raise ValueError("Projected cleaning counts do not reconcile.")
            db.commit()

        report = {
            "status": "PASS", "input_file": SOURCE.name, "input_sha256": source_sha,
            "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "grouping_rule": "Exact equality of full ordered normalized token arrays across all categories",
            "input_rows": total, "unique_full_sequences": groups, "buckets": buckets,
            "projection_only": {
                "same_label_redundant_rows": redundant,
                "all_rows_in_conflicting_groups": conflict["rows"],
                "would_retain_label_0": keep0, "would_retain_label_1": keep1,
                "would_retain_total": keep0 + keep1,
            },
            "rows_removed_by_this_audit": 0,
        }
        (draft / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        draft.rename(OUT)

    for name, counts in buckets.items():
        print(f"{name}: {json.dumps(counts)}")
    print("Projection only:", json.dumps(report["projection_only"]))
    print(f"PASS: {total:,} member rows | {groups:,} distinct full sequences | 0 rows removed")
    print(f"Saved: {OUT.name}/report.json and {OUT.name}/members.sqlite")

if __name__ == "__main__":
    main()
