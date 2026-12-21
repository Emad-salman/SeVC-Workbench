import hashlib
import json
import shutil
import sqlite3
import tempfile
from contextlib import closing
from itertools import chain, groupby
from operator import itemgetter
from pathlib import Path

root = Path(__file__).resolve().parent
audit_dir = root / "stage5_exact_audit"
db = audit_dir / "members.sqlite"
audit_file = audit_dir / "report.json"
out = root / "stage5_exact_decisions"

def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

if out.exists():
    raise SystemExit(f"Stopped: output already exists: {out}")

audit = json.loads(audit_file.read_text(encoding="utf-8-sig"))
if audit["status"] != "PASS":
    raise SystemExit("Stopped: the source exact-duplicate audit is not marked PASS.")

tmp = Path(tempfile.mkdtemp(prefix="stage5_exact_decisions_", dir=root))
try:
    manifest = tmp / "decisions.jsonl"
    kept = [0, 0]
    groups = member_rows = redundant = conflict_groups = conflict_rows = 0

    # Group across the entire pool. Category is only a representative tie-breaker.
    sql = """
        SELECT s.group_id, s.token_sha256, m.category, m.block_1based, m.target
        FROM sequences AS s
        JOIN members AS m ON m.group_id = s.group_id
        ORDER BY s.group_id, m.category COLLATE BINARY, m.block_1based
    """
    uri = db.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn, \
         manifest.open("w", encoding="utf-8", newline="\n") as f:
        for gid, members in groupby(conn.execute(sql), key=itemgetter(0)):
            first = next(members)
            counts = [0, 0]
            for member in chain((first,), members):
                label = member[4]
                if label not in (0, 1):
                    raise ValueError(f"Unexpected label in group {gid}: {label!r}")
                counts[label] += 1

            n = sum(counts)
            groups += 1
            member_rows += n
            entry = {
                "group_id": gid,
                "token_sha256": first[1],
                "member_count": n,
                "label_0_members": counts[0],
                "label_1_members": counts[1],
            }
            if counts[0] and counts[1]:
                conflict_groups += 1
                conflict_rows += n
                entry.update(decision="exclude_conflict", target=None,
                             representative=None)
            else:
                target = int(counts[1] > 0)
                kept[target] += 1
                redundant += n - 1
                entry.update(
                    decision="keep_singleton" if n == 1 else "keep_one",
                    target=target,
                    representative={"category": first[2], "block_1based": first[3]},
                )
            f.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")

    actual = {
        "member_rows": member_rows,
        "sequence_groups": groups,
        "conflict_groups": conflict_groups,
        "conflict_rows": conflict_rows,
        "same_label_redundant_rows": redundant,
        "retained_label_0": kept[0],
        "retained_label_1": kept[1],
        "retained_total": sum(kept),
    }
    p = audit["projection_only"]
    expected = {
        "member_rows": audit["input_rows"],
        "sequence_groups": audit["unique_full_sequences"],
        "conflict_groups": audit["buckets"]["conflicting_label_duplicates"]["groups"],
        "conflict_rows": p["all_rows_in_conflicting_groups"],
        "same_label_redundant_rows": p["same_label_redundant_rows"],
        "retained_label_0": p["would_retain_label_0"],
        "retained_label_1": p["would_retain_label_1"],
        "retained_total": p["would_retain_total"],
    }
    if actual != expected or member_rows != conflict_rows + redundant + sum(kept):
        raise ValueError(f"Counts do not reconcile.\nActual: {actual}\nExpected: {expected}")

    report = {
        "status": "PASS",
        **actual,
        "representative_order": "category COLLATE BINARY, then numeric block_1based",
        "membership_source": "stage5_exact_audit/members.sqlite",
        "membership_join_key": "group_id",
        "parsed_provenance_key": ["category", "block_1based"],
        "members_sqlite_sha256": sha256(db),
        "source_audit_report_sha256": sha256(audit_file),
        "normalized_sha256_as_recorded_in_audit": audit["input_sha256"],
        "decisions_sha256": sha256(manifest),
        "runner_sha256": sha256(Path(__file__)),
    }
    (tmp / "report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    tmp.rename(out)
except BaseException:
    shutil.rmtree(tmp, ignore_errors=True)
    raise

print("PASS: exact-duplicate decisions match the audit projection")
print(json.dumps(actual, indent=2))
print("Decisions SHA-256:", report["decisions_sha256"])
print("Saved:", out)
