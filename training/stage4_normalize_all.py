import csv
import gzip
import hashlib
import json
import re
import runpy
import sys
import tempfile
from contextlib import chdir
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent
PARSED = ROOT / "stage3_parsed.jsonl.gz"
PARITY = ROOT / "stage4_norm_parity_02.json"
API = ROOT / "stage4_normalization" / "api_list.json"
OUT = ROOT / "stage4_normalized.jsonl.gz"
REPORT = ROOT / "stage4_normalization_report.json"

def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def normalize_tokens(normalize, lines):
    # Same accepted return formats as the successful parity runner.
    nlines = len(lines)
    value = normalize(lines)
    if isinstance(value, dict) and "tokens" in value:
        value = value["tokens"]
    if not isinstance(value, (list, tuple)):
        raise ValueError("Normalizer did not return a token sequence")
    if value and all(isinstance(x, (list, tuple)) for x in value):
        if len(value) != nlines:
            raise ValueError("Unexpected number of per-line token lists")
        value = [t for line in value for t in line]
    if not all(isinstance(t, str) and t and not re.search(r"\s", t) for t in value):
        raise ValueError("Output contains something other than individual tokens")
    return list(value)

def main():
    if OUT.exists() or REPORT.exists():
        raise SystemExit("STOP: normalized output or report already exists; nothing overwritten.")

    kit = Path(sys.argv[1]).resolve()
    parity = json.loads(PARITY.read_bytes())
    if parity["status"] != "PASS_ON_FIXTURES" or len(parity["fixtures"]) != 9:
        raise SystemExit("STOP: expected the passing nine-fixture parity report.")

    with ZipFile(kit) as archive:
        norm_bytes = archive.read("training_kit/norm.py")
    api_bytes = API.read_bytes()
    norm_sha = hashlib.sha256(norm_bytes).hexdigest()
    api_sha = hashlib.sha256(api_bytes).hexdigest()
    if norm_sha != parity["norm_py_sha256"] or api_sha != parity["api_list_sha256"]:
        raise SystemExit("STOP: norm.py or api_list.json differs from the saved parity report.")

    expected = json.loads((ROOT / "stage3_raw_counts.json").read_bytes())["categories"]
    stats = {
        cat: dict(rows=0, label_0=0, label_1=0, empty=0, over_200=0, max_tokens=0)
        for cat in expected
    }

    with tempfile.TemporaryDirectory(prefix="stage4_work_", dir=ROOT) as tmp:
        work = Path(tmp)
        (work / "norm.py").write_bytes(norm_bytes)
        (work / "api_list.json").write_bytes(api_bytes)
        draft = work / OUT.name

        with chdir(work):
            normalize = runpy.run_path(str(work / "norm.py"))["normalize"]
            for name, lines in parity["fixtures"].items():
                saved = parity["results"][name]
                actual = normalize_tokens(normalize, list(lines))
                if saved["status"] != "MATCH" or actual != saved["python"] or actual != saved["javascript"]:
                    raise SystemExit(f"STOP: saved fixture did not reproduce: {name}")
            print("Normalizer and API hashes verified; all 9 fixtures reproduced.", flush=True)

            total = 0
            with gzip.open(PARSED, "rt", encoding="utf-8") as src, draft.open("xb") as raw_out:
                with gzip.GzipFile(filename="", fileobj=raw_out, mode="wb",
                                   compresslevel=1, mtime=0) as dst:
                    for row in map(json.loads, src):
                        p = row["provenance"]
                        cat, block, label = p["category"], p["block_1based"], row["target"]
                        s = stats[cat]
                        if block != s["rows"] + 1 or type(label) is not int or label not in (0, 1):
                            raise ValueError(f"Unexpected block number or label: {cat}, block {block}")

                        # Remove physical line endings only. Preserve other whitespace.
                        lines = [x.removesuffix("\r") for x in row["code"].removesuffix("\n").split("\n")]
                        try:
                            tokens = normalize_tokens(normalize, lines)
                        except Exception as exc:
                            raise RuntimeError(f"Normalization failed: {cat}, block {block}") from exc

                        record = {"tokens": tokens, "target": label, "provenance": p}
                        dst.write((json.dumps(record, ensure_ascii=False, separators=(",", ":"))
                                   + "\n").encode("utf-8"))
                        n = len(tokens)
                        s["rows"] += 1
                        s[f"label_{label}"] += 1
                        s["empty"] += int(n == 0)
                        s["over_200"] += int(n > 200)
                        s["max_tokens"] = max(s["max_tokens"], n)
                        total += 1
                        if total % 50000 == 0:
                            print(f"Processed {total:,} slices", flush=True)

        for cat, s in stats.items():
            e = expected[cat]
            if (s["rows"], s["label_0"], s["label_1"]) != (e["blocks"], e["label_0"], e["label_1"]):
                raise ValueError(f"Output counts differ from the raw audit: {cat}")
        if total != 420627:
            raise ValueError(f"Unexpected total: {total}")

        report = {
            "status": "PASS", "rows": total, "categories": stats,
            "empty_rows_retained": sum(s["empty"] for s in stats.values()),
            "rows_over_200_retained_in_full": sum(s["over_200"] for s in stats.values()),
            "deduplicated": False, "truncated": False,
            "parsed_sha256": file_hash(PARSED), "normalized_sha256": file_hash(draft),
            "norm_py_sha256": norm_sha, "api_list_sha256": api_sha,
            "parity_report_sha256": file_hash(PARITY), "runner_sha256": file_hash(Path(__file__)),
        }
        draft_report = work / REPORT.name
        draft_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        draft.rename(OUT)
        draft_report.rename(REPORT)

    for cat, s in stats.items():
        print(f"{cat}: {s}")
    print(f"PASS: {total:,} rows | empty retained={report['empty_rows_retained']} | "
          f"over 200 retained in full={report['rows_over_200_retained_in_full']}")
    print("Normalized SHA-256:", report["normalized_sha256"])
    print("Saved:", OUT.name, "and", REPORT.name)

if __name__ == "__main__":
    main()
