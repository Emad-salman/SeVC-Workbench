import csv
import gzip
import hashlib
import json
import re
from io import BufferedReader
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent
REPO = ROOT / "SySeVR_upstream"
OUT = ROOT / "stage3_parsed.jsonl.gz"
PART = ROOT / "stage3_parsed.jsonl.gz.partial"
SEP = b"-" * 30

def records(stream):
    """Yield the header line number, original lines, and how the record ended."""
    lines = []
    for number, raw in enumerate(stream, 1):
        if raw.strip() == SEP:
            if lines:
                yield start, lines, True
            lines = []
        elif lines or raw.strip():
            if not lines:
                start = number
            lines.append(raw)
    if lines:
        yield start, lines, False  # Keep the final Pointer usage record.

def main():
    if OUT.exists() or PART.exists():
        raise SystemExit("Stopped: parsed output or a partial output already exists.")

    counts = json.loads((ROOT / "stage3_raw_counts.json").read_text("utf-8"))
    audit = json.loads((ROOT / "stage3_header_audit.json").read_text("utf-8"))
    header_pattern = re.compile(audit["header_pattern"].encode("ascii"))
    with (ROOT / "stage3_source_manifest.csv").open(encoding="utf-8-sig", newline="") as f:
        hashes = {row["filename"]: row["sha256"].lower() for row in csv.DictReader(f)}

    total = 0
    with PART.open("xb") as dest, gzip.GzipFile(
        filename="", fileobj=dest, mode="wb", compresslevel=1, mtime=0
    ) as output:
        for category, expected in counts["categories"].items():
            name = f"{category}.zip"
            member = f"{category}/{category}.txt"
            path = REPO / name
            with path.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != hashes[name]:
                    raise ValueError(f"{name}: archive differs from the source manifest")

            labels = [0, 0]
            eof_count = fallback_count = 0
            with ZipFile(path) as archive, BufferedReader(archive.open(member)) as stream:
                for ordinal, (start, lines, closed) in enumerate(records(stream), 1):
                    # Ignore blank lines after the label. Keep blank lines inside the body.
                    while not lines[-1].strip():
                        lines.pop()
                    where = f"{category} block {ordinal}, archive text line {start}"
                    match = header_pattern.fullmatch(lines[0].strip())
                    if match is None or len(lines) < 3 or lines[-1].strip() not in (b"0", b"1"):
                        raise ValueError(f"{where}: unexpected header, body, or label")

                    body = b"".join(lines[1:-1])
                    if not body.strip():
                        raise ValueError(f"{where}: blank raw body")

                    # Never silently drop or replace an undecodable byte.
                    codec = "utf-8"
                    try:
                        header = lines[0].decode(codec)
                        code = body.decode(codec)
                    except UnicodeDecodeError:
                        codec = "latin-1"  # Reversible byte mapping; not an encoding guess.
                        header = lines[0].decode(codec)
                        code = body.decode(codec)
                        fallback_count += 1

                    target = int(lines[-1].strip())
                    record_id, source_path, candidate, source_line = (
                        field.decode(codec) for field in match.groups()
                    )
                    row = {
                        "code": code,
                        "target": target,
                        "provenance": {
                            "category": category, "archive": name, "member": member,
                            "block_1based": ordinal, "header_raw": header,
                            "record_id": record_id, "source_path": source_path,
                            "candidate": candidate, "source_line": int(source_line),
                            "archive_header_line": start,
                            "archive_label_line": start + len(lines) - 1,
                            "closed_by_separator": closed, "text_codec": codec,
                        },
                    }
                    output.write((json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8"))
                    labels[target] += 1
                    eof_count += int(not closed)

            observed = (sum(labels), *labels, eof_count)
            wanted = (expected["blocks"], expected["label_0"], expected["label_1"],
                      expected["unterminated_final_block"])
            if observed != wanted:
                raise ValueError(f"{category}: parsed {observed}, raw audit expected {wanted}")
            total += sum(labels)
            print(f"{category}: rows={sum(labels)}, label_0={labels[0]}, label_1={labels[1]}, "
                  f"EOF_records={eof_count}, byte_fallback={fallback_count}", flush=True)

    if total != counts["totals"]["blocks"]:
        raise ValueError("Grand total differs from the raw audit.")
    PART.rename(OUT)
    print(f"Verified and saved: {OUT.name} | rows={total}")

if __name__ == "__main__":
    main()
