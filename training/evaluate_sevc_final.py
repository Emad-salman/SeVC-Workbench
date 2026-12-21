"""One final local Test pass for the frozen slice-level SeVC BiGRU.
Place beside verify_sevc_freeze.py. No arguments, fitting, or threshold selection.
An existing output directory blocks a second attempt, even after interruption.
"""
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import math
import os
import platform
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ["CUBLAS_WORKSPACE_CONFIG"] = ":4096:8"
sys.dont_write_bytecode = True

import torch
from torch.nn.utils.rnn import pad_sequence

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "sevc_bigru_full_seed7"
FREEZE = ROOT / "runs" / "sevc_pretest_freeze.json"
OUT = ROOT / "runs" / "sevc_bigru_final_test"
PREP = ROOT / "stage6_prepared_v1"
PREP_SEAL = "708fbd773cee99f33a1f979ff3fa5e48be11cdfca4d8f50d2b75109f386665ea"
FILES = ("test_tokens.jsonl.gz", "test_manifest.jsonl.gz")
CATS = ("API function call", "Arithmetic expression", "Array usage", "Pointer usage")
DEVICE = "cuda:0"


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def checked(path, *expected):
    blob = path.read_bytes()
    actual = digest(blob)
    need(all(actual == h for h in expected), f"SHA-256 mismatch: {path}")
    return blob


def js(blob):
    return json.loads(blob.decode("utf-8-sig"))


def save(name, value):
    with (OUT / name).open("x", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False, indent=2, allow_nan=False)
        f.write("\n")


def now():
    return datetime.now(timezone.utc).isoformat()


def preflight():
    # These are development records and the public checksum list; no Test payloads.
    freeze_bytes = checked(FREEZE)
    f = js(freeze_bytes)
    done = js(checked(RUN / "completed.json"))
    best = js(checked(RUN / "best.json"))
    need(f["status"] == "PRETEST_PASS" and f["test_opened"] is False
         and f["test_evaluated"] is False and done["status"] == "COMPLETED"
         and done["test_evaluated"] is False, "Freeze or completion record mismatch")
    need(f["checkpoint"] == "runs/sevc_bigru_full_seed7/best.pt"
         and best["checkpoint"] == "best.pt", "Unexpected checkpoint path")
    need(f["epoch"] == best["epoch"] == done["best_epoch"] == 10
         and f["threshold"] == best["threshold"] == done["threshold"] == 0.65,
         "Epoch or threshold differs from frozen validation selection")
    cfg = js(checked(RUN/"config.json", f["config_sha256"], done["config_sha256"], best["config_sha256"]))
    hist = js(checked(RUN/"history.json", f["history_sha256"], done["history_sha256"]))
    need(len(hist) == done["epochs"] == 12 and hist[9]["epoch"] == 10
         and hist[9]["validation"] == best["validation"]
         and best["validation"]["confusion_matrix"] == f["validation_confusion_matrix"] == [[9880,241],[335,2121]]
         and f["validation_rows"] == 12577
         and math.isclose(f["validation_metrics"]["f1"], done["validation_f1"], abs_tol=1e-12, rel_tol=0),
         "Validation rehearsal does not match the training history")
    listed = checked(PREP/"SHA256SUMS.txt", PREP_SEAL, f["preparation_checksum_list_sha256"],
                     cfg["preparation_checksum_list_sha256"]).decode("utf-8")
    records = dict((name, h) for h, name in (line.split("  ", 1) for line in listed.splitlines()))
    expected = {n: records["sealed_test/"+n] for n in FILES}
    need(expected == f["expected_test_hashes_from_preparation_list"]
         and all(re.fullmatch("[0-9a-f]{64}", h) for h in expected.values()), "Test seal mismatch")
    vocab = js(checked(RUN/"vocab.json", f["vocab_sha256"], records["dev/vocab.json"],
                       cfg["dev_sha256"]["vocab.json"]))["token_to_id"]
    need(cfg["vocab_size"] == 689 and cfg["pad_id"] == 0 and cfg["unk_id"] == 1
         and sorted(vocab.values()) == list(range(2, 689)), "Unexpected vocabulary IDs")
    need(math.isclose(cfg["positive_weight"], math.sqrt(80964 / 19650), rel_tol=1e-12)
         and cfg["validation_batch_size"] == 256, "Loss or validation batch size mismatch")
    need(torch.cuda.is_available() and str(torch.__version__) == cfg["torch"]
         and torch.version.cuda == cfg["cuda_build"] and torch.backends.cudnn.version() == cfg["cudnn"]
         and torch.cuda.get_device_name(0) == cfg["gpu"], "Use the GPU and PyTorch environment from training")
    torch.set_num_threads(2)
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.backends.cudnn.allow_tf32 = False
    torch.backends.cudnn.benchmark = False
    torch.backends.cudnn.deterministic = True
    torch.use_deterministic_algorithms(True)

    ck_blob = checked(RUN/"best.pt", f["checkpoint_sha256"], best["checkpoint_sha256"], done["best_checkpoint_sha256"])
    ck = torch.load(io.BytesIO(ck_blob), map_location="cpu", weights_only=True)
    need(ck["epoch"] == f["epoch"] and ck["th"] == f["threshold"] and ck["config_sha256"] == f["config_sha256"]
         and ck["preparation_sha256"] == PREP_SEAL and ck["vocab_sha256"] == f["vocab_sha256"]
         and ck["itos"] == ["<PAD>", "<UNK>"] + sorted(vocab, key=vocab.get), "Checkpoint metadata mismatch")
    # Only import the verified model definition. Do not invoke the trainer or validation search.
    src = RUN / "sevc_gpu_pilot.py"
    model_src = checked(src, cfg["pilot"]["pilot_source_sha256"])
    spec = importlib.util.spec_from_file_location("archived_sevc_pilot", src)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    exec(compile(model_src, str(src), "exec"), mod.__dict__)
    model = mod.DeviceBiGRU(cfg["vocab_size"])
    model.load_state_dict(ck["sd"], strict=True)
    model.requires_grad_(False).to(DEVICE).eval()
    need(sum(p.numel() for p in model.parameters()) == cfg["trainable_parameters"] == 76977
         and all(p.dtype == torch.float32 for p in model.parameters()), "Unexpected model parameters")
    seal = dict(pretest_freeze_sha256=digest(freeze_bytes), checkpoint=f["checkpoint"],
                checkpoint_sha256=f["checkpoint_sha256"], config_sha256=f["config_sha256"],
                history_sha256=f["history_sha256"], vocab_sha256=f["vocab_sha256"],
                preparation_list_sha256=PREP_SEAL, archived_model_source_sha256=digest(model_src),
                evaluator_sha256=digest(Path(__file__).read_bytes()), test_files_sha256=expected,
                epoch=ck["epoch"], threshold=ck["th"], primary_metric="label-1 F1",
                decision_rule="float32 sigmoid(logit), promoted to double, >= frozen threshold",
                encoding="first 200 normalized tokens; frozen train vocabulary; UNK=1; right PAD=0",
                batch_size=cfg["validation_batch_size"], train_positive_weight=cfg["positive_weight"],
                precision="FP32; AMP and TF32 off", training_seed=cfg["seed"],
                python=sys.version, os=platform.platform(), torch=str(torch.__version__), cuda=torch.version.cuda,
                cudnn=torch.backends.cudnn.version(), gpu=torch.cuda.get_device_name(0))
    return model, vocab, seal


def read_test(vocab, seal):
    # Hash both compressed blobs before interpreting either; parse those very same bytes.
    blobs = [checked(PREP/"sealed_test"/n, seal["test_files_sha256"][n]) for n in FILES]
    rows, seen = [], set()
    with gzip.GzipFile(fileobj=io.BytesIO(blobs[0])) as samples, gzip.GzipFile(fileobj=io.BytesIO(blobs[1])) as manifest:
        for i, (a, b) in enumerate(zip(samples, manifest, strict=True), 1):
            s, m = json.loads(a), json.loads(b)
            need(set(s) == {"tokens","target"} and type(s["target"]) is int and s["target"] in (0,1),
                 f"Invalid sample at row {i}")
            tokens = s["tokens"]
            need(type(tokens) is list and 1 <= len(tokens) <= 200 and all(isinstance(t,str) for t in tokens),
                 f"Invalid tokens at row {i}")
            h = digest(json.dumps(tokens, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            need(m["row_1based"] == i and m["prefix_sha256"] == h and m["group_id"] not in seen,
                 f"Manifest/row alignment or uniqueness error at row {i}")
            rep, cats = m["representative"]["category"], m["categories"]
            need(isinstance(cats, list) and rep in cats and len(cats) == len(set(cats))
                 and set(cats) <= set(CATS), f"Unknown category at row {i}")
            seen.add(m["group_id"])
            ids = torch.tensor([vocab.get(t, 1) for t in tokens], dtype=torch.long)
            rows.append((ids, s["target"], m["group_id"], m["family_id"], rep, cats))
    need(len(rows) == 12577 and sum(r[1] for r in rows) == 2456 and len({r[3] for r in rows}) == 299,
         "Test totals disagree with the frozen preparation report")
    return rows


def metrics(records):
    cm = [[0, 0], [0, 0]]
    for rec in records:
        cm[rec["target"]][rec["prediction"]] += 1
    (tn, fp), (fn, tp) = cm
    n = len(records)
    def div(a, b):
        return a / b if b else None
    return dict(rows=n, label_0=tn+fp, label_1=fn+tp,
                accuracy=div(tn+tp,n), precision=div(tp,tp+fp), recall=div(tp,tp+fn),
                f1=div(2*tp,2*tp+fp+fn), confusion_matrix=cm,
                weighted_bce=div(math.fsum(r["weighted_bce"] for r in records), n),
                unweighted_bce=div(math.fsum(r["unweighted_bce"] for r in records), n))


def score_once(model, rows, seal):
    # Stable length order and CPU lengths reproduce the validation batch construction.
    order = sorted(range(len(rows)), key=lambda i: len(rows[i][0]))
    bs = seal["batch_size"]
    weight = torch.tensor([seal["train_positive_weight"]], dtype=torch.float32, device=DEVICE)
    bce = torch.nn.functional.binary_cross_entropy_with_logits
    predictions = [None] * len(rows)
    elapsed = 0.0
    torch.cuda.synchronize()
    torch.cuda.reset_peak_memory_stats()
    fields = ("row_1based","group_id","family_id","representative_category","categories",
              "target","logit","score","prediction","weighted_bce","unweighted_bce")
    with (OUT/"test_predictions.csv").open("x", newline="", encoding="utf-8") as fp, torch.inference_mode():
        writer = csv.DictWriter(fp, fieldnames=fields)
        writer.writeheader()
        for start in range(0,len(rows),bs):
            indices = order[start:start+bs]
            t0 = time.perf_counter()
            seq = [rows[i][0] for i in indices]
            lengths = torch.tensor([len(a) for a in seq], dtype=torch.long)
            x = pad_sequence(seq,batch_first=True,padding_value=0).to(DEVICE)
            targets = torch.tensor([rows[i][1] for i in indices], dtype=torch.float32, device=DEVICE)
            logits = model(x, lengths)  # the model receives no labels or provenance
            need(logits.shape == targets.shape and logits.dtype == torch.float32, "Unexpected output shape/type")
            scores = logits.sigmoid()
            w = bce(logits, targets, pos_weight=weight, reduction="none")
            u = bce(logits, targets, reduction="none")
            packed = torch.stack((logits,scores,w,u),dim=1).cpu()
            need(torch.isfinite(packed).all().item(), "Nonfinite output")
            values = packed.tolist()  # FP32 sigmoid represented in Python double for >= comparison
            torch.cuda.synchronize()
            elapsed += time.perf_counter()-t0
            for i, (logit,score,wl,ul) in zip(indices,values,strict=True):
                _, target, group, family, rep, cats = rows[i]
                rec = dict(row_1based=i+1, group_id=group, family_id=family, representative_category=rep,
                           categories=cats, target=target, logit=logit, score=score,
                           prediction=int(score >= seal["threshold"]), weighted_bce=wl, unweighted_bce=ul)
                predictions[i] = rec
                writer.writerow({**rec, "categories":json.dumps(cats,ensure_ascii=False)})
            fp.flush()
    need(all(r is not None for r in predictions), "Incomplete predictions")
    return predictions, dict(seconds=elapsed, samples_per_second=len(rows)/elapsed,
                             timed_work="padding, transfers, forward, losses and CPU conversion; excludes disk I/O",
                             batches=(len(rows)+bs-1)//bs, peak_allocated_bytes=torch.cuda.max_memory_allocated(),
                             peak_reserved_bytes=torch.cuda.max_memory_reserved())


def main():
    if OUT.exists():
        raise FileExistsError(f"Attempt already exists: {OUT}. No Test access. Preserve the directory.")
    model, vocab, seal = preflight()
    # Exclusive creation is the one-attempt lock, including if two shells launch simultaneously.
    OUT.mkdir(exist_ok=False)
    try:
        save("attempt.json", dict(status="STARTED", started_utc=now(), **seal))
        print("FINAL_TEST_STARTED | frozen checkpoint and threshold verified", flush=True)
        rows = read_test(vocab, seal)
        predictions, timing = score_once(model, rows, seal)
        overall = metrics(predictions)
        exclusive = {c:metrics([r for r in predictions if r["representative_category"] == c]) for c in CATS}
        multiple = {c:metrics([r for r in predictions if c in r["categories"]]) for c in CATS}
        need(all(sum(m["confusion_matrix"][i][j] for m in exclusive.values()) == overall["confusion_matrix"][i][j]
                 for i in range(2) for j in range(2)), "Category totals do not reconcile")
        result = dict(status="FINAL_TEST_COMPLETE", finished_utc=now(), test_evaluated=True,
                      evaluation_unit="one retained labeled slice", frozen_configuration=seal,
                      confusion_matrix_layout="[[TN, FP], [FN, TP]]", undefined_metric="null",
                      overall=overall, by_representative_category=exclusive, by_membership_category=multiple,
                      category_note="Representative categories partition Test. Membership categories can overlap.",
                      timing=timing, predictions_sha256=digest((OUT/"test_predictions.csv").read_bytes()))
        save("final_metrics.json", result)
        save("completed.json", dict(status=result["status"],test_evaluated=True,rows=len(rows),
                                    final_metrics_sha256=digest((OUT/"final_metrics.json").read_bytes())))
    except BaseException as exc:
        save("failed.json", dict(status="INCOMPLETE",utc=now(),error_type=type(exc).__name__,message=str(exc)))
        raise
    print("FINAL_TEST_COMPLETE", json.dumps(overall, indent=2), sep="\n")
    print("Inference seconds:",round(timing["seconds"],3),"| samples/s:",round(timing["samples_per_second"],1))
    print("Saved:", OUT/"final_metrics.json")


if __name__ == "__main__":
    main()
