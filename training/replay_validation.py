"""Submission helper (new): read-only replay using the original archived PyTorch model.

No training, threshold search, or held-out data access. --check-only needs no torch.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import sys

os.environ["CUBLAS_WORKSPACE_CONFIG"] = ":4096:8"
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "sevc_bigru_full_seed7"
DEV = ROOT / "stage6_prepared_v1" / "dev"


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def check_originals():
    entries = read(ROOT / "ORIGINAL-SHA256.json")
    for name, expected in entries.items():
        path = (ROOT / name).resolve()
        require(path.is_relative_to(ROOT) and "sealed_test" not in path.parts
                and path.name != "test_predictions.csv", "Unexpected manifest path.")
        require(path.is_file() and sha(path) == expected, "Original file changed: " + name)
    cfg = read(RUN / "config.json")
    best = read(RUN / "best.json")
    done = read(RUN / "completed.json")
    export = read(ROOT.parent / "artifacts" / "model" / "export_manifest.json")
    require(sha(RUN / "best.pt") ==
            best["checkpoint_sha256"] == done["best_checkpoint_sha256"] ==
            export["checkpoint_sha256"], "Checkpoint identity differs.")
    require(sha(ROOT.parent / "artifacts" / "model" / "model_weights.json") ==
            export["model_file_sha256"], "Application weights differ.")
    require(sha(RUN / "config.json") == best["config_sha256"] ==
            done["config_sha256"], "Config hash differs.")
    require(sha(RUN / "history.json") == done["history_sha256"], "History hash differs.")
    require(sha(ROOT / "train_sevc_bigru.py") == sha(RUN / "train_sevc_bigru.py") ==
            cfg["runner_sha256"], "Training source hash differs.")
    require(sha(ROOT / "sevc_gpu_pilot.py") == sha(RUN / "sevc_gpu_pilot.py") ==
            cfg["pilot"]["pilot_source_sha256"], "Model source hash differs.")
    require(sha(ROOT / "stage6_prepared_v1" / "SHA256SUMS.txt") ==
            cfg["preparation_checksum_list_sha256"], "Preparation seal differs.")
    require(best["epoch"] == done["best_epoch"] == export["epoch"] == 10
            and best["threshold"] == done["threshold"] == export["threshold"] == .65,
            "Unexpected epoch or threshold.")
    missing = []
    for name in ("metadata.json", "vocab.json", "train.jsonl.gz", "validation.jsonl.gz"):
        path = DEV / name
        if not path.is_file():
            missing.append(name)
            continue
        require(sha(path) == cfg["dev_sha256"][name], "Development data hash differs: " + name)
    print(f"ORIGINAL_SOURCE_HASH_PASS | {len(entries)} files | trained checkpoint matches app export")
    print("Development inputs:", "missing " + ", ".join(missing) if missing else "all four hashes match")
    return cfg, best, missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", choices=["cpu", "cuda"], default="cpu")
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    cfg, best, missing = check_originals()
    if args.check_only:
        return 0
    require("validation.jsonl.gz" not in missing, "Install the separate development input archive first.")
    sys.path.insert(0, str(RUN))
    import torch
    import train_sevc_bigru as runner
    require(Path(runner.__file__).resolve() == RUN / "train_sevc_bigru.py" and
            Path(runner.pilot.__file__).resolve() == RUN / "sevc_gpu_pilot.py",
            "Unexpected training module.")
    if args.device == "cuda":
        require(torch.cuda.is_available(), "CUDA is not available; use --device cpu.")
    device = torch.device("cuda:0" if args.device == "cuda" else "cpu")
    torch.set_num_threads(2)
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.backends.cudnn.allow_tf32 = False
    torch.backends.cudnn.benchmark = False
    torch.backends.cudnn.deterministic = True
    torch.use_deterministic_algorithms(True)
    exact_env = (args.device == "cuda" and str(torch.__version__) == cfg["torch"]
                 and torch.version.cuda == cfg["cuda_build"]
                 and torch.backends.cudnn.version() == cfg["cudnn"]
                 and torch.cuda.get_device_name(0) == cfg["gpu"])
    ck = torch.load(RUN / "best.pt", weights_only=True, map_location="cpu")
    require(ck["epoch"] == best["epoch"] and ck["th"] == best["threshold"] and
            ck["config_sha256"] == best["config_sha256"] and
            ck["preparation_sha256"] == cfg["preparation_checksum_list_sha256"] and
            ck["vocab_sha256"] == cfg["dev_sha256"]["vocab.json"], "Checkpoint metadata mismatch.")
    vocab = read(RUN / "vocab.json")["token_to_id"]
    require(ck["itos"] == ["<PAD>", "<UNK>"] + sorted(vocab, key=vocab.get), "Vocabulary mismatch.")
    model = runner.pilot.DeviceBiGRU(cfg["vocab_size"])
    model.load_state_dict(ck["sd"], strict=True)
    require(sum(p.numel() for p in model.parameters()) == cfg["trainable_parameters"], "Wrong parameter count.")
    model.requires_grad_(False).to(device).eval()
    print(f"Replaying 12,577 validation slices | {device} | torch {torch.__version__} | exact recorded GPU environment: {exact_env}", flush=True)
    batches = runner.make_batches(DEV / "validation.jsonl.gz", cfg["validation_data"],
                                  cfg["vocab_size"], cfg["validation_batch_size"])
    criterion = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor([cfg["positive_weight"]], device=device))
    cm = torch.zeros(4, dtype=torch.int64)
    total_loss = 0.
    with torch.inference_mode():
        for step, (x, l, y) in enumerate(batches, 1):
            z = model(x.to(device), l)
            require(z.shape == y.shape and torch.isfinite(z).all().item(), "Invalid logits.")
            total_loss += len(y) * criterion(z, y.to(device)).item()
            pred = z.sigmoid().cpu().double() >= best["threshold"]
            cm += torch.bincount(2 * y.long() + pred.long(), minlength=4)
            if step % 10 == 0 or step == len(batches):
                print(f"Batch {step}/{len(batches)}", flush=True)
    tn, fp, fn, tp = cm.tolist()
    n = int(cm.sum())
    matrix = [[tn, fp], [fn, tp]]
    metrics = {"accuracy": (tn+tp)/n, "precision": tp/max(1,tp+fp),
               "recall": tp/max(1,tp+fn), "f1": 2*tp/max(1,2*tp+fp+fn)}
    loss = total_loss/n
    stored = best["validation"]
    print(json.dumps({"rows": n, "matrix": matrix, "weighted_bce": loss,
                      **metrics, "recorded_matrix": stored["confusion_matrix"],
                      "test_opened": False}, indent=2))
    same = (matrix == stored["confusion_matrix"] and
            n == stored["rows"] and
            all(math.isclose(v, stored[k], rel_tol=0, abs_tol=1e-12) for k,v in metrics.items()))
    loss_same = math.isclose(loss, stored["weighted_bce"], abs_tol=1e-6, rel_tol=1e-6)
    if same and loss_same:
        print("VALIDATION_REPLAY_PASS | frozen epoch 10 | threshold 0.65 | Test not opened")
        return 0
    print("VALIDATION_REPLAY_DIFFERENT | compare environment, matrix and loss; no exact parity claimed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
