"""Export the frozen, evaluated SeVC BiGRU to the MODEL_DATA format used by vuln-slicer-v3.html.
Place in SeVC_BiGRU/ and run with the existing PyTorch environment. No training, forward
pass, dataset reads, or HTML edits. Only the named frozen checkpoint may be exported.
"""
import base64
import hashlib
import io
import json
import math
import platform
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "sevc_bigru_full_seed7"
FINAL = ROOT / "runs" / "sevc_bigru_final_test"
FREEZE = ROOT / "runs" / "sevc_pretest_freeze.json"
DEST = ROOT / "exports" / "sevc_bigru_epoch10_v1"

# Values are (PyTorch state_dict key, exact shape). PyTorch's native GRU
# row ordering is reset/update/new; the existing JS indexes those rows directly.
LAYOUT = {
    "e":    ("e.weight",             (689, 48)),
    "wih":  ("g.weight_ih_l0",       (192, 48)),
    "whh":  ("g.weight_hh_l0",       (192, 64)),
    "bih":  ("g.bias_ih_l0",         (192,)),
    "bhh":  ("g.bias_hh_l0",         (192,)),
    "wihr": ("g.weight_ih_l0_reverse", (192, 48)),
    "whhr": ("g.weight_hh_l0_reverse", (192, 64)),
    "bihr": ("g.bias_ih_l0_reverse", (192,)),
    "bhhr": ("g.bias_hh_l0_reverse", (192,)),
    "wo":   ("o.weight",             (1, 128)),
    "bo":   ("o.bias",               (1,)),
}
N_PARAMS = 76977


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def get(path, *hashes):
    raw = path.read_bytes()
    h = sha(raw)
    require(all(h == x for x in hashes), f"SHA-256 mismatch: {path}")
    return raw


def read(path, *hashes):
    return json.loads(get(path, *hashes))


def save(path, obj, *, pretty=False):
    # Escaping '<' is harmless JSON and prevents an embedded token becoming </script>.
    text = json.dumps(obj, ensure_ascii=True, allow_nan=False,
                      indent=2 if pretty else None, separators=None if pretty else (",", ":"))
    path.write_bytes((text.replace("<", r"\u003c") + "\n").encode("utf-8"))


def main():
    require(len(sys.argv) == 1, "No arguments: checkpoint and destination are fixed.")
    if DEST.exists():
        raise FileExistsError(f"Existing export will not be overwritten: {DEST}")

    # Identify the checkpoint that was actually evaluated, not merely a file named 'best.pt'.
    final_done = read(FINAL / "completed.json")
    require(final_done["status"] == "FINAL_TEST_COMPLETE" and final_done["test_evaluated"] is True,
            "Missing completed final evaluation.")
    result = read(FINAL / "final_metrics.json", final_done["final_metrics_sha256"])
    require(result["status"] == "FINAL_TEST_COMPLETE" and result["test_evaluated"] is True,
            "Invalid final result.")
    seal = result["frozen_configuration"]
    freeze = read(FREEZE, seal["pretest_freeze_sha256"])
    best, done = read(RUN / "best.json"), read(RUN / "completed.json")
    require(freeze["status"] == "PRETEST_PASS" and done["status"] == "COMPLETED"
            and seal["checkpoint"] == freeze["checkpoint"] == "runs/sevc_bigru_full_seed7/best.pt"
            and best["checkpoint"] == "best.pt", "Unexpected run or checkpoint.")
    require(seal["epoch"] == freeze["epoch"] == best["epoch"] == done["best_epoch"] == 10
            and seal["threshold"] == freeze["threshold"] == best["threshold"] == done["threshold"] == 0.65,
            "Epoch or threshold differs from the evaluated model.")
    cfg = read(RUN / "config.json", seal["config_sha256"], freeze["config_sha256"],
               done["config_sha256"], best["config_sha256"])
    require(cfg["vocab_size"] == 689 and cfg["pad_id"] == 0 and cfg["unk_id"] == 1
            and cfg["embedding"] == 48 and cfg["hidden_per_direction"] == 64
            and cfg["bidirectional"] is True and cfg["gru_layers"] == 1 and cfg["pooling"] == "masked max"
            and cfg["trainable_parameters"] == N_PARAMS, "Incompatible model configuration.")
    vocab = read(RUN / "vocab.json", seal["vocab_sha256"], freeze["vocab_sha256"],
                 cfg["dev_sha256"]["vocab.json"])["token_to_id"]
    require(all(type(i) is int for i in vocab.values()) and sorted(vocab.values()) == list(range(2,689)),
            "Train vocabulary IDs are not contiguous.")
    itos = ["<PAD>", "<UNK>"] + sorted(vocab, key=vocab.get)
    require(len(itos) == len(set(itos)) == 689, "Duplicate vocabulary entry.")
    ck = torch.load(io.BytesIO(get(RUN/"best.pt", seal["checkpoint_sha256"], freeze["checkpoint_sha256"],
                                   best["checkpoint_sha256"], done["best_checkpoint_sha256"])),
                    map_location="cpu", weights_only=True)
    require(ck["epoch"] == seal["epoch"] and ck["th"] == seal["threshold"] and ck["itos"] == itos
            and ck["config_sha256"] == seal["config_sha256"] and ck["vocab_sha256"] == seal["vocab_sha256"]
            and ck["preparation_sha256"] == seal["preparation_list_sha256"], "Checkpoint metadata mismatch.")

    sd, payload, tensor_manifest = ck["sd"], {}, {}
    require(set(sd) == {v[0] for v in LAYOUT.values()}, "Unexpected or missing tensor in state_dict.")
    for browser_key, (name, shape) in LAYOUT.items():
        t = sd[name]
        require(isinstance(t,torch.Tensor) and t.dtype == torch.float32 and tuple(t.shape) == shape
                and bool(torch.isfinite(t).all()), f"Invalid FP32 tensor: {name}")
        raw = t.detach().contiguous().numpy().astype("<f4",copy=False).tobytes(order="C")
        require(len(raw) == 4 * math.prod(shape), f"Byte count mismatch: {name}")
        payload[browser_key] = base64.b64encode(raw).decode("ascii")
        tensor_manifest[browser_key] = dict(state_key=name,shape=list(shape),nbytes=len(raw),sha256=sha(raw))
    require(sum(x["nbytes"] for x in tensor_manifest.values()) == 4*N_PARAMS, "Parameter count mismatch.")
    payload.update(itos=itos, th=ck["th"], emb=48, hid=64, maxlen=200)

    # Publish only after decoding the written JSON and comparing all 11 arrays to the checkpoint.
    DEST.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".sevc_export_",dir=DEST.parent) as tmp:
        staged = Path(tmp)/"bundle"
        staged.mkdir()
        asset = staged/"model_weights.json"
        save(asset,payload)
        restored = read(asset)
        require(restored.keys() == payload.keys() and all(restored[k] == payload[k]
                for k in ("itos","emb","hid","th","maxlen")), "Model metadata failed JSON round trip.")
        for k,(name,shape) in LAYOUT.items():
            decoded = base64.b64decode(restored[k],validate=True)
            original = sd[name].detach().contiguous().numpy().astype("<f4",copy=False).tobytes(order="C")
            require(decoded == original, f"Weight bytes changed during serialization: {name}")
        asset_hash = sha(get(asset))
        save(staged/"export_manifest.json", dict(
            status="EXPORT_PASS",created_utc=datetime.now(timezone.utc).isoformat(),
            checkpoint=seal["checkpoint"],checkpoint_sha256=seal["checkpoint_sha256"],
            config_sha256=seal["config_sha256"],train_vocab_sha256=seal["vocab_sha256"],
            final_metrics_sha256=final_done["final_metrics_sha256"],epoch=seal["epoch"],
            threshold=seal["threshold"],decision_rule="sigmoid(logit) >= threshold",
            model_file=asset.name,model_file_sha256=asset_hash,parameter_count=N_PARAMS,
            layout="base64 little-endian row-major FP32; native PyTorch GRU row order",
            tensors=tensor_manifest,vocab_size=len(itos),pad_id=0,unk_id=1,max_tokens=200,
            exporter_sha256=sha(Path(__file__).read_bytes()),python=platform.python_version(),
            torch=str(torch.__version__),numpy=np.__version__,tensor_round_trip="byte-identical",
            html_modified=False,browser_parity_checked=False,test_inference_performed=False
        ),pretty=True)
        staged.rename(DEST)
    print(f"EXPORT_PASS | epoch {ck['epoch']} | threshold {ck['th']:.3f} | {len(itos)} tokens "
          f"| {len(LAYOUT)} tensors | {N_PARAMS:,} FP32 parameters")
    print("Weight bytes: MATCH | model_weights.json SHA-256:",asset_hash)
    print("Saved:",DEST)
    print("HTML unchanged | browser parity pending | Test not reopened")


if __name__ == "__main__":
    main()
