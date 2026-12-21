"""Validation-only rehearsal of the frozen SeVC BiGRU. Run from the project folder.
No optimization, threshold search, or access to Test payloads.
"""
import hashlib
import json
import math
import os
import sys
from pathlib import Path

os.environ["CUBLAS_WORKSPACE_CONFIG"] = ":4096:8"
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
RUN = ROOT / "runs" / "sevc_bigru_full_seed7"
PREP = ROOT / "stage6_prepared_v1"
PREP_SEAL = "708fbd773cee99f33a1f979ff3fa5e48be11cdfca4d8f50d2b75109f386665ea"
EXPECTED_CM = [[9880, 241], [335, 2121]]

def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def need(ok, message):
    if not ok:
        raise ValueError(message)

def main():
    report_file = ROOT / "runs" / "sevc_pretest_freeze.json"
    need(not report_file.exists(), f"Existing freeze record will not be overwritten: {report_file}")
    done, best, cfg, history = [read(RUN/n) for n in ("completed.json", "best.json", "config.json", "history.json")]
    need(done["status"]=="COMPLETED" and done["test_evaluated"] is False, "Training completion record mismatch.")
    need(done["epochs"]==len(history)==12 and [r["epoch"] for r in history]==list(range(1,13)), "Unexpected history.")
    ep = done["best_epoch"]
    rec = history[ep-1]
    stored = best["validation"]
    need(ep==best["epoch"]==10 and best["checkpoint"]=="best.pt", "Unexpected frozen checkpoint.")
    need(rec["validation"]==stored and stored["confusion_matrix"]==EXPECTED_CM, "Validation record mismatch.")
    need(done["threshold"]==best["threshold"]==stored["threshold"]==0.65, "Frozen threshold mismatch.")
    cfg_sha = sha(RUN/"config.json")
    need(cfg_sha==done["config_sha256"]==best["config_sha256"]==rec["config_sha256"], "Config hash mismatch.")
    need(sha(RUN/"history.json")==done["history_sha256"], "History hash mismatch.")
    weights = RUN/"best.pt"
    model_sha = sha(weights)
    need(model_sha==done["best_checkpoint_sha256"]==best["checkpoint_sha256"], "Checkpoint hash mismatch.")

    # Only read the public checksum LIST. Never follow a path into sealed_test/.
    listing = PREP/"SHA256SUMS.txt"
    need(sha(listing)==PREP_SEAL==cfg["preparation_checksum_list_sha256"], "Preparation seal mismatch.")
    manifest = {n:h for h,n in (line.split("  ",1) for line in listing.read_text("utf-8").splitlines())}
    expected_test = {n:manifest["sealed_test/"+n] for n in ("test_tokens.jsonl.gz","test_manifest.jsonl.gz")}
    val_path = PREP/"dev"/"validation.jsonl.gz"
    for name,path in (("validation.jsonl.gz",val_path),("vocab.json",RUN/"vocab.json")):
        need(sha(path)==manifest["dev/"+name]==cfg["dev_sha256"][name], "Hash mismatch: "+name)
    need(sha(RUN/"train_sevc_bigru.py")==cfg["runner_sha256"],"Archived runner hash mismatch.")
    need(sha(RUN/"sevc_gpu_pilot.py")==cfg["pilot"]["pilot_source_sha256"],"Archived model source hash mismatch.")

    # Load the archived batching/model definitions, never their training entry points.
    sys.path.insert(0,str(RUN))
    import torch
    import train_sevc_bigru as runner
    need(Path(runner.__file__).resolve()==(RUN/"train_sevc_bigru.py").resolve() and
         Path(runner.pilot.__file__).resolve()==(RUN/"sevc_gpu_pilot.py").resolve(), "Archived source was not loaded.")
    need(torch.cuda.is_available() and str(torch.__version__)==cfg["torch"]
         and torch.version.cuda==cfg["cuda_build"] and torch.backends.cudnn.version()==cfg["cudnn"]
         and torch.cuda.get_device_name(0)==cfg["gpu"],"Use the same GPU and environment as training.")
    torch.set_num_threads(2)
    torch.backends.cuda.matmul.allow_tf32=False
    torch.backends.cudnn.allow_tf32=False
    torch.backends.cudnn.benchmark=False
    torch.backends.cudnn.deterministic=True
    torch.use_deterministic_algorithms(True)
    ck = torch.load(weights, weights_only=True, map_location="cpu")
    threshold = ck["th"]
    need(ck["epoch"]==ep and threshold==best["threshold"] and ck["config_sha256"]==cfg_sha
         and ck["preparation_sha256"]==PREP_SEAL and ck["vocab_sha256"]==cfg["dev_sha256"]["vocab.json"],
         "Checkpoint metadata differs from the frozen run.")
    vocab=read(RUN/"vocab.json")["token_to_id"]
    need(ck["itos"]==["<PAD>","<UNK>"]+sorted(vocab,key=vocab.get) and len(ck["itos"])==cfg["vocab_size"]==689,
         "Saved token order mismatch.")

    model=runner.pilot.DeviceBiGRU(cfg["vocab_size"])
    model.load_state_dict(ck["sd"],strict=True)
    model.requires_grad_(False).to("cuda:0").eval()
    batches=runner.make_batches(val_path,cfg["validation_data"],cfg["vocab_size"],cfg["validation_batch_size"])
    bce=torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor([cfg["positive_weight"]],device="cuda:0"))
    cm=torch.zeros(4,dtype=torch.int64)
    total_loss=0.
    with torch.inference_mode():
        for x,l,y in batches:
            z=model(x.to("cuda:0"),l)
            need(z.shape==y.shape and z.dtype==torch.float32 and torch.isfinite(z).all().item(),"Invalid logits.")
            total_loss+=len(y)*bce(z,y.to("cuda:0")).item()
            pred=z.sigmoid().cpu().double()>=threshold  # same >= rule and precision as training validation
            cm+=torch.bincount(2*y.long()+pred.long(),minlength=4)
    tn,fp,fn,tp=cm.tolist()
    n=int(cm.sum())
    matrix=[[tn,fp],[fn,tp]]
    metrics=dict(accuracy=(tn+tp)/n,precision=tp/(tp+fp),recall=tp/(tp+fn),f1=2*tp/(2*tp+fp+fn))
    need(matrix==EXPECTED_CM and n==stored["rows"]==12577,f"Validation replay mismatch: {matrix}")
    for name,val in metrics.items():
        need(math.isclose(val,stored[name],abs_tol=1e-12,rel_tol=0),f"Different validation {name}.")
    loss=total_loss/n
    need(math.isclose(loss,stored["weighted_bce"],abs_tol=1e-6,rel_tol=1e-6),"Weighted validation loss mismatch.")
    report=dict(status="PRETEST_PASS",epoch=ep,threshold=threshold,checkpoint="runs/sevc_bigru_full_seed7/best.pt",
        checkpoint_sha256=model_sha,config_sha256=cfg_sha,history_sha256=done["history_sha256"],
        preparation_checksum_list_sha256=PREP_SEAL,vocab_sha256=ck["vocab_sha256"],
        expected_test_hashes_from_preparation_list=expected_test,validation_rows=n,validation_confusion_matrix=matrix,
        validation_weighted_bce=loss,validation_metrics=metrics,prediction_rule="sigmoid(logit) >= frozen threshold",
        primary_metric="label-1 F1",test_opened=False,test_evaluated=False)
    with report_file.open("x",encoding="utf-8") as f:
        json.dump(report,f,indent=2,allow_nan=False)
        f.write("\n")
    print(f"PRETEST_PASS | epoch {ep} | threshold {threshold:.3f} | validation n={n:,} F1={metrics['f1']:.6f}")
    print("Confusion matrix:",matrix,"| Test opened: false")
    print("Saved:",report_file)

if __name__=="__main__":
    main()
