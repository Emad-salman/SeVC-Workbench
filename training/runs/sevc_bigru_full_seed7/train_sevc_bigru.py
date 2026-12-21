"""Train the frozen SeVC BiGRU locally. Keep this file beside the corrected sevc_gpu_pilot.py.
Normal launch refuses to overwrite a run. --resume continues only a compatible incomplete
run, from its last fully committed epoch. This script has no test loader or test mode.
"""
import argparse
import gzip
import importlib.metadata
import json
import math
import os
import platform
import random
import shutil
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

os.environ["CUBLAS_WORKSPACE_CONFIG"] = ":4096:8"
import torch
from torch import nn
from torch.nn.utils.rnn import pad_sequence
import sevc_gpu_pilot as pilot  # import definitions only; its pilot entry point is guarded

SEED, BATCH, EVAL_BATCH, MAX_EPOCHS, PATIENCE = 7, 64, 256, 12, 3
LR, CLIP = .002, 5.
GRID = [.10 + i * ((.90-.10)/32) for i in range(33)]
GRID[-1] = .90
RUN_NAME = "sevc_bigru_full_seed7"

def check(ok, message):
    if not ok:
        raise ValueError(message)

def readj(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))

def atomic_json(path, obj):
    tmp = path.with_suffix(path.suffix+".tmp")
    tmp.write_text(json.dumps(obj, indent=2, allow_nan=False)+"\n", encoding="utf-8")
    os.replace(tmp,path)

def utc():
    return datetime.now(timezone.utc).isoformat()

@contextmanager
def one_writer(directory):
    # The OS releases the lock if the process exits, including after an interruption.
    with (directory/"active.lock").open("a+b") as f:
        if f.tell()==0:
            f.write(b"0"); f.flush()
        f.seek(0)
        try:
            if os.name=="nt":
                import msvcrt
                msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(f,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("This full run already has an active writer.") from exc
        yield

def passed_pilot(root, hashes, gpu):
    runner_sha = pilot.sha(Path(pilot.__file__))
    for folder in sorted((root/"runs").glob("sevc_gpu_pilot_*"), reverse=True):
        paths = [folder/n for n in ("config.json","parity.json","pilot_result.json")]
        if not all(p.is_file() for p in paths):
            continue
        c,a,r = map(readj,paths)
        if (r.get("status")==a.get("status")=="PASS" and r.get("optimizer_updates")==8
            and r.get("trainable_parameters")==76977 and r.get("test_opened") is False
            and r.get("checkpoint_saved") is False and r.get("precision")=="FP32"
            and r.get("gpu")==gpu and c.get("runner_sha256")==runner_sha
            and c.get("checksum_list_sha256")==pilot.CHECKSUM_LIST_SHA
            and c.get("dev_file_sha256")==hashes and c.get("torch")==str(torch.__version__)
            and c.get("cuda_build")==torch.version.cuda
            and c.get("cudnn")==torch.backends.cudnn.version()):
            return dict(run=folder.name, pilot_source_sha256=runner_sha,
                        evidence_sha256={p.name:pilot.sha(p) for p in paths})
    raise ValueError("No passing pilot matches the local model source, GPU, packages and dev hashes.")

def make_batches(path, info, V, bs):
    """Sort by true length, then cache right-padded CPU batches. Only IDs enter model."""
    rows=[]; positives=0
    with gzip.open(path,"rb") as f:
        for i,line in enumerate(f,1):
            r=json.loads(line)
            check(set(r)=={"ids","target"} and type(r["target"]) is int and r["target"] in (0,1),
                  f"Invalid row schema/label: {path.name}:{i}")
            ids=r["ids"]
            check(isinstance(ids,list) and 1<=len(ids)<=pilot.LIMIT and
                  all(type(t) is int and 1<=t<V for t in ids), f"Invalid tokens: {path.name}:{i}")
            rows.append((torch.tensor(ids,dtype=torch.long),r["target"]))
            positives+=r["target"]
    check((len(rows)-positives,positives,len(rows))==(info["label_0"],info["label_1"],info["rows"]),
          f"Class counts disagree with frozen {path.name}.")
    rows.sort(key=lambda r:len(r[0]))  # stable; equal-length rows retain manifest order
    batches=[]
    for i in range(0,len(rows),bs):
        chunk=rows[i:i+bs]
        ids,labels=zip(*chunk)
        batches.append((pad_sequence(ids,batch_first=True,padding_value=0),
                        torch.tensor([len(a) for a in ids],dtype=torch.long),
                        torch.tensor(labels,dtype=torch.float32)))
    return batches

def f1_exact(metrics):
    tn,fp=metrics["confusion_matrix"][0]; fn,tp=metrics["confusion_matrix"][1]
    return Fraction(2*tp,max(1,2*tp+fp+fn))

def select_threshold(probabilities, y):
    results=[]
    for th in GRID:
        positive=probabilities>=th
        tp=int((positive & y).sum()); fp=int((positive & ~y).sum())
        fn=int((~positive & y).sum()); tn=int((~positive & ~y).sum())
        m={"threshold":th,"accuracy":(tp+tn)/len(y),
           "precision":tp/max(1,tp+fp),"recall":tp/max(1,tp+fn),
           "confusion_matrix":[[tn,fp],[fn,tp]]}
        m["f1"]=float(f1_exact(m))
        results.append(m)
    # max keeps the first tie: ascending grid => lower threshold.
    return max(results,key=f1_exact),results

@torch.inference_mode()
def validate(model,batches,criterion,device):
    model.eval()  # dropout off, no optimizer operation
    probs=[]; truth=[]; n=0; total=0.
    for x,l,y in batches:
        z=model(x.to(device),l)
        yy=y.to(device)
        check(z.shape==yy.shape and torch.isfinite(z).all().item(),"Invalid validation logits.")
        loss=criterion(z,yy).item()
        check(math.isfinite(loss),"Nonfinite validation loss.")
        n+=len(y); total+=loss*len(y)
        probs.append(z.sigmoid().cpu().double()); truth.append(y.bool())
    selected,grid=select_threshold(torch.cat(probs),torch.cat(truth))
    return dict(rows=n,weighted_bce=total/n,**selected),grid

def train_epoch(model,batches,criterion,opt,device,rng,epoch):
    model.train()  # cuDNN training forward + dropout 0.30
    indices=list(range(len(batches))); rng.shuffle(indices)
    n=0; loss_sum=0.
    for step,j in enumerate(indices,1):
        x,l,y=batches[j]; y=y.to(device)
        opt.zero_grad(set_to_none=True)
        z=model(x.to(device),l)
        check(z.shape==y.shape and z.dtype==torch.float32,"Bad training logit shape or precision.")
        loss=criterion(z,y)
        value=loss.item()
        check(math.isfinite(value),f"Nonfinite loss at epoch {epoch} update {step}.")
        loss.backward()
        nn.utils.clip_grad_norm_(model.parameters(),CLIP,error_if_nonfinite=True)
        opt.step()
        n+=len(y); loss_sum+=value*len(y)
        if step%250==0:
            print(f"  epoch {epoch:02} | update {step:,}/{len(indices):,} | running weighted BCE {loss_sum/n:.5f}",flush=True)
    check(all(torch.isfinite(p).all().item() for p in model.parameters()),"Nonfinite parameters.")
    return loss_sum/n, n

def best_of(history):
    return max(history,key=lambda r:f1_exact(r["validation"]))  # earliest epoch on exact F1 tie

def run(project,out,resume):
    check(not (out/"completed.json").exists(),"Run is already complete and frozen.")
    check(torch.cuda.is_available(),"No CUDA GPU; full run will not fall back to CPU.")
    torch.set_num_threads(2); torch.backends.cuda.matmul.allow_tf32=False
    torch.backends.cudnn.allow_tf32=False; torch.backends.cudnn.benchmark=False
    torch.backends.cudnn.deterministic=True; torch.use_deterministic_algorithms(True)
    check((pilot.SEED,pilot.BATCH,pilot.EMB,pilot.HID,pilot.LIMIT,pilot.LR,pilot.CLIP)==(7,64,48,64,200,LR,CLIP),
          "Wrong version of the pilot module.")
    device=torch.device("cuda:0")
    dev,tr,va,V,weight,hashes=pilot.read_dev(project)
    gpu=torch.cuda.get_device_properties(device)
    evidence=passed_pilot(project,hashes,gpu.name)
    config=dict(run_name=RUN_NAME,seed=SEED,train=tr,validation_data=va,validation="every epoch",
        initialization="fresh from seed; no pilot weights",input="encoded normalized slice only",
        input_length="first 200 tokens; dynamic right pad; CPU true lengths for packing",
        vocab_size=V,pad_id=0,unk_id=1,embedding=48,hidden_per_direction=64,bidirectional=True,
        gru_layers=1,pooling="masked max",dropout=.30,head="linear 128 -> 1 logit",
        trainable_parameters=76977,loss="BCEWithLogitsLoss(mean)",positive_weight=weight,
        optimizer="Adam",learning_rate=LR,lr_schedule="constant",weight_decay=0,adam_betas=[.9,.999],
        adam_eps=1e-8,gradient_clip_norm=CLIP,epochs_max=MAX_EPOCHS,early_stopping_patience=PATIENCE,
        train_batch_size=BATCH,validation_batch_size=EVAL_BATCH,shuffle="length-sort; shuffle train batch order each epoch",
        validation_thresholds=GRID,prediction="sigmoid(logit) >= threshold",
        selection="highest validation label-1 F1; lower threshold ties within epoch; earlier epoch ties across epochs",
        precision="FP32",amp=False,tf32=False,deterministic_algorithms=True,cublas_workspace_config=":4096:8",
        gpu=gpu.name,gpu_memory_gib=gpu.total_memory/2**30,python=sys.version,platform=platform.platform(),
        torch=str(torch.__version__),cuda_build=torch.version.cuda,cudnn=torch.backends.cudnn.version(),
        pilot=evidence,preparation_checksum_list_sha256=pilot.CHECKSUM_LIST_SHA,dev_sha256=hashes,
        runner_sha256=pilot.sha(Path(__file__)),test_opened=False)
    cfg_path=out/"config.json"
    if resume:
        check(cfg_path.exists() and readj(cfg_path)==config,"Resume configuration, source, or inputs changed.")
    else:
        shutil.copyfile(__file__,out/"train_sevc_bigru.py")
        shutil.copyfile(pilot.__file__,out/"sevc_gpu_pilot.py")
        shutil.copyfile(dev/"vocab.json",out/"vocab.json")
        packages=sorted(f"{d.metadata.get('Name','?')}=={d.version}" for d in importlib.metadata.distributions())
        (out/"packages.txt").write_text("\n".join(packages)+"\n",encoding="utf-8")
        atomic_json(cfg_path,config)
    check(pilot.sha(out/"vocab.json")==hashes["vocab.json"],"Run vocabulary hash mismatch.")
    cfg_sha=pilot.sha(cfg_path)
    vocab=readj(out/"vocab.json")["token_to_id"]
    itos=["<PAD>","<UNK>"]+[k for k,v in sorted(vocab.items(),key=lambda p:p[1])]
    trb=make_batches(dev/"train.jsonl.gz",tr,V,BATCH)
    vab=make_batches(dev/"validation.jsonl.gz",va,V,EVAL_BATCH)
    print(f"Verified pilot and dev files | Train {tr['rows']:,}, Validation {va['rows']:,}, vocab {V}, pos_weight {weight:.9f}",flush=True)
    pilot.seed_all()
    model=pilot.DeviceBiGRU(V).to(device)
    check(sum(p.numel() for p in model.parameters())==76977 and all(p.dtype==torch.float32 for p in model.parameters()),
          "Unexpected parameter count or dtype.")
    opt=torch.optim.Adam(model.parameters(),lr=LR)
    criterion=nn.BCEWithLogitsLoss(pos_weight=torch.tensor([weight],device=device,dtype=torch.float32))
    rng=random.Random(SEED)
    history=[]; folders=sorted(out.glob("epoch_[0-9][0-9]"))
    for ep,folder in enumerate(folders,1):
        rec=readj(folder/"metrics.json")
        check(folder.name==f"epoch_{ep:02}" and rec["epoch"]==ep and rec["config_sha256"]==cfg_sha
              and pilot.sha(folder/"state.pt")==rec["state_sha256"],"Damaged or nonconsecutive epoch checkpoint.")
        history.append(rec)
    if history:
        check(resume,"Unexpected existing epoch checkpoints.")
        last=torch.load(folders[-1]/"state.pt",weights_only=True,map_location="cpu")
        model.load_state_dict(last["sd"]); opt.load_state_dict(last["optimizer"])
        torch.set_rng_state(last["cpu_rng"]); torch.cuda.set_rng_state(last["cuda_rng"],device)
        rng.setstate(last["shuffle_rng"])
        print(f"Continuing after committed epoch {len(history)}.",flush=True)

    # Commit each epoch as one directory. An interruption before rename leaves
    # the prior epoch usable; temporary directories are never treated as epochs.
    while len(history)<MAX_EPOCHS and (not history or len(history)-best_of(history)["epoch"]<PATIENCE):
        ep=len(history)+1
        print(f"Epoch {ep}/{MAX_EPOCHS} | {len(trb):,} updates | {gpu.name}",flush=True)
        torch.cuda.synchronize(device); torch.cuda.reset_peak_memory_stats(device)
        start=time.perf_counter()
        train_loss,seen=train_epoch(model,trb,criterion,opt,device,rng,ep)
        torch.cuda.synchronize(device); t_train=time.perf_counter()-start
        val,grid=validate(model,vab,criterion,device)
        torch.cuda.synchronize(device); duration=time.perf_counter()-start
        check(seen==tr["rows"] and val["rows"]==va["rows"],"Incomplete epoch.")
        is_best=not history or f1_exact(val)>f1_exact(best_of(history)["validation"])
        row=dict(epoch=ep,config_sha256=cfg_sha,optimizer_updates=len(trb),training_rows=seen,
                 train_weighted_bce=train_loss,validation=val,new_best=is_best,
                 training_seconds=t_train,validation_seconds=duration-t_train,compute_seconds=duration,
                 training_examples_per_second=seen/t_train,
                 peak_allocated_gib=torch.cuda.max_memory_allocated(device)/2**30,
                 peak_reserved_gib=torch.cuda.max_memory_reserved(device)/2**30)
        tmp=Path(tempfile.mkdtemp(prefix=".pending_epoch_",dir=out))
        try:
            torch.save(dict(sd=model.state_dict(),optimizer=opt.state_dict(),cpu_rng=torch.get_rng_state(),
                            cuda_rng=torch.cuda.get_rng_state(device),shuffle_rng=rng.getstate()),tmp/"state.pt")
            row["state_sha256"]=pilot.sha(tmp/"state.pt")
            atomic_json(tmp/"metrics.json",row); atomic_json(tmp/"threshold_scan.json",grid)
            tmp.rename(out/f"epoch_{ep:02}")
        except BaseException:
            if tmp.is_dir(): shutil.rmtree(tmp)
            raise
        history.append(row)
        atomic_json(out/"history.json",history)
        print(f"Epoch {ep:02} | train BCE {train_loss:.5f} | val BCE {val['weighted_bce']:.5f} | "
              f"acc {val['accuracy']:.4f} P {val['precision']:.4f} R {val['recall']:.4f} "
              f"F1 {val['f1']:.4f} threshold {val['threshold']:.3f} "
              f"CM {val['confusion_matrix']} | {duration:.1f}s"+(" | BEST" if is_best else ""),flush=True)

    # Publish best weights with the threshold from that very same epoch.
    best=best_of(history); ep=best["epoch"]; val=best["validation"]
    chosen=out/f"epoch_{ep:02}"/"state.pt"
    check(pilot.sha(chosen)==best["state_sha256"],"Selected epoch hash mismatch.")
    sd=torch.load(chosen,map_location="cpu",weights_only=True)["sd"]
    tmp=out/"best.pending"; bestpath=out/"best.pt"
    torch.save(dict(sd=sd,itos=itos,th=val["threshold"],epoch=ep,config_sha256=cfg_sha,
                    vocab_sha256=hashes["vocab.json"],preparation_sha256=pilot.CHECKSUM_LIST_SHA),tmp)
    os.replace(tmp,bestpath)
    saved=dict(epoch=ep,threshold=val["threshold"],validation=val,checkpoint="best.pt",
               checkpoint_sha256=pilot.sha(bestpath),source_epoch_state_sha256=best["state_sha256"],config_sha256=cfg_sha)
    atomic_json(out/"history.json",history); atomic_json(out/"best.json",saved)
    complete=dict(status="COMPLETED",finished_utc=utc(),epochs=len(history),
                  stop_reason="patience_3" if len(history)-ep>=PATIENCE else "12_epoch_limit",
                  total_epoch_compute_seconds=sum(row["compute_seconds"] for row in history),
                  best_epoch=ep,threshold=val["threshold"],validation_f1=val["f1"],
                  best_checkpoint_sha256=saved["checkpoint_sha256"],config_sha256=cfg_sha,
                  history_sha256=pilot.sha(out/"history.json"),test_evaluated=False)
    atomic_json(out/"completed.json",complete)
    print("FULL TRAINING COMPLETE",json.dumps(complete,indent=2),sep="\n",flush=True)
    print("Keep Test sealed. Review history and best.json before any final evaluation.",flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project",type=Path,required=True)
    parser.add_argument("--resume",action="store_true",help="Only after interruption of this same run.")
    args=parser.parse_args(); root=args.project.resolve()
    check((root/"stage6_prepared_v1"/"dev").is_dir(),"Missing prepared dev directory.")
    out=root/"runs"/RUN_NAME
    if args.resume:
        check(out.is_dir(),"No existing run to resume.")
    else:
        out.mkdir(parents=True,exist_ok=False)
    with one_writer(out):
        run(root,out,args.resume)
