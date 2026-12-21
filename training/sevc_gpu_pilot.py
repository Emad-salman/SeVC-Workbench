"""SeVC slice BiGRU: local FP32 parity + 8-update pilot only (PyTorch 2.6).
Usage: python sevc_gpu_pilot.py --project PATH_TO_SeVC_BiGRU
No test reader, upstream training imports, pretrained tensors or final-training mode.
"""
import argparse
import gzip
import hashlib
import json
import math
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Must be set before importing torch or initializing CUDA.
os.environ["CUBLAS_WORKSPACE_CONFIG"] = ":4096:8"

import torch
from torch import nn
from torch.nn.utils.rnn import pack_padded_sequence, pad_sequence

SEED, EMB, HID, LIMIT = 7, 48, 64, 200
N_TRAIN, N_VAL, BATCH = 512, 256, 64
LR, CLIP = .002, 5.
CHECKSUM_LIST_SHA = "708fbd773cee99f33a1f979ff3fa5e48be11cdfca4d8f50d2b75109f386665ea"
KIT_SOURCE_SHA = "7ea23ef884cf0b69fb0337dfdd6d70ded8bcbd8cdf1b82d1f9eb49e50017e63e"

# Verbatim model class from training_kit/02_train.py. Never import that script:
# it also builds its own split, trains a model and evaluates its test set.
class M(nn.Module):
    def __init__(s, V):
        super().__init__(); s.e = nn.Embedding(V, EMB, padding_idx=0)
        s.g = nn.GRU(EMB, HID, batch_first=True, bidirectional=True); s.dr = nn.Dropout(0.3); s.o = nn.Linear(2 * HID, 1)
    def forward(s, x, l):
        h, _ = s.g(pack_padded_sequence(s.e(x), l.cpu(), batch_first=True, enforce_sorted=False))
        h, _ = nn.utils.rnn.pad_packed_sequence(h, batch_first=True)
        mask = (torch.arange(h.size(1))[None, :] < l[:, None]).unsqueeze(-1)
        h = h.masked_fill(~mask, -1e9).max(1).values          # max pooling over the sequence
        return s.o(s.dr(h)).squeeze(-1)


class DeviceBiGRU(M):
    """Same parameters, packing, max, dropout and head. Mask follows hidden states."""
    def forward(self, x, lengths):
        packed = pack_padded_sequence(self.e(x), lengths.cpu(), batch_first=True,
                                      enforce_sorted=False)
        packed_states, _ = self.g(packed)
        states, _ = nn.utils.rnn.pad_packed_sequence(packed_states, batch_first=True)
        positions = torch.arange(states.size(1), device=states.device)
        valid = positions[None, :] < lengths.to(states.device)[:, None]
        pooled = states.masked_fill(~valid.unsqueeze(-1), -1e9).max(1).values
        return self.o(self.dr(pooled)).squeeze(-1)


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def dump(path, obj):
    with path.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, allow_nan=False)
        f.write("\n")


def read_dev(project):
    """Check the public checksum LIST, then hash ONLY the four allowed dev files."""
    prep = project / "stage6_prepared_v1"
    listing = prep / "SHA256SUMS.txt"
    observed = sha(listing)
    require(observed == CHECKSUM_LIST_SHA, f"Different preparation seal: {observed}. Stop; do not edit the pin.")
    sums = dict(line.split("  ", 1)[::-1] for line in listing.read_text(encoding="utf-8").splitlines())
    dev = prep / "dev"
    hashes = {}
    for name in ("metadata.json", "vocab.json", "train.jsonl.gz", "validation.jsonl.gz"):
        hashes[name] = sha(dev / name)
        require(hashes[name] == sums["dev/" + name], f"Dev hash mismatch: {name}")
    meta = json.loads((dev/"metadata.json").read_text(encoding="utf-8-sig"))
    vocab = json.loads((dev/"vocab.json").read_text(encoding="utf-8-sig"))
    V = meta["vocabulary_size"]
    require((meta["seed"], meta["max_tokens"], meta["pad_id"], meta["unk_id"], V) ==
            (SEED, LIMIT, 0, 1, 689), "Prepared input configuration changed.")
    require((vocab["pad_id"], vocab["unk_id"], vocab["min_frequency"], vocab["size_with_reserved"]) ==
            (0, 1, 3, V) and sorted(vocab["token_to_id"].values()) == list(range(2, V)), "Invalid vocabulary.")
    tr, va = meta["train"], meta["validation_data"]
    counts = lambda v: (v["rows"], v["label_0"], v["label_1"])
    require(counts(tr)==(100614,80964,19650) and counts(va)==(12577,10121,2456), "Unexpected split counts.")
    weight = math.sqrt(tr["label_0"]/tr["label_1"])
    require(math.isclose(weight, meta["pos_weight_sqrt_n0_over_n1"], rel_tol=1e-12), "Weight mismatch.")
    return dev, tr, va, V, weight, hashes


def sample_rows(path, total, n, seed, V):
    # Uniform without replacement; indices are fixed BEFORE reading labels.
    index = sorted(random.Random(seed).sample(range(total), n))
    selected, rows = set(index), []
    with gzip.open(path, "rb") as f:
        for i, line in enumerate(f):
            if i in selected:
                r = json.loads(line)
                require(set(r)=={"ids","target"} and type(r["target"]) is int and r["target"] in (0,1)
                        and isinstance(r["ids"],list) and 1<=len(r["ids"])<=LIMIT
                        and all(type(t) is int and 1<=t<V for t in r["ids"]), f"Invalid row {i+1} in {path.name}")
                rows.append((r["ids"],r["target"]))
            if i == index[-1]:
                break
    require(len(rows)==n, "Missing sampled rows.")
    return rows, [i+1 for i in index]


def batch(rows, device):
    ids = [torch.tensor(r[0], dtype=torch.long) for r in rows]
    lengths = torch.tensor([len(x) for x in ids], dtype=torch.long)  # CPU for packing
    return (pad_sequence(ids,batch_first=True,padding_value=0).to(device),
            lengths, torch.tensor([r[1] for r in rows], dtype=torch.float32, device=device))


def seed_all():
    random.seed(SEED)
    torch.manual_seed(SEED)
    torch.cuda.manual_seed_all(SEED)


def gate(tr_rows, V, weight, device):
    # All comparisons share one initial state. Dropout off for numerical parity.
    reference = M(V).eval()
    model = DeviceBiGRU(V).to(device).eval()
    model.load_state_dict(reference.state_dict(), strict=True)
    # Includes unsorted lengths, singleton token, UNK, full 200, and actual train inputs.
    probe = [([1],0), ([2+(i%(V-2)) for i in range(LIMIT)],1),
             ([5,5,8,3,5],0), ([7,9],1)] + tr_rows[:4]
    x,l,y = batch(probe,"cpu")
    tol = {"rtol":1e-4,"atol":2e-5}
    gtol = {"rtol":1e-3,"atol":3e-5}
    err = {}
    def compare(name, a, b, t=tol):
        a,b = a.detach().cpu(),b.detach().cpu()
        require(a.shape==b.shape and torch.isfinite(a).all() and torch.isfinite(b).all(),name+" shape or nonfinite")
        torch.testing.assert_close(a,b,**t,msg=lambda detail:name+": "+detail)
        err[name] = float((a-b).abs().max())

    def eval_with_pool(m, x, l):
        pooled = []
        def tap(mod, args):
            pooled.append(args[0].detach().cpu())
        hook = m.dr.register_forward_pre_hook(tap)
        try:
            logits = m(x,l)
        finally:
            hook.remove()
        require(len(pooled)==1 and pooled[0].shape==(len(l),2*HID),"Unexpected pool shape.")
        return logits.detach().cpu(), pooled[0]

    with torch.inference_mode():
        ref_z, ref_pool = eval_with_pool(reference,x,l)
        z,pool = eval_with_pool(model,x.to(device),l)
        require(z.shape==(len(probe),),"Expected one logit per slice.")
        compare("cpu_gpu_logits",z,ref_z)
        compare("cpu_gpu_pooled_features",pool,ref_pool)

        # Independent oracle: feed each unpadded slice through dense CPU GRU;
        # every state in this call is real, so no masking code is shared.
        single_pool = torch.cat([reference.g(reference.e(x[i:i+1,:n]))[0].amax(dim=1)
                                 for i,n in enumerate(l.tolist())])
        compare("pool_vs_unpadded_cpu_oracle",pool,single_pool)
        # A real failure mode is zero-valued padded states winning the max.
        require((single_pool[0] < -tol["atol"]).any().item(), "Short-slice fixture did not exercise a negative maximum.")
        alone = [eval_with_pool(model,x[i:i+1,:n].to(device),l[i:i+1]) for i,n in enumerate(l.tolist())]
        compare("gpu_alone_vs_batch_logits",torch.cat([o[0] for o in alone]),z)
        compare("gpu_alone_vs_batch_pool",torch.cat([o[1] for o in alone]),pool)

    # Verify the loss and backward path without dropout noise or an optimizer step.
    # cuDNN saves the buffers needed by backward during a training-mode forward.
    # Switch only the GRUs before the new forwards below; the separate dropout
    # layers stay in eval mode on both devices. These models are local to gate().
    reference.g.train()
    model.g.train()
    tiny=[([3,4],0),([6,7,9,11,12],1),([2],1),([8,5,4],0)]
    x,l,y = batch(tiny,"cpu")
    wc=torch.tensor([weight],dtype=torch.float32)
    lc = nn.functional.binary_cross_entropy_with_logits(reference(x,l),y,pos_weight=wc)
    lg = nn.functional.binary_cross_entropy_with_logits(model(x.to(device),l),y.to(device),pos_weight=wc.to(device))
    compare("weighted_bce",lc,lg)
    lc.backward(); lg.backward()
    grads={}
    for name,cparam in reference.named_parameters():
        gparam=model.get_parameter(name)
        compare("grad:"+name,cparam.grad,gparam.grad,gtol)
        grads[name]=err.pop("grad:"+name)
    require(torch.count_nonzero(reference.e.weight.grad[0]).item()==0 and
            torch.count_nonzero(model.e.weight.grad[0]).item()==0,"PAD gradient was not zero.")
    err["largest_gradient_difference"] = max(grads.values())
    return {"status":"PASS","max_absolute_errors":err,"forward_tolerance":tol,"gradient_tolerance":gtol,
            "gradient_errors":grads, "probe_lengths":[len(r[0]) for r in probe],
            "cpu_reference_kit_source_sha256":KIT_SOURCE_SHA}


def run(project, out):
    require(torch.cuda.is_available(),"CUDA is unavailable; pilot will not fall back to CPU.")
    device=torch.device("cuda:0")
    torch.set_num_threads(2)
    torch.backends.cuda.matmul.allow_tf32=False
    torch.backends.cudnn.allow_tf32=False
    torch.backends.cudnn.benchmark=False
    torch.backends.cudnn.deterministic=True
    torch.use_deterministic_algorithms(True)
    seed_all()
    dev,tr,va,V,weight,hashes=read_dev(project)
    print(f"Verified dev data | vocabulary {V} (PAD=0, UNK=1) | pos_weight={weight:.9f}",flush=True)
    train,ti=sample_rows(dev/"train.jsonl.gz",tr["rows"],N_TRAIN,SEED,V)
    val,vi=sample_rows(dev/"validation.jsonl.gz",va["rows"],N_VAL,SEED+1,V)
    dump(out/"pilot_indices.json",dict(train_1based=ti,validation_1based=vi))
    props=torch.cuda.get_device_properties(device)
    cfg=dict(seed=SEED,validation_sample_seed=SEED+1,training="pilot only, one pass on 512; no saved model",
             batch_size=BATCH,validation_batch_size=256,embedding=EMB,hidden_per_direction=HID,bidirectional=True,
             max_tokens=LIMIT,depth=1,pooling="masked max over packed real states",dropout=.30,output_logits=1,
             loss="BCEWithLogitsLoss(mean)",train_only_positive_weight=weight,optimizer="Adam",lr=LR,
             adam_betas=[.9,.999],adam_eps=1e-8,weight_decay=0,gradient_clip_norm=CLIP,
             train_sampling="uniform subset; length-sort then shuffle batches",precision="FP32",amp=False,tf32=False,
             device=props.name,device_memory_gib=props.total_memory/2**30,torch=str(torch.__version__),
             cuda_build=torch.version.cuda,cudnn=torch.backends.cudnn.version(),python=sys.version,
             deterministic_algorithms=True,checksum_list_sha256=CHECKSUM_LIST_SHA,dev_file_sha256=hashes,
             runner_sha256=sha(Path(__file__)),test_opened=False)
    dump(out/"config.json",cfg)
    parity=gate(train,V,weight,device)
    dump(out/"parity.json",parity)
    print("PARITY PASS:",json.dumps(parity["max_absolute_errors"]),flush=True)

    # Discard all parity tensors/gradients. Begin the pilot at a fresh reproducible initialization.
    seed_all()
    model=DeviceBiGRU(V).to(device)
    count=sum(p.numel() for p in model.parameters() if p.requires_grad)
    require(count==76977 and all(p.dtype==torch.float32 for p in model.parameters()),"Unexpected model count/dtype.")
    opt=torch.optim.Adam(model.parameters(),lr=LR)
    criterion=nn.BCEWithLogitsLoss(pos_weight=torch.tensor([weight],device=device,dtype=torch.float32))
    order=sorted(range(len(train)),key=lambda i:len(train[i][0]))
    chunks=[order[i:i+BATCH] for i in range(0,len(order),BATCH)]
    random.Random(SEED).shuffle(chunks)
    torch.cuda.empty_cache()
    torch.cuda.synchronize(device); torch.cuda.reset_peak_memory_stats(device)
    start=time.perf_counter(); seen=0; weighted_sum=0.; step_log=[]
    model.train()
    print(f"GPU pilot: {count:,} parameters | {len(chunks)} batches | {props.name}",flush=True)
    for step,ch in enumerate(chunks,1):
        x,l,y=batch([train[i] for i in ch],device)
        opt.zero_grad(set_to_none=True)
        logits=model(x,l)
        require(logits.shape==y.shape and logits.dtype==torch.float32,"Training logits shape/dtype.")
        loss=criterion(logits,y)
        require(torch.isfinite(loss).item(),"Nonfinite training loss.")
        loss.backward()
        norm=nn.utils.clip_grad_norm_(model.parameters(),CLIP,error_if_nonfinite=True)
        require(norm.item()>0,"Zero gradient norm.")
        prior=model.o.weight.detach().clone()
        opt.step()
        require(not torch.equal(prior,model.o.weight) and all(torch.isfinite(p).all().item() for p in model.parameters()),
                "Missing update or nonfinite model weights.")
        seen+=len(ch); value=loss.item(); weighted_sum+=value*len(ch)
        step_log.append(dict(step=step,loss=value,pre_clip_norm=norm.item()))
    torch.cuda.synchronize(device); elapsed=time.perf_counter()-start
    require(seen==512 and len(step_log)==8,"Incomplete pilot pass.")
    model.eval()
    with torch.inference_mode():
        x,l,y=batch(val,device); logits=model(x,l)
        require(logits.shape==y.shape and torch.isfinite(logits).all().item(),"Validation logits invalid.")
        val_loss=criterion(logits,y).item()
        require(math.isfinite(val_loss),"Nonfinite validation loss.")
    summary=dict(status="PASS",gpu=props.name,precision="FP32",trainable_parameters=count,
                 train_n=seen,train_positive=sum(r[1] for r in train),validation_n=len(val),
                 validation_positive=sum(r[1] for r in val),train_pos_weight=weight,optimizer_updates=len(step_log),
                 mean_train_weighted_bce=weighted_sum/seen,validation_weighted_bce=val_loss,training_seconds=elapsed,
                 training_examples_per_second=seen/elapsed,peak_allocated_gib=torch.cuda.max_memory_allocated(device)/2**30,
                 peak_reserved_gib=torch.cuda.max_memory_reserved(device)/2**30,
                 parity_max_abs=parity["max_absolute_errors"],threshold_selected=False,checkpoint_saved=False,test_opened=False)
    dump(out/"pilot_steps.json",step_log)
    dump(out/"pilot_result.json",summary)
    return summary


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project",type=Path,required=True)
    root=parser.parse_args().project.resolve()
    require((root/"stage6_prepared_v1"/"dev").is_dir(),"Missing prepared dev directory.")
    stamp=datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%fZ")
    out=root/"runs"/f"sevc_gpu_pilot_{stamp}"
    out.mkdir(parents=True,exist_ok=False)
    try:
        result=run(root,out)
    except Exception as exc:
        dump(out/"failure.json",dict(status="FAIL",error_type=type(exc).__name__,message=str(exc)))
        raise
    print("PILOT PASS",flush=True)
    print(json.dumps(result,indent=2))
    print("Saved:",out)
