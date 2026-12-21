# Original SeVC BiGRU training

The Python scripts and training artifacts in this folder are byte-identical copies from the original `SeVC_BiGRU.zip` project. They were not rewritten for submission. `ORIGINAL-SHA256.json` records the copied files. This README and `replay_validation.py` are new submission aids.

## Files to inspect

| Original file | Purpose |
|---|---|
| `stage3_parse.py` | Parse released SySeVR slices and labels |
| `stage4_normalize_all.py` | Normalize source tokens using the reference normalization script |
| `stage5_*.py` | Audit duplicate, conflicting, related and model-visible input sequences |
| `prepare_sevc.py` | Freeze family-aware splits and fit train-only vocabulary |
| `sevc_gpu_pilot.py` | Exact BiGRU architecture, batching and GPU pilot checks |
| `train_sevc_bigru.py` | Full training with Adam, weighted BCE, 12-epoch maximum, validation-based selection |
| `verify_sevc_freeze.py` | Original exact-environment validation-only replay |
| `evaluate_sevc_final.py` | Original held-out evaluator (not to be rerun by default) |
| `export_sevc_browser.py` | Original weight export for JavaScript inference |
| `runs/sevc_bigru_full_seed7/best.pt` | Original frozen epoch-10 checkpoint |
| `runs/sevc_bigru_full_seed7/{config,best,history,completed}.json` | Recorded training settings, selection and all 12 epochs |
| `runs/sevc_bigru_final_test/final_metrics.json` | Already recorded held-out aggregate evaluation |
| `exports/sevc_bigru_epoch10_v1/model_weights.json` | Same frozen model export as in the app |

## Run a verification (no retraining)

From the repository root:

```powershell
py -3.12 training/replay_validation.py --check-only
```

This checks source and checkpoint hashes with Python alone. The application export is also checked. To replay actual PyTorch inference, install Python 3.12 and a compatible PyTorch build. The frozen training environment was Python 3.12.10, PyTorch 2.6.0+cu124, CUDA 12.4, cuDNN 9.1, Windows 11 and NVIDIA RTX 3060. The recorded full package list is `runs/sevc_bigru_full_seed7/packages.txt`.

Extract the separate `SeVC-Training-Dev-Data.zip` at the repository root so that the two gzip files are in `training/stage6_prepared_v1/dev/`. Alternatively, copy these byte-identical files from the original training project. The files are encoded token IDs and labels, not raw source. Retain them outside Git history; verify redistribution permissions before sharing with an instructor. The helper checks the data against the original config.

For validation on a CPU (no GPU or GitHub token required):

```powershell
py -3.12 training/replay_validation.py --device cpu
```

For a compatible CUDA environment:

```powershell
py -3.12 training/replay_validation.py --device cuda
```

The helper imports the archived original model and batching functions, loads `best.pt` with `weights_only=True`, and compares inference at the frozen 0.65 threshold against the original validation matrix `[[9880, 241], [335, 2121]]` (F1 88.04%, 12,577 slices). CPU/GPU and library changes may alter floating-point results. The helper prints actual metrics and distinguishes an exact reference match from differences. Exact reproduction on another environment is not asserted. It never accesses held-out payloads, retrains, retunes, or overwrites original records.

The original `verify_sevc_freeze.py` is also included. It requires the exact recorded GPU and PyTorch/CUDA/cuDNN environment and refuses to overwrite the saved freeze receipt. Use a fresh isolated copy containing the archived run and original validation inputs but not the old `runs/sevc_pretest_freeze.json` if reproducing that original gate.

## Retrain from the frozen prepared development data

Do not rerun training in the original completed run. Use a new directory containing the exact four development files and preparation checksum list under `stage6_prepared_v1/` and the two original runner scripts (`train_sevc_bigru.py`, `sevc_gpu_pilot.py`). Leave its `runs/` absent before the pilot. With a compatible NVIDIA CUDA environment, run from that new directory:

```powershell
py -3.12 sevc_gpu_pilot.py --project .
py -3.12 train_sevc_bigru.py --project .
```

The pilot verifies the environment, data and architecture. Full training starts from seed 7, requires a passing local pilot, and does not fall back to CPU. The original runner will reject a completed run or mismatched frozen input. It trains on 100,614 slices and selects an epoch and threshold using 12,577 validation slices. Do not expect identical checkpoint bytes on a different GPU or environment. Held-out Test data is intentionally excluded; the historical Test report is included for interpretation, not repeated evaluation.

## From raw data

The upstream release is SySeVR, repository `https://github.com/SySeVR/SySeVR.git`, commit `db9ceaf351185b281c45bfb95f221b5fe741f928`; see `stage3_source_manifest.csv` for precise filenames and hashes. The raw regeneration scripts are included as original source, but full raw regeneration also needs the pinned upstream ZIPs, reference `training_kit.zip`, original HTML normalization reference, and earlier audit intermediates/receipts. Those were not all present in the app archive and are not redistributed here. The prepared development data is the direct input required for the original pilot/training. The submission does not claim a clean raw-data-to-model rebuild without those separate inputs.

## Evaluation scope

The frozen held-out accuracy 94.85%, precision 86.33%, recall 87.46%, and F1 86.89% describe classification of pre-existing labeled slices, not whole-file or repository vulnerability detection. The app provides candidates for human review.
