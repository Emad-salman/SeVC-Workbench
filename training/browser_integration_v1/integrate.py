"""Build a separate HTML copy and check inference against PyTorch on non-Test fixtures.
Run from the extracted kit directory directly under SeVC_BiGRU. No dataset readers.
"""
import hashlib
import importlib.util
import io
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import torch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RUN = ROOT/'runs'/'sevc_bigru_full_seed7'
FINAL = ROOT/'runs'/'sevc_bigru_final_test'
EXP = ROOT/'exports'/'sevc_bigru_epoch10_v1'
DEST = ROOT/'demo'/'sevc_bigru_epoch10_v1'
ORIGINAL = 'b4d29ee3777fdc9804ec0d36efb42b272d6e11ba2c1b4f1775eeb950ad21b208'
WEIGHTS = '8126fd7e86c593c3122aff46b7d73a2a723c753db10ff7614c130a03f665fc9a'
API = '4a09357e0653227aa9bfc2614570f5a4ee0f16e5114ee7ab11fb0f5a94501521'
NORM = 'c8170c59dcc7e9294be5c824ea58719e171c3c25c135d3465663a4ae121e7242'
TEMPLATE = '79a6cfa5f4dd3351b231cce8e9384edb5444bbb16ae20b59c15173e244962903'
JS_HASH = '0cf3d4231b8ab48ff0ca1f53928a786f16d84d50994a98b29a393a7df212ac95'
CATS = ('API function call','Array usage','Pointer usage','Arithmetic expression')
TOL = 1e-5  # fixed absolute tolerance on sigmoid score; verdicts and IDs must match exactly


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p, *hashes):
    b = p.read_bytes()
    if hashes:
        h = sha(b)
        need(all(h == expected for expected in hashes), f'SHA-256 mismatch: {p}')
    return b


def record(p, *hashes):
    return json.loads(read(p, *hashes))


def inline(obj):
    return json.dumps(obj,ensure_ascii=True,allow_nan=False,separators=(',',':')).replace('<',r'\u003c')


def module(name, path, h):
    spec = importlib.util.spec_from_file_location(name,path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    exec(compile(read(path,h),str(path),'exec'), mod.__dict__)
    return mod


def inputs():
    done = record(FINAL/'completed.json')
    exp = record(EXP/'export_manifest.json')
    need(done['status']=='FINAL_TEST_COMPLETE' and done['test_evaluated'] is True
         and exp['status']=='EXPORT_PASS' and exp['tensor_round_trip']=='byte-identical','Completion records differ')
    final = record(FINAL/'final_metrics.json',done['final_metrics_sha256'],exp['final_metrics_sha256'])
    seal = final['frozen_configuration']
    need(final['status']=='FINAL_TEST_COMPLETE' and seal['checkpoint']==exp['checkpoint']=='runs/sevc_bigru_full_seed7/best.pt',
         'Unexpected checkpoint')
    metrics = final['overall']
    need(metrics['rows']==12577 and metrics['confusion_matrix']==[[9781,340],[308,2148]],'Wrong Test report')
    cats = final['by_representative_category']
    need(set(cats)==set(CATS) and all(sum(cats[c]['confusion_matrix'][i][j] for c in CATS)==metrics['confusion_matrix'][i][j]
         for i in range(2) for j in range(2)), 'Category totals differ from overall metrics')
    w = record(EXP/'model_weights.json',WEIGHTS,exp['model_file_sha256'])
    cfg = record(RUN/'config.json',seal['config_sha256'],exp['config_sha256'])
    pre = record(ROOT/'runs'/'sevc_pretest_freeze.json',seal['pretest_freeze_sha256'])
    tr = record(RUN/'completed.json')
    ck = torch.load(io.BytesIO(read(RUN/'best.pt',seal['checkpoint_sha256'],exp['checkpoint_sha256'],
                                    tr['best_checkpoint_sha256'])),map_location='cpu',weights_only=True)
    need(ck['th']==w['th']==exp['threshold']==pre['threshold']==seal['threshold']==0.65
         and ck['epoch']==exp['epoch']==pre['epoch']==seal['epoch']==10, 'Frozen selection mismatch')
    need(ck['itos']==w['itos'] and len(w['itos'])==len(set(w['itos']))==689 and w['itos'][:2]==['<PAD>','<UNK>']
         and (w['emb'],w['hid'],w['maxlen'])==(48,64,200), 'Browser metadata mismatch')
    need(cfg['torch']==str(torch.__version__) and ck['config_sha256']==seal['config_sha256']
         and ck['vocab_sha256']==seal['vocab_sha256'], 'Runtime/checkpoint metadata mismatch')
    # The public preparation report contains counts only. Never follow any path to a data split.
    prep = ROOT/'stage6_prepared_v1'
    listing = read(prep/'SHA256SUMS.txt',seal['preparation_list_sha256']).decode('utf-8')
    hashes = {name:h for h,name in (line.split('  ',1) for line in listing.splitlines())}
    pr = record(prep/'report.json',hashes['report.json'])
    counts = dict(raw=pr['raw_member_rows'],dedup=pr['after_exact_dedup'],retained=pr['final_retained'],
                  train=cfg['train']['rows'],val=cfg['validation_data']['rows'],test=metrics['rows'])
    need(counts==dict(raw=420627,dedup=163326,retained=125768,train=100614,val=12577,test=12577),
         'Prepared counts differ')
    need(tr['status']=='COMPLETED' and tr['epochs']==12 and pre['status']=='PRETEST_PASS', 'Wrong training record')
    # Copy the official overall and exclusive-category metrics from the final report; no new scoring.
    info=dict(overall=metrics,categories={c:cats[c] for c in CATS},counts=counts,
              epoch=ck['epoch'],epochs=tr['epochs'],threshold=ck['th'],validation_f1=pre['validation_metrics']['f1'])
    return w, info, ck, seal, done['final_metrics_sha256']


def fixtures():
    def case(name,*lines):
        return dict(name=name,lines=list(lines))
    # Artificial source written for this check only. An integer repeated 200 times
    # exercises the exact limit independent of earlier C tokenization conventions.
    prefix=' '.join(['1','+']*100)
    return dict(slices=[
        case('single','return;'),
        case('rename_a','int prior_bad = 80;','return prior_bad;'),
        case('rename_b','int item = 80;','return item;'),
        case('guarded_array','int a[2] = {0,1};','if (i < 2) return a[i];'),
        case('pointer','const int *p = &value;','if (p != NULL) return *p;'),
        case('api_and_call','char a[8];','memset(a, 0, sizeof(a));','return mylength(a);'),
        case('wildcard','CreateFileFixtureName();'),
        case('string_and_comment','const char *label = "sample // string"; // ignored','int z = 250;'),
        case('prototype_names','int __proto__ = 1;','return __proto__ + constructor;'),
        case('unknown_numeric','return 9384716250391746205;'),
        case('exactly_200',prefix),
        case('over_200',prefix,'return 987654321;'),
        case('empty','; { } // empty')
    ],program=['int read_first(const int *data, unsigned count) {','    int local[2] = {0,0};',
               # memcpy is an FC candidate in this demo. Copy one initialized int into local[0].
               '    int zero = 0;', '    memcpy(local, &zero, sizeof(zero));',
               '    if (count > 0 && data != NULL) {',
               '        local[0] = *data;','    }','    return local[0] + 1;','}'])


def parity(page, temp, ck, seal, node):
    # Use the verified training normalizer verbatim, with its verified API file beside it.
    (temp/'norm.py').write_bytes(read(HERE/'norm.py',NORM))
    apib = read(ROOT/'stage4_normalization'/'api_list.json',API)
    (temp/'api_list.json').write_bytes(apib)
    norm = module('pinned_sevc_norm',temp/'norm.py',NORM)
    pilot = module('frozen_sevc_pilot',RUN/'sevc_gpu_pilot.py',seal['archived_model_source_sha256'])
    torch.set_num_threads(1)
    model=pilot.DeviceBiGRU(len(ck['itos'])).cpu().float()
    model.load_state_dict(ck['sd'],strict=True)
    model.requires_grad_(False).eval()
    need(sum(p.numel() for p in model.parameters())==76977,'Model parameter count mismatch')
    fx=fixtures()
    driver=HERE/'parity_driver.cjs'
    read(driver,JS_HASH)
    # Actual page source is read from disk; fixture source is JSON data, never executable C.
    env={k:v for k,v in os.environ.items() if k.upper()!='NODE_OPTIONS'}
    proc=subprocess.run([node,str(driver),str(page)],input=inline(fx).encode(),capture_output=True,
                        timeout=180,env=env,check=False)
    need(proc.returncode==0,'JS runner failed:\n'+proc.stderr.decode('utf-8','replace')[-4000:])
    js=json.loads(proc.stdout)
    need(set(js['api_list'])==set(norm.API) and len(js['api_list'])==len(norm.API)==811,'API list mismatch')
    need(js['threshold']==ck['th'] and js['boundary']==[False,True,True], 'Decision-boundary mismatch')
    need(len(js['cases'])==len(fx['slices']) and all((j['name'],j['lines'])==(f['name'],f['lines'])
         for j,f in zip(js['cases'],fx['slices'],strict=True)), 'Fixture runner skipped or changed a case')
    required={'AU','PU','AE','FC'}
    counts={}
    for candidate in js['candidates']:
        cat=candidate['category']
        counts[cat]=counts.get(cat,0)+1
    observed=set(counts)
    print('Observed UI candidates: '+', '.join(f'{k}={n}' for k,n in sorted(counts.items())),flush=True)
    need(observed==required,
         f'UI candidate coverage mismatch: observed={counts}; missing={sorted(required-observed)}; '
         f'unexpected={sorted(observed-required)}')
    need(all(c['ids'] for c in js['candidates']), 'A UI candidate has no model input')
    stoi={t:i for i,t in enumerate(ck['itos'])}
    checked=[]
    with torch.inference_mode():
        for j in js['cases']+js['candidates']:
            name=j['name']
            tokens=norm.normalize(j['lines'])
            ids=[stoi.get(t,1) for t in tokens[:200]]
            need(tokens==j['tokens'] and ids==j['ids'],f'Normalization/IDs differ: {name}')
            if ids:
                x=torch.tensor([ids],dtype=torch.long)
                ref=float(model(x,torch.tensor([len(ids)],dtype=torch.long)).sigmoid().item())
            else:
                # Empty input was excluded during preparation; this is a UI policy check, not GRU inference.
                ref=0.0
            score=j['score']
            need(type(score) in (int,float) and math.isfinite(score) and 0<=score<=1 and math.isfinite(ref),
                 f'Invalid output: {name}')
            err=abs(ref-score)
            need(err<=TOL and type(j['flag']) is bool and j['flag']==(ref>=ck['th']),
                 f'Parity failed: {name}, Python={ref:.9g}, JS={score:.9g}, abs diff={err:.3g}')
            checked.append(dict(name=name,category=j.get('category'),tokens=len(tokens),visible_ids=len(ids),unk_count=ids.count(1),
                           python_score=ref,javascript_score=score,abs_diff=err,flag=j['flag']))
    cases={j['name']:j for j in js['cases']}
    a,b=cases['exactly_200'],cases['over_200']
    need(len(a['tokens'])==len(a['ids'])==200 and len(b['tokens'])>200
         and a['ids']==b['ids'] and a['score']==b['score'],'200-token prefix check failed')
    need(1 in cases['unknown_numeric']['ids'] and not cases['empty']['ids']
         and cases['empty']['score']==0 and cases['rename_a']['tokens']==cases['rename_b']['tokens'],
         'UNK, empty-input or renaming check failed')
    return checked,len(js['cases']),len(js['candidates']),counts


def main():
    if DEST.exists():
        raise FileExistsError(f'Existing demo will not be overwritten: {DEST}')
    node=shutil.which('node')
    need(node,'Node.js is not on PATH')
    w,info,ck,seal,metrics_hash=inputs()
    template=read(HERE/'demo.template.html',TEMPLATE).decode('utf-8')
    for k,obj in [('MODEL_DATA',w),('TRAIN_INFO',info)]:
        needle='@@'+k+'@@'
        need(template.count(needle)==1,'Template marker count: '+k)
        template=template.replace(needle,inline(obj))
    DEST.parent.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory(prefix='.sevc_web_',dir=DEST.parent) as td:
        tmp=Path(td); staged=tmp/'demo'; staged.mkdir()
        page=staged/'vuln-slicer-kfu.html'
        page.write_bytes(template.encode('utf-8'))
        print('Verified export, saved metrics and checkpoint. Checking staged HTML on non-Test fixtures ...',flush=True)
        rows,n,c,category_counts=parity(page,tmp,ck,seal,node)
        worst=max(r['abs_diff'] for r in rows)
        report=dict(status='INTEGRATION_PARITY_PASS',scope='Fixed fixtures in Node.js V8 running the HTML inline script; visual browser layout not tested.',
            utc=datetime.now(timezone.utc).isoformat(),epoch=info['epoch'],threshold=info['threshold'],
            pinned_original_html_sha256=ORIGINAL,template_sha256=TEMPLATE,export_sha256=WEIGHTS,
            integrated_html_sha256=sha(page.read_bytes()),checkpoint_sha256=seal['checkpoint_sha256'],
            official_metrics_sha256=metrics_hash,api_sha256=API,normalizer_sha256=NORM,node_driver_sha256=JS_HASH,
            integration_script_sha256=sha(Path(__file__).read_bytes()),pilot_source_sha256=seal['archived_model_source_sha256'],
            python=platform.python_version(),torch=str(torch.__version__),
            node=subprocess.check_output([node,'--version'],text=True).strip(),python_device='CPU/FP32',
            fixtures=n,ui_programs=1,ui_slices=c,ui_category_counts=category_counts,empty_policy='score 0, not flagged; GRU not called',
            score_abs_tolerance=TOL,max_abs_score_diff=worst,all_verdicts_match=True,
            full_normalized_tokens_and_visible_ids_match=True,threshold_probe_below_equal_above=[False,True,True],
            final_test_reopened=False,fixture_inputs=fixtures(),scores=rows)
        (staged/'parity_report.json').write_text(json.dumps(report,indent=2,allow_nan=False)+'\n',encoding='utf-8')
        staged.rename(DEST)
    print(f'INTEGRATION_PARITY_PASS | epoch 10 | threshold 0.650 | {n} fixtures | {c} UI slices')
    print(f'Max absolute score difference: {worst:.9g} | verdicts MATCH | Test not reopened')
    print('HTML SHA-256:',report['integrated_html_sha256'])
    print('HTML:',DEST/'vuln-slicer-kfu.html')
    print('Report:',DEST/'parity_report.json')

if __name__=='__main__':
    main()
