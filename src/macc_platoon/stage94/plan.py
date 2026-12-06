"""Controlled 2x2 network-initialization and state-scheduling plans.

The signed position/role/state content comes from Stage93. Scheduling is an
explicit separate experimental variable; the cryptographic configuration and
mobility are identical across the four treatment arms.
"""
from __future__ import annotations
import csv, hashlib, json, math
from pathlib import Path
from macc_platoon.stage93.prepare import prepare as prepare_online
from macc_platoon.stage9.bundle import read_mobility, _sample, _find_start, VEHICLES
from macc_platoon.stage93.verify import validate_prepared

SCHEDULE_HEADER = ['round', 'vehicle', 'send_offset_ms']
MIN_LEAD_MS = 1800
MAX_LEAD_MS = 3500

def sha(path:Path)->str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def read_csv(path:Path):
    with path.open(newline='',encoding='utf8') as f:
        return list(csv.DictReader(f))

def pick_start(mobility:Path,lead_ms:int=2000,start_s:float|None=None)->float:
    if not MIN_LEAD_MS <= lead_ms <= MAX_LEAD_MS:
        raise ValueError('preflight lead must be within 1800--3500 ms')
    frames=read_mobility(mobility)
    base=_find_start(frames,0.7,4)
    # The full fleet must already be active before the warm-up; the guard
    # gives time for a retransmitted ns-3 ARP request (default 1 s timer).
    if start_s is None:
        requested=max(base,float(base)+lead_ms/1000+0.30)
        available=[t for t in sorted(frames) if t>=requested]
        if not available: raise ValueError('SUMO trace too short to place preflight')
        start_s=available[0]
    if not math.isfinite(float(start_s)):
        raise ValueError('invalid round start')
    warm_time=float(start_s)-lead_ms/1000
    _,snapshot=_sample(frames,warm_time)
    if not all(snapshot[v][3] for v in VEHICLES):
        raise ValueError('preflight would begin before every SUMO vehicle becomes active')
    return float(start_s)

def schedule_rows(seed:int,policy:str)->list[dict]:
    if policy not in {'burst','spread'}: raise ValueError('schedule must be burst or spread')
    result=[]
    for r in range(4):
        # SHA-256 sorted permutation: unbiased by vehicle ID and reproducible.
        perm=sorted(VEHICLES,key=lambda v:hashlib.sha256(
            f'stage94|{seed}|{r}|{v}'.encode()).digest())
        for n,v in enumerate(perm):
            offset=(8+(n%10)*3) if policy=='burst' else (3+n*3)
            if offset>65: raise AssertionError('invalid schedule offset')
            result.append({'round':r,'vehicle':v,'send_offset_ms':offset})
    return sorted(result,key=lambda z:(z['round'],z['vehicle']))

def write_schedule(path:Path,rows:list[dict])->None:
    with path.open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=SCHEDULE_HEADER,lineterminator='\n')
        w.writeheader();w.writerows(rows)

def prepare(mobility:Path,out:Path,*,seed:int=1,lead_ms:int=2000,
            start_s:float|None=None)->dict:
    mobility=Path(mobility).resolve();out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):
        raise ValueError('Stage94 output directory must be empty')
    start=pick_start(mobility,lead_ms,start_s)
    online=prepare_online(mobility,out,seed=seed,start_s=start)
    schedules={}
    for p in ('burst','spread'):
        fname=f'schedule_{p}.csv';write_schedule(out/fname,schedule_rows(seed,p))
        schedules[p]={'filename':fname,'sha256':sha(out/fname)}
    plan={
        'schema':'macc_stage94_plan_v1','base_schema':'macc_stage93_online_v1',
        'stage93_experiment_sha256':sha(out/'experiment.json'),
        'start_s':start,'first_preflight_at_s':round(start-lead_ms/1000,6),
        'preflight_lead_ms':lead_ms,'probe_waves':2,
        'mobility_sha256':sha(mobility),'seed':seed,'schedules':schedules,
        'arms':['cold_burst','cold_spread','preflight_burst','preflight_spread'],
        'accounting':'probe UDP bytes plus ARP frames from 802.11 PCAP; never free initialization',
        'note':'Two network initialization choices share identical signed states and mobility; protocol results cannot be inferred from prepared inputs.'
    }
    (out/'stage94_plan.json').write_text(json.dumps(plan,indent=2,sort_keys=True)+'\n',encoding='utf8')
    return {'plan_dir':str(out),'stage93_state_rows':online['state_rows'],
            'stage94_plan':plan,'prepared_signatures_or_qc':False}

def validate_plan(base:Path,mobility:Path)->dict:
    base=Path(base).resolve();mobility=Path(mobility).resolve()
    plan=json.loads((base/'stage94_plan.json').read_text(encoding='utf8'))
    if plan.get('schema')!='macc_stage94_plan_v1' or plan.get('mobility_sha256')!=sha(mobility):
        raise ValueError('Stage94 plan schema/mobility mismatch')
    if plan['stage93_experiment_sha256']!=sha(base/'experiment.json'):
        raise ValueError('signed online input has changed')
    validate_prepared(base,mobility)
    if abs(pick_start(mobility,plan['preflight_lead_ms'],plan['start_s'])-plan['start_s'])>1e-7:
        raise ValueError('plan start or preflight fleet availability invalid')
    for policy,entry in plan['schedules'].items():
        f=base/entry['filename']
        if entry['sha256']!=sha(f):raise ValueError('Stage94 schedule digest mismatch')
        actual=read_csv(f)
        if actual!=[{k:str(v) for k,v in row.items()} for row in schedule_rows(plan['seed'],policy)]:
            raise ValueError('Stage94 deterministic schedule has been tampered with')
    return plan
