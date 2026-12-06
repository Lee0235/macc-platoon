"""Stage95 fair native benchmark design. No wireless results are synthesized here.

Fixed-N freezes Adaptive-N's first committee and leader; Adaptive-N selects
anew from the exact same SUMO observations. Both start with identical roles.
The primary contrast is Fixed-4 vs Adaptive-4 (f=1, q=3). The size-control
contrasts use 7 members and q=5, derived from 2q > n + f.
"""
from __future__ import annotations
import csv
import hashlib
import json
import math
import shutil
from pathlib import Path
from macc_platoon.stage5.core import Config
from macc_platoon.stage5.protocol import DynamicPlatoonSimulator
from macc_platoon.stage9.bundle import VEHICLES, _sample, read_mobility
from macc_platoon.stage93.prepare import fields
from macc_platoon.stage94.plan import prepare as stage94_prepare, validate_plan as stage94_validate

SCHEMES = ('fixed4', 'adaptive4', 'fixed7', 'adaptive7', 'direct', 'aggregation')
CERTIFIED = ('fixed4', 'adaptive4', 'fixed7', 'adaptive7')
HEADER = ['round','start_s','epoch','leader','backup','committee','config_sha256',
          'committee_size','quorum','fault_budget','scheme']


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_hash(p: Path) -> str:
    return hash_bytes(p.read_bytes())


def committee_quorum(n: int, f: int = 1) -> int:
    """Smallest safe intersection threshold: 2q > n+f; live when q<=n-f."""
    if n not in (4, 7) or f != 1:
        raise ValueError('Stage95 only validates (n,f)=(4,1) or (7,1)')
    q=(n+f)//2+1
    assert 2*q > n+f and q <= n-f
    return q


def config_payload(row:dict, rsu_x_cm:int, rsu_y_cm:int) -> bytes:
    return fields(['P95', str(row['round']), str(row['epoch']),
      str(round(float(row['start_s'])*1000)),row['leader'],row['committee'],
      str(row['quorum']),str(row['fault_budget']), '13','80','420',
      str(rsu_x_cm),str(rsu_y_cm),row['scheme']])


def read_csv(p:Path)->list[dict]:
    with p.open(newline='', encoding='utf8') as f:
        return list(csv.DictReader(f))


def write_csv(path:Path, rows:list[dict], fieldnames:list[str]):
    with path.open('w', newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=fieldnames,lineterminator='\n')
        w.writeheader();w.writerows(rows)


def generate_role_sets(mobility:Path,start_s:float,seed:int,rsu_x_cm:int,rsu_y_cm:int)->dict:
    frames=read_mobility(mobility)
    role_sets={4:[],7:[]}
    for n in (4,7):
        sim=DynamicPlatoonSimulator(Config(seed=seed,n_vehicles=20,rounds=4,
            fault_budget=1,committee_min=n,committee_max=n,rsu_x_m=rsu_x_cm/100),'adaptive')
        for r in range(4):
            t0=round(float(start_s)+r*0.7,6)
            _,snap=_sample(frames,t0)
            if not all(snap[u][3] for u in VEHICLES):
                raise ValueError('inactive SUMO actor at proposed benchmark round')
            sim.events.now_ms=t0*1000
            for uid in VEHICLES:
                v=sim.vehicles[uid];v.reference_x_m=snap[uid][0]
                v.reference_time_ms=t0*1000;v.speed_mps=snap[uid][2];v.active=True
            leader,backup,committee=sim._pick_roles(VEHICLES)
            if len(set(committee))!=n or leader not in committee:
                raise ValueError('selector did not honor fixed committee size')
            role_sets[n].append((leader,backup,tuple(committee)))
    return role_sets


def make_roles(*,scheme:str, mobility:Path,start_s:float,seed:int,rsu_x_cm:int,rsu_y_cm:int)->list[dict]:
    if scheme not in SCHEMES:raise ValueError('unknown study scheme')
    n=7 if scheme.endswith('7') else 4
    group=generate_role_sets(mobility,start_s,seed,rsu_x_cm,rsu_y_cm)[n]
    frozen=scheme.startswith('fixed')
    role_list=[group[0]]*4 if frozen else group
    # Direct and Aggregation have no QC; the roles are purely the same service
    # aggregator as adaptive4, not an equivalent security guarantee.
    epoch=0;prev=None;rows=[]
    for r,(leader,backup,comm) in enumerate(role_list):
        if comm!=prev:epoch+=1
        prev=comm
        base=dict(round=r,start_s=f'{start_s+r*0.7:.6f}',epoch=epoch,
          leader=leader,backup=backup,committee=';'.join(comm),
          committee_size=n,quorum=committee_quorum(n),fault_budget=1,scheme=scheme)
        base['config_sha256']=hash_bytes(config_payload(base,rsu_x_cm,rsu_y_cm))
        rows.append(base)
    return rows


def prepare(mobility:Path,out:Path,*,seed:int=1,lead_ms:int=2000,
            start_s:float|None=None)->dict:
    mobility=Path(mobility).resolve();out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):raise ValueError('output directory must be empty')
    out.mkdir(parents=True,exist_ok=True)
    common=out/'common'
    stage94_prepare(mobility,common,seed=seed,lead_ms=lead_ms,start_s=start_s)
    stage94_meta=json.loads((common/'experiment.json').read_text())
    rsux,rsuy=int(stage94_meta['rsu_x_cm']),int(stage94_meta['rsu_y_cm'])
    t0=float(stage94_meta['start_s'])
    arm_entry={}
    for scheme in SCHEMES:
        arm=out/'arms'/scheme;arm.mkdir(parents=True)
        for name in ('states.csv','test_only_keys.csv','public_keys.csv'):
            shutil.copy2(common/name,arm/name)
        rows=make_roles(scheme=scheme,mobility=mobility,start_s=t0,
             seed=seed,rsu_x_cm=rsux,rsu_y_cm=rsuy)
        write_csv(arm/'rounds.csv',rows,HEADER)
        meta=dict(schema='macc_stage95_online_v1',profile='paper_420ms',
            kind='ONLINE_RUNTIME_SIGNATURES_NOT_PRESIGNED',scheme=scheme,
            security_class=('quorum_certified' if scheme in CERTIFIED else 'service_reference_not_equivalent'),
            seed=seed,rounds=4,vehicles=20,fault_budget=1,
            committee_size=int(rows[0]['committee_size']),quorum=int(rows[0]['quorum']),
            min_evidence=13,collection_ms=80,deadline_ms=420,period_ms=700,
            rsu_x_cm=rsux,rsu_y_cm=rsuy,start_s=t0,
            test_only_keys=True,signature='Ed25519',
            mobility_file_sha256=file_hash(mobility),
            files_sha256={name:file_hash(arm/name) for name in
                ('rounds.csv','states.csv','test_only_keys.csv','public_keys.csv')})
        (arm/'experiment.json').write_text(json.dumps(meta,indent=2,sort_keys=True)+'\n')
        arm_entry[scheme]={name:file_hash(arm/name) for name in
              ('rounds.csv','states.csv','test_only_keys.csv','public_keys.csv','experiment.json')}
    plan=dict(schema='macc_stage95_matched_v1',seed=seed,
        first_round_s=t0,rounds=4,vehicles=20,fault_budget=1,
        collection_ms=80,deadline_ms=420,minimum_coverage=13,
        mobility_sha256=file_hash(mobility),common_stage94_plan_sha256=file_hash(common/'stage94_plan.json'),
        schemes=arm_entry,
        primary_pair=['fixed4','adaptive4'],size_controls=['fixed7','adaptive7'],
        service_references=['direct','aggregation'],
        arms='cold/preflight x burst/spread may be held constant across matching pairs',
        notes=('Fixed-N freezes Adaptive-N initial roles to control initial quality; '
               'all six share the same SUMO observations and state scheduling. '
               'Direct/Aggregation do not provide an equivalent certified quorum.') )
    (out/'stage95_plan.json').write_text(json.dumps(plan,indent=2,sort_keys=True)+'\n')
    return dict(input_dir=str(out),schemes=list(SCHEMES),start_s=t0,
        precomputed_votes=0,precomputed_qc=0,precomputed_ack=0)


def validate_arm(root:Path,scheme:str,mobility:Path)->dict:
    root=Path(root).resolve();mobility=Path(mobility).resolve()
    if scheme not in SCHEMES:raise ValueError('unsupported scheme')
    plan=json.loads((root/'stage95_plan.json').read_text())
    if plan.get('schema')!='macc_stage95_matched_v1' or file_hash(mobility)!=plan.get('mobility_sha256'):
        raise ValueError('Stage95 mobility/source plan mismatch')
    common=root/'common'
    stage94_validate(common,mobility)
    if file_hash(common/'stage94_plan.json')!=plan['common_stage94_plan_sha256']:
        raise ValueError('Stage94 controlling plan changed')
    arm=root/'arms'/scheme
    for name,h in plan['schemes'][scheme].items():
        if file_hash(arm/name)!=h:raise ValueError('arm file hash mismatch: '+name)
    meta=json.loads((arm/'experiment.json').read_text())
    if meta.get('schema')!='macc_stage95_online_v1' or meta['scheme']!=scheme or meta['fault_budget']!=1:
        raise ValueError('invalid security/scheme metadata')
    for key,name in [('committee_size','committee_size'),('quorum','quorum')]:
        expected=7 if scheme.endswith('7') else 4
        if key=='quorum':expected=committee_quorum(expected)
        if meta[key]!=expected:raise ValueError('declared quorum safety invariant violated')
    rounds=read_csv(arm/'rounds.csv')
    expected=make_roles(scheme=scheme,mobility=mobility,start_s=meta['start_s'],
            seed=meta['seed'],rsu_x_cm=meta['rsu_x_cm'],rsu_y_cm=meta['rsu_y_cm'])
    if rounds!=[{k:str(v) for k,v in row.items()} for row in expected]:
        raise ValueError('roles/configuration cannot be regenerated from SUMO')
    if (arm/'states.csv').read_bytes()!=(common/'states.csv').read_bytes():
        raise ValueError('unequal state data between paired arms')
    if (arm/'public_keys.csv').read_bytes()!=(common/'public_keys.csv').read_bytes():
        raise ValueError('unequal test identities between paired arms')
    return dict(plan=plan,meta=meta,rounds=rounds,arm_dir=arm,common=common)
