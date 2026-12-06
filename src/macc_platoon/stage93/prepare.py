"""Stage 9.3-A input preparation for online cryptographic ns-3 execution.

No proposals, votes, certificates or acknowledgements are signed in prepare().
Only deterministic TEST-ONLY Ed25519 identity seeds and SUMO-grounded state
observations/committee policy are exported. Every operative signature and QC
is created *after* its radio prerequisite occurs in native C++.
"""
from __future__ import annotations
import csv
import hashlib
import json
import math
import os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from macc_platoon.stage9.bundle import VEHICLES, read_mobility, _sample, _find_start
from macc_platoon.stage5.core import Config
from macc_platoon.stage5.protocol import DynamicPlatoonSimulator

NODES = VEHICLES + ['RSU']
ROUND_COLUMNS=['round','start_s','epoch','leader','backup','committee','config_sha256']
STATE_COLUMNS=['round','vehicle','observed_ms','x_cm','y_cm','speed_cms','send_offset_ms']
KEY_COLUMNS=['node','private_key_hex','public_key_hex']
PUB_COLUMNS=['node','public_key_hex']


def fields(parts: list[bytes | str]) -> bytes:
    if len(parts)>64: raise ValueError('too many fields')
    blobs=[p.encode('utf-8') if isinstance(p,str) else p for p in parts]
    return len(blobs).to_bytes(2,'big') + b''.join(len(v).to_bytes(4,'big')+v for v in blobs)


def config_body(*,round_id:int,epoch:int,start_ms:int,leader:str,committee:list[str],
                x_cm:int,y_cm:int,minimum:int=13,window_ms:int=80,deadline_ms:int=420)->bytes:
    """Canonical source of the exact configuration hash signed online by RSU."""
    return fields(['P01',str(round_id),str(epoch),str(start_ms),leader,
                   ';'.join(committee),str(minimum),str(window_ms),
                   str(deadline_ms),str(x_cm),str(y_cm)])


def digest(b:bytes)->str: return hashlib.sha256(b).hexdigest()


def _write_csv(path:Path,columns:list[str],rows:list[dict]):
    with path.open('w',newline='',encoding='utf-8') as out:
        writer=csv.DictWriter(out,fieldnames=columns,lineterminator='\n')
        writer.writeheader(); writer.writerows(rows)


def prepare(mobility:str | Path,dest:str | Path,*,seed:int=1,start_s:float|None=None,
            rsu_x_m:float=500.0,rsu_y_m:float=2.0,rounds:int=4,
            min_evidence:int=13,collection_ms:int=80,deadline_ms:int=420,
            period_ms:int=700)->dict:
    if (rounds!=4 or min_evidence!=13 or collection_ms!=80 or deadline_ms!=420 or period_ms!=700
            or seed<1 or not all(map(math.isfinite,(rsu_x_m,rsu_y_m)))):
        raise ValueError('invalid online experiment security/time policy')
    x_cm,y_cm=round(rsu_x_m*100),round(rsu_y_m*100)
    x_m,y_m=x_cm/100,y_cm/100
    samples=read_mobility(mobility)
    start=_find_start(samples,period_ms/1000,rounds) if start_s is None else float(start_s)
    if not math.isfinite(start) or start<0 or start+(rounds-1)*period_ms/1000+deadline_ms/1000>max(samples):
        raise ValueError('experiment start outside SUMO trace')
    output=Path(dest);output.mkdir(parents=True,exist_ok=True)
    rounds_out=[];states=[]
    sim=DynamicPlatoonSimulator(Config(seed=seed,n_vehicles=20,rounds=4,
                     fault_budget=1,committee_min=4,committee_max=4,rsu_x_m=x_m),'adaptive')
    prev=None;epoch=0
    for r in range(rounds):
        t0=round(start+r*period_ms/1000,6)
        obs_t,shot=_sample(samples,t0)
        if not all(shot[uid][3] for uid in VEHICLES):
            raise ValueError('inactive vehicle at round start')
        sim.events.now_ms=t0*1000
        for uid in VEHICLES:
            item=sim.vehicles[uid]
            item.reference_x_m=shot[uid][0];item.reference_time_ms=t0*1000
            item.speed_mps=shot[uid][2];item.active=True
        leader,backup,committee=sim._pick_roles(VEHICLES)
        if len(set(committee))!=4 or leader not in committee: raise ValueError('bad committee')
        role=tuple(committee)
        if role!=prev:epoch+=1
        prev=role
        cfg_hash=digest(config_body(round_id=r,epoch=epoch,start_ms=round(t0*1000),
               leader=leader,committee=committee,x_cm=x_cm,y_cm=y_cm,
               minimum=min_evidence,window_ms=collection_ms,deadline_ms=deadline_ms))
        rounds_out.append(dict(round=r,start_s=f'{t0:.6f}',epoch=epoch,leader=leader,
              backup=backup,committee=';'.join(committee),config_sha256=cfg_hash))
        for uid in VEHICLES:
            x,y,speed,active=shot[uid]
            # Every member can transmit before the cutoff, unlike the Stage9.2
            # preselected 13+7 schedule. Jitter is deterministic and seed-bound.
            jitter=8+int.from_bytes(hashlib.sha256(f'jitter|{seed}|{r}|{uid}'.encode()).digest()[:2],'big')%38
            assert jitter<collection_ms
            states.append(dict(round=r,vehicle=uid,observed_ms=round(obs_t*1000),
                x_cm=round(x*100),y_cm=round(y*100),speed_cms=round(speed*100),
                send_offset_ms=jitter))
    _write_csv(output/'rounds.csv',ROUND_COLUMNS,rounds_out)
    _write_csv(output/'states.csv',STATE_COLUMNS,states)
    privrows=[];pubrows=[]
    for node in NODES:
        secret=hashlib.sha256(f'MACC-STAGE93-TEST-ONLY|{seed}|{node}'.encode()).digest()
        pub=Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        privrows.append(dict(node=node,private_key_hex=secret.hex(),public_key_hex=pub.hex()))
        pubrows.append(dict(node=node,public_key_hex=pub.hex()))
    _write_csv(output/'test_only_keys.csv',KEY_COLUMNS,privrows)
    os.chmod(output/'test_only_keys.csv',0o600)
    _write_csv(output/'public_keys.csv',PUB_COLUMNS,pubrows)
    mobility_bytes=Path(mobility).read_bytes()
    meta={'schema':'macc_stage93_online_v1','profile':'paper_420ms',
        'kind':'ONLINE_RUNTIME_SIGNATURES_NOT_PRESIGNED','test_only_keys':True,
        'signature':'Ed25519','node_count':21,'vehicles':20,'rounds':4,'fault_budget':1,
        'committee_size':4,'quorum':3,'min_evidence':min_evidence,'seed':seed,
        'rsu_x_cm':x_cm,'rsu_y_cm':y_cm,'period_ms':period_ms,'collection_ms':collection_ms,
        'deadline_ms':deadline_ms,'start_s':start,
        'mobility_file_sha256':digest(mobility_bytes),
        'files_sha256':{name:digest((output/name).read_bytes()) for name in
           ('rounds.csv','states.csv','test_only_keys.csv','public_keys.csv')}}
    (output/'experiment.json').write_text(json.dumps(meta,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    return {'out_dir':str(output.resolve()),'metadata':meta,'rounds':rounds_out,
            'state_rows':len(states),'precomputed_votes':0,'precomputed_qc':0,'precomputed_ack':0}
