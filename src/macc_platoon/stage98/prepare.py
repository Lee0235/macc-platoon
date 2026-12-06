"""No future roles: export only initial fixed membership and per-node own SUMO samples.

Inputs are shared by fixed/score/cost arms. ONLY the initial leader is chosen
using Stage5 at the first round; the remaining three leaders are selected by
real ns-3 reception of signed candidate feedback after the previous round.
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
from macc_platoon.stage5.core import Config
from macc_platoon.stage5.protocol import DynamicPlatoonSimulator
from macc_platoon.stage9.bundle import VEHICLES, _sample, read_mobility
from macc_platoon.stage94.plan import pick_start, schedule_rows

IDENTITIES=VEHICLES+['RSU']
INIT_HEADER=['start_s','leader','committee','quorum','fault_budget']
STATE_HEADER=['round','vehicle','observed_ms','x_cm','y_cm','speed_cms','send_offset_ms']
SCH_HEADER=['round','vehicle','send_offset_ms']
KEY_HEADER=['node','private_key_hex','public_key_hex']
PUB_HEADER=['node','public_key_hex']


def sha(data:bytes)->str:return hashlib.sha256(data).hexdigest()
def checksum(path:Path)->str:return sha(path.read_bytes())
def write_csv(path:Path,keys:list[str],records:list[dict]):
    with path.open('w',newline='',encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=keys,lineterminator='\n')
        writer.writeheader();writer.writerows(records)
def read_csv(path:Path,keys:list[str])->list[dict]:
    with path.open(newline='',encoding='utf-8') as f:
        reader=csv.DictReader(f)
        if reader.fieldnames!=keys:raise ValueError('wrong CSV columns: '+path.name)
        return list(reader)

def initial_committee(mobility:Path,start:float,seed:int,rsu_x_cm:int)->tuple[str,list[str]]:
    frames=read_mobility(mobility)
    _,snap=_sample(frames,start)
    if any(not snap[uid][3] for uid in VEHICLES):raise ValueError('initial cohort incomplete')
    sim=DynamicPlatoonSimulator(Config(seed=seed,n_vehicles=20,rounds=4,
       fault_budget=1,committee_min=4,committee_max=4,rsu_x_m=rsu_x_cm/100.),'adaptive')
    sim.events.now_ms=start*1000
    for uid in VEHICLES:
        v=sim.vehicles[uid];v.reference_x_m=snap[uid][0]
        v.reference_time_ms=start*1000;v.speed_mps=snap[uid][2];v.active=True
    leader,backup,committee=sim._pick_roles(VEHICLES)
    committee=sorted(committee)
    if len(committee)!=4 or leader not in committee:raise ValueError('invalid initial selection')
    return leader,committee


def prepare(mobility:Path,out:Path,*,seed:int=1,start_s:float|None=None,
            lead_ms:int=2000,rsu_x_cm:int=50000,rsu_y_cm:int=200)->dict:
    mobility=Path(mobility).resolve();out=Path(out).resolve()
    if seed<1 or not mobility.is_file() or (out.exists() and any(out.iterdir())):
        raise ValueError('invalid input or non-empty destination')
    out.mkdir(parents=True,exist_ok=True)
    start=pick_start(mobility,lead_ms,start_s)
    frames=read_mobility(mobility)
    if max(frames)<start+3*0.7+0.420:raise ValueError('mobility ends before four-round deadline')
    leader,members=initial_committee(mobility,start,seed,rsu_x_cm)
    write_csv(out/'initial_roles.csv',INIT_HEADER,[dict(start_s=f'{start:.6f}',
        leader=leader,committee=';'.join(members),quorum=3,fault_budget=1)])
    states=[]
    for r in range(4):
        t0=round(start+r*0.7,6)
        sample_time,shot=_sample(frames,t0)
        if not all(shot[u][3] for u in VEHICLES):raise ValueError('inactive actor in round')
        for uid in VEHICLES:
            x,y,v,active=shot[uid]
            states.append(dict(round=r,vehicle=uid,observed_ms=round(sample_time*1000),
                x_cm=round(x*100),y_cm=round(y*100),speed_cms=round(v*100),
                send_offset_ms=0))
    write_csv(out/'states.csv',STATE_HEADER,states)
    for name in ('burst','spread'):
        write_csv(out/f'schedule_{name}.csv',SCH_HEADER,schedule_rows(seed,name))
    keys=[];pubs=[]
    for name in IDENTITIES:
        sk=hashlib.sha256(f'MACC-STAGE97-TEST-ONLY|{seed}|{name}'.encode()).digest()
        pub=Ed25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        keys.append(dict(node=name,private_key_hex=sk.hex(),public_key_hex=pub.hex()))
        pubs.append(dict(node=name,public_key_hex=pub.hex()))
    write_csv(out/'test_only_keys.csv',KEY_HEADER,keys)
    os.chmod(out/'test_only_keys.csv',0o600)
    write_csv(out/'public_keys.csv',PUB_HEADER,pubs)
    content=['initial_roles.csv','states.csv','schedule_burst.csv','schedule_spread.csv',
             'test_only_keys.csv','public_keys.csv']
    metadata=dict(schema='macc_stage97_p0p1_input_v1',stage='9.7-P0+P1',
        input_kind='INITIAL_ROLE_ONLY_NO_FUTURE_POLICY',start_s=start,seed=seed,
        initial_leader=leader,initial_members=members,rounds=4,vehicles=20,
        min_evidence=13,collection_ms=80,deadline_ms=420,period_ms=700,
        fault_budget=1,quorum=3,membership_epoch=1,leader_view_initial=1,
        committee_reconfiguration=False,signature='Ed25519-test-only',
        rsu_x_cm=rsu_x_cm,rsu_y_cm=rsu_y_cm,preflight_lead_ms=lead_ms,
        source_mobility_sha256=checksum(mobility),
        files_sha256={n:checksum(out/n) for n in content},
        notes=('All three experimental strategies share byte-identical signed-state input. '
               'Only the INITIAL committee is generated using Stage5. '
               'Stage97 runtime elects subsequent leaders from actually delivered signed feedback. '
               'Physical SUMO truth is for offline assessment only.'))
    (out/'stage97_input.json').write_text(json.dumps(metadata,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
    return metadata


def validate(out:Path,mobility:Path)->dict:
    out=Path(out).resolve();mobility=Path(mobility).resolve()
    meta=json.loads((out/'stage97_input.json').read_text())
    if meta.get('schema')!='macc_stage97_p0p1_input_v1' or checksum(mobility)!=meta['source_mobility_sha256']:
        raise ValueError('wrong Stage97 plan or mobility hash')
    for name,h in meta['files_sha256'].items():
        if checksum(out/name)!=h:raise ValueError('tampered Stage97 input: '+name)
    roles=read_csv(out/'initial_roles.csv',INIT_HEADER)
    if len(roles)!=1 or roles[0]['quorum']!='3' or roles[0]['fault_budget']!='1':
        raise ValueError('Stage97 accepts only a single initial f=1/q=3 role')
    members=roles[0]['committee'].split(';')
    if len(set(members))!=4 or roles[0]['leader'] not in members or members!=sorted(members):
        raise ValueError('invalid initial committee')
    states=read_csv(out/'states.csv',STATE_HEADER)
    if len(states)!=80 or {(r['round'],r['vehicle']) for r in states}!={(str(i),name) for i in range(4) for name in VEHICLES}:
        raise ValueError('missing or duplicate state record')
    if (out/'rounds.csv').exists():raise ValueError('Stage97 forbids precomputed future roles')
    return meta
