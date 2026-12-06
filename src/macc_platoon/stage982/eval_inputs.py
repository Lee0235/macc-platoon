"""Parameterized, hash-bound inputs for the TMC supplemental experiment.

The original Stage98 input format remains readable. The new schema uses the
same wire identities V001..V020 and RSU=21, but only instantiates the active
population. No future role or radio outcome is generated here.
"""
from __future__ import annotations
import csv, hashlib, json, math, os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from macc_platoon.stage98.prepare import (
    checksum, write_csv, read_csv, INIT_HEADER, STATE_HEADER, SCH_HEADER,
    KEY_HEADER, PUB_HEADER, validate as validate_original,
)
SCHEMA = "macc_stage982_tmc_input_v1"
MOBILITY_HEADER = ["time_s","node","x_m","y_m","speed_mps","active"]
FILES = ("initial_roles.csv","states.csv","schedule_burst.csv","schedule_spread.csv",
         "test_only_keys.csv","public_keys.csv")

def vehicles(n):
    if not isinstance(n,int) or not 4<=n<=20:
        raise ValueError("active fleet must be 4..20 (RSU ID 21 reserved)")
    return [f"V{i:03d}" for i in range(1,n+1)]

def read_trace(path):
    frames={}
    previous=-1.
    with Path(path).open(newline="",encoding="utf8") as f:
        reader=csv.DictReader(f)
        if reader.fieldnames!=MOBILITY_HEADER:raise ValueError("invalid mobility header")
        for row in reader:
            t=float(row["time_s"]);u=row["node"]
            x,y,v=(float(row[k]) for k in ("x_m","y_m","speed_mps"))
            if (not all(map(math.isfinite,(t,x,y,v))) or t<0 or t<previous
                    or v<0 or row["active"] not in ("0","1")):
                raise ValueError("invalid or out-of-order trace sample")
            previous=t; shot=frames.setdefault(t,{})
            if u in shot:raise ValueError("duplicate vehicle sample")
            shot[u]=(x,y,v,row["active"]=="1")
    if len(frames)<25:raise ValueError("too few mobility frames")
    names=sorted(next(iter(frames.values())))
    if names!=vehicles(len(names)) or any(set(x)!=set(names) for x in frames.values()):
        raise ValueError("all frames must contain contiguous vehicle IDs")
    return frames

def sample(frames,t):
    prior=[x for x in frames if x<=t+1e-9]
    if not prior or t-max(prior)>.20001:raise ValueError("missing fresh mobility sample")
    at=max(prior);return at,frames[at]

def settings(n, q, freeze, deadline):
    vehicles(n)
    if not 1<=q<=n or not 40<=freeze<=120 or not 360<=deadline<=440:
        raise ValueError("unsupported state quorum / freeze / deadline")
    # Probe/feedback slots remain at 215..339 ms and decision at +455 ms.
    if freeze>=deadline:raise ValueError("freeze must precede deadline")

def prepare(mobility,out,*,start_s,seed=1,n=20,state_quorum=13,
            collection_ms=80,deadline_ms=420,rsu_x_cm=None,rsu_y_cm=200,
            committee=None,leader=None,lead_ms=2000,layout="center"):
    mobility=Path(mobility).resolve();out=Path(out).resolve()
    settings(n,state_quorum,collection_ms,deadline_ms)
    if seed<1 or start_s<3 or not 1800<=lead_ms<=3500:
        raise ValueError("bad preparation seed/start/preflight")
    if out.exists() and any(out.iterdir()):raise ValueError("input directory must be empty")
    frames=read_trace(mobility);names=vehicles(n)
    if set(next(iter(frames.values())))!=set(names):raise ValueError("fleet size differs from trace")
    if max(frames)<start_s+2.1+deadline_ms/1000:raise ValueError("short mobility trace")
    _,warm=sample(frames,start_s-lead_ms/1000)
    _,initial=sample(frames,start_s)
    if not all(warm[u][3] and initial[u][3] for u in names):
        raise ValueError("incomplete active fleet at preflight or initial round")
    cx=sum(initial[u][0] for u in names)/n
    if rsu_x_cm is None:rsu_x_cm=round(cx*100)
    # Reference leader nearest RSU, deterministic ties. The same initial
    # membership/leader is used for every algorithm within a paired condition.
    order=sorted(names,key=lambda u:(abs(initial[u][0]-rsu_x_cm/100),u))
    if committee is None:
        if layout=="center":committee=sorted(order[:4])
        elif layout=="spread":
            spatial=sorted(names,key=lambda u:(initial[u][0],u))
            committee=sorted(spatial[round(i*(n-1)/3)] for i in range(4))
        else:raise ValueError("unknown committee layout")
    committee=sorted(committee)
    if leader is None:leader=next(u for u in order if u in committee)
    if len(set(committee))!=4 or any(u not in names for u in committee) or leader not in committee:
        raise ValueError("invalid committee/reference leader")
    out.mkdir(parents=True,exist_ok=True)
    write_csv(out/"initial_roles.csv",INIT_HEADER,[dict(start_s=f"{start_s:.6f}",
              leader=leader,committee=";".join(committee),quorum=3,fault_budget=1)])
    states=[]
    for r in range(4):
        t,shot=sample(frames,start_s+.7*r)
        if not all(shot[u][3] for u in names):raise ValueError("inactive round actor")
        for u in names:
            x,y,v,_=shot[u]
            states.append(dict(round=r,vehicle=u,observed_ms=round(t*1000),
                x_cm=round(x*100),y_cm=round(y*100),speed_cms=round(v*100),send_offset_ms=0))
    write_csv(out/"states.csv",STATE_HEADER,states)
    # Keep the ORIGINAL scheduling rule for N=20; smaller fleets use fewer slots.
    # Freeze sensitivity retains the schedule, allowing late slots to be skipped.
    for mode in ("burst","spread"):
        rows=[]
        for r in range(4):
            perm=sorted(names,key=lambda v:hashlib.sha256(f"stage94|{seed}|{r}|{v}".encode()).digest())
            for i,u in enumerate(perm):
                offset=8+(i%10)*3 if mode=="burst" else 3+i*3
                rows.append(dict(round=r,vehicle=u,send_offset_ms=offset))
        write_csv(out/f"schedule_{mode}.csv",SCH_HEADER,sorted(rows,key=lambda z:(z["round"],z["vehicle"])))
    keys=[];pubs=[]
    for u in names+["RSU"]:
        sk=hashlib.sha256(f"MACC-STAGE97-TEST-ONLY|{seed}|{u}".encode()).digest()
        pub=Ed25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        keys.append(dict(node=u,private_key_hex=sk.hex(),public_key_hex=pub.hex()))
        pubs.append(dict(node=u,public_key_hex=pub.hex()))
    write_csv(out/"test_only_keys.csv",KEY_HEADER,keys);os.chmod(out/"test_only_keys.csv",0o600)
    write_csv(out/"public_keys.csv",PUB_HEADER,pubs)
    meta=dict(schema=SCHEMA,stage="9.8.2-TMC",input_kind="INITIAL_ROLE_ONLY_NO_FUTURE_POLICY",
        start_s=start_s,seed=seed,initial_leader=leader,initial_members=committee,
        rounds=4,vehicles=n,min_evidence=state_quorum,collection_ms=collection_ms,
        deadline_ms=deadline_ms,period_ms=700,quorum=3,fault_budget=1,
        membership_epoch=1,leader_view_initial=1,committee_reconfiguration=False,
        rsu_x_cm=int(rsu_x_cm),rsu_y_cm=int(rsu_y_cm),preflight_lead_ms=lead_ms,
        signature="Ed25519-test-only",source_mobility_sha256=checksum(mobility),
        files_sha256={f:checksum(out/f) for f in FILES})
    (out/"stage97_input.json").write_text(json.dumps(meta,indent=2,sort_keys=True)+"\n")
    return meta

def validate(out,mobility):
    out=Path(out);mobility=Path(mobility)
    meta=json.loads((out/"stage97_input.json").read_text())
    if meta.get("schema")!=SCHEMA:
        return validate_original(out,mobility)
    n=meta["vehicles"];names=vehicles(n)
    settings(n,meta["min_evidence"],meta["collection_ms"],meta["deadline_ms"])
    if (meta.get("rounds"),meta.get("quorum"),meta.get("fault_budget"),meta.get("period_ms"))!=(4,3,1,700):
        raise ValueError("unsupported epoch/committee/round settings")
    if meta["source_mobility_sha256"]!=checksum(mobility) or set(meta["files_sha256"])!=set(FILES):
        raise ValueError("input provenance mismatch")
    for f,digest in meta["files_sha256"].items():
        if checksum(out/f)!=digest:raise ValueError("tampered input: "+f)
    roles=read_csv(out/"initial_roles.csv",INIT_HEADER)
    members=meta["initial_members"]
    if (len(roles)!=1 or roles[0]["leader"]!=meta["initial_leader"] or
            roles[0]["committee"].split(";")!=members or
            roles[0]["quorum"]!="3" or roles[0]["fault_budget"]!="1" or
            abs(float(roles[0]["start_s"])-meta["start_s"])>1e-6 or
            len(set(members))!=4 or sorted(members)!=members or
            any(u not in names for u in members) or meta["initial_leader"] not in members):
        raise ValueError("initial role mismatch")
    expected={(str(r),u) for r in range(4) for u in names}
    for f,cols in [("states.csv",STATE_HEADER),("schedule_burst.csv",SCH_HEADER),
                   ("schedule_spread.csv",SCH_HEADER)]:
        rows=read_csv(out/f,cols)
        if len(rows)!=4*n or {(r["round"],r["vehicle"]) for r in rows}!=expected:
            raise ValueError("bad state/schedule population: "+f)
    for f,cols in [("public_keys.csv",PUB_HEADER),("test_only_keys.csv",KEY_HEADER)]:
        rows=read_csv(out/f,cols)
        if len(rows)!=n+1 or {r["node"] for r in rows}!=set(names+["RSU"]):
            raise ValueError("invalid key population")
    if (out/"rounds.csv").exists():raise ValueError("future roles prohibited")
    return meta
