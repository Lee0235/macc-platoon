#!/usr/bin/env python3
"""TMC supplementary native experiment driver (Stage 9.8.2).

plan: freeze paired conditions and source/derived mobility provenance
run:  serial actual ns-3.38 experiments, including forced path oracle
summarize: verify raw evidence and aggregate matched, complete blocks
plot: draw four 2x3 publication figures from audited measurements only

Run from the repository root with PYTHONPATH=src or install -e .
"""
from __future__ import annotations
import argparse
import bisect
import csv
import hashlib
import itertools
import json
import math
import random
import shutil
import statistics
import sys
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from macc_platoon.stage982 import cli as native
from macc_platoon.stage982 import eval_inputs
from macc_platoon.stage982.verify import audit
from macc_platoon.stage98.prepare import checksum, write_csv

SCHEMA = "macc_tmc_supplement_plan_v1"
ONLINE = "NATIVE_STAGE982_INDEPENDENTLY_AUDITED"
FORCED = "NATIVE_STAGE982_FORCED_PATH_AUDITED"
METHODS = ("fixed","random","distance","probe","score","cost","opportunity")
ABLATIONS = ("fixed","cost","cost_bit_legacy","cost_no_probe","cost_no_geo","cost_no_residency")
LABELS = {
    "fixed":"Fixed","random":"Random","distance":"Distance","probe":"Probe",
    "score":"Score","cost":"Cost","opportunity":"Opportunity",
    "cost_bit_legacy":"Legacy accounting","cost_no_probe":"w/o Probe",
    "cost_no_geo":"w/o Geometry","cost_no_residency":"w/o Residency",
}
# All numerical values are experimental design choices, not measurements.
BASE = dict(n=20,spacing=1.,speed=1.,quorum_ratio=.65,freeze=80,deadline=420,
            exponent=2.70,layout="center",channel="baseline")
AXES = {
    "channel": {"exponent":[2.50,2.55,2.60,2.65,2.70,2.75,2.80,2.85,2.90]},
    "topology":{"n":[10,12,15,18,20],"spacing":[.8,.9,1.,1.1,1.2],
                "speed":[.75,.875,1.,1.125,1.25]},
    "constraints":{"quorum_ratio":[.45,.55,.65,.75,.85],
                   "freeze":[40,60,80,100,120],"deadline":[360,380,400,420,440]},
    "ablation":{"gate":[0,300,600,900,1200,1500,1800]},
}
STARTS = [25.8,33.8,41.8,49.8,57.8]
THREE_ARM_EXPONENTS = (2.6,2.7,2.8)
THREE_ARM_ORDER = ("F","S","O")
ORIGINAL_TRACE = Path(__file__).resolve().parents[1]/"examples"/"sumo_1.27.0_20vehicles_mobility.csv"
ORIGINAL_FAMILY = "sumo_1.27.0_20vehicles"
WINDOW_START = 3.5
WINDOW_END = 6.2
PROTOCOL = dict(transport="compressed_broadcast",init_mode="preflight",
                schedule="spread",preflight_arp_fanout="committee",
                assign_streams=100,tx_power_dbm=27.0,
                radio_seed=1,nakagami_m=1.5,shadow_sigma_db=5.,
                shadow_rho=.88,shadow_step_ms=200.,sign_us=50,verify_us=90,dynamic_verify_count=True)

def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),
                                     allow_nan=False).encode()).hexdigest()

def dump(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(path.suffix+".tmp")
    tmp.write_text(json.dumps(obj,indent=2,sort_keys=True,allow_nan=False)+"\n",encoding="utf8")
    tmp.replace(path)

def load(path):return json.loads(Path(path).read_text(encoding="utf8"))

def csv_rows(path):
    with Path(path).open(newline="",encoding="utf8") as f:return list(csv.DictReader(f))

def write_rows(path,rows):
    keys=list(dict.fromkeys(k for r in rows for k in r)) or ["empty"]
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("w",newline="",encoding="utf8") as f:
        writer=csv.DictWriter(f,keys,lineterminator="\n");writer.writeheader();writer.writerows(rows)

def frozen_sources():
    from macc_platoon.stage96 import verify as fragment_verifier
    from macc_platoon.stage98 import prepare as preparation_module, quality
    from macc_platoon.stage982 import feedback
    from macc_platoon.stage93 import cli as build_module
    paths=list(native.sources())+[Path(x.__file__) for x in
        (eval_inputs,native,fragment_verifier,preparation_module,quality,feedback,build_module)]
    paths += [Path(audit.__code__.co_filename),Path(__file__).resolve(),
              Path(eval_inputs.__file__).with_name("selector.py")]
    repo=Path(__file__).resolve().parents[1]
    return {str(x.resolve().relative_to(repo)):checksum(x) for x in paths}

def interpolate(frames,times,t,names):
    pos=bisect.bisect_left(times,t)
    if pos<len(times) and abs(times[pos]-t)<1e-8:
        pair=(times[pos],times[pos]);weight=0.
    else:
        if pos==0 or pos==len(times):raise ValueError("source trace shorter than transformed window")
        pair=(times[pos-1],times[pos])
        if pair[1]-pair[0]>.20001:raise ValueError("source mobility sampling gap")
        weight=(t-pair[0])/(pair[1]-pair[0])
    a,b=(frames[x] for x in pair)
    if not all(a[u][3] and b[u][3] for u in names):
        raise ValueError("inactive vehicle in selected transformed window")
    return {u:tuple(a[u][j]*(1-weight)+b[u][j]*weight for j in range(3))
            for u in names}

def make_window(frames,start,n,spacing,speed,out):
    """Controlled derived trajectory; not an independent measurement.

    Select a spatially contiguous central cohort, remap its original identities
    in lexical order, warp source time about the same opening, scale x offsets
    around instantaneous cohort centroid. New speed samples follow derivatives
    of transformed positions. Radio outcomes still come exclusively from ns-3.
    """
    names=sorted(next(iter(frames.values())))
    if len(names)<n:raise ValueError("source population too small")
    times=sorted(frames)
    opening=interpolate(frames,times,start,names)
    ordered=sorted(names,key=lambda u:(opening[u][0],u))
    left=(len(ordered)-n)//2
    selected=sorted(ordered[left:left+n])
    # The simulator has no traffic before the preflight at local t=1.5.
    # Start samples at 1.4 s, not at 0 where the source fleet may not yet exist.
    local_times=[i/10 for i in range(14,round(WINDOW_END*10)+1)]
    positions=[]
    for t in local_times:
        shot=interpolate(frames,times,start+(t-WINDOW_START)*speed,selected)
        cx=sum(shot[u][0] for u in selected)/n
        positions.append({u:(cx+spacing*(shot[u][0]-cx),shot[u][1])
                          for u in selected})
    rows=[]
    for i,t in enumerate(local_times):
        lo=max(0,i-1);hi=min(len(local_times)-1,i+1)
        dt=local_times[hi]-local_times[lo]
        for j,u in enumerate(selected,1):
            x,y=positions[i][u]
            dx=positions[hi][u][0]-positions[lo][u][0]
            dy=positions[hi][u][1]-positions[lo][u][1]
            v=math.hypot(dx,dy)/dt
            rows.append(dict(time_s=f"{t:.6f}",node=f"V{j:03d}",
                x_m=f"{x:.6f}",y_m=f"{y:.6f}",speed_mps=f"{v:.6f}",active=1))
    out=Path(out);out.parent.mkdir(parents=True,exist_ok=True)
    write_csv(out,eval_inputs.MOBILITY_HEADER,rows)
    k=local_times.index(WINDOW_START)
    xs=[positions[k][u][0] for u in selected]
    return {"source_ids":selected,"spacing_scale":spacing,"speed_scale":speed,
            "span_m":max(xs)-min(xs),"mobility_sha256":checksum(out),
            "mean_speed_mps":statistics.mean(float(r["speed_mps"]) for r in rows
                                            if float(r["time_s"])==WINDOW_START)}

def conditions(groups,gate,exponent,quick=False,channel="baseline"):
    # Deduplicate configurations by content, not by graph panel.
    all_points=defaultdict(list)
    base={**BASE,"exponent":exponent,"channel":channel}
    for group in groups:
        if group=="oracle":continue
        for axis,values in AXES[group].items():
            if quick:values=[values[0],values[len(values)//2],values[-1]]
            for x in values:
                params=dict(base)
                g=int(x) if axis=="gate" else gate
                if axis!="gate":params[axis]=x
                if axis=="n":params["n"]=int(x)
                item=dict(group=group,axis=axis,x=x)
                for method in (ABLATIONS if group=="ablation" else METHODS):
                    key=json.dumps([params,g,method],sort_keys=True)
                    all_points[key].append(item)
    return [(json.loads(k),v) for k,v in sorted(all_points.items())]

def make_plan(out,trace_entries,groups,gate,exponent,seeds,quick=False,oracle=False,
              committee_layout=False,channel="baseline",diagnostic=None):
    out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):raise ValueError("plan directory must be empty")
    out.mkdir(parents=True,exist_ok=True)
    if not trace_entries or not seeds or len(set(seeds))!=len(seeds):
        raise ValueError("empty/duplicate trace or RNG run design")
    points=conditions(groups,gate,exponent,quick,channel) if diagnostic is None else diagnostic["points"]
    if committee_layout:
        for layout in ("center","spread"):
            params={**BASE,"exponent":exponent,"channel":channel,"layout":layout}
            for m in METHODS:
                points.append(([params,gate,m],[dict(group="layout",axis="layout",x=layout)]))
    episodes=[];source_files=[];cases={};input_cache={};mobility_cache={}
    seen_episode=set()
    for tr in trace_entries:
        path=Path(tr["mobility"]).resolve()
        sha=checksum(path)
        # Cluster at the original trace-file level. Multiple windows from the
        # same source are NOT independent scenarios or bootstrap clusters.
        cluster=tr.get("cluster_id",sha)
        source_files.append(dict(path=str(path),sha256=sha,cluster_id=cluster))
        frames=eval_inputs.read_trace(path)
        starts=tr["starts"]
        for start in starts:
            start=float(start)
            if (sha,start) in seen_episode:raise ValueError("duplicate source episode")
            seen_episode.add((sha,start))
            ep_id=digest([sha,start])[:16]
            episodes.append(dict(episode_id=ep_id,source_sha256=sha,start_s=start,cluster_id=cluster))
            def get_input(params):
                variant=[ep_id,params["n"],params["spacing"],params["speed"]]
                vkey=digest(variant)[:20]
                if vkey not in mobility_cache:
                    mpath=out/"mobility"/(vkey+".csv")
                    m=make_window(frames,start,params["n"],params["spacing"],params["speed"],mpath)
                    mobility_cache[vkey]=dict(mobility=str(mpath.relative_to(out)),**m)
                mob=mobility_cache[vkey]
                n=params["n"]
                q=math.ceil(params["quorum_ratio"]*n-1e-9)
                spec=[vkey,q,params["freeze"],params["deadline"],params["layout"]]
                ikey=digest(spec)[:20]
                if ikey not in input_cache:
                    folder=out/"inputs"/ikey
                    meta=eval_inputs.prepare(out/mob["mobility"],folder,start_s=WINDOW_START,
                        seed=1,n=n,state_quorum=q,collection_ms=params["freeze"],
                        deadline_ms=params["deadline"],layout=params["layout"])
                    input_cache[ikey]=dict(input_dir=str(folder.relative_to(out)),**mob,
                        input_meta_sha256=checksum(folder/"stage97_input.json"),
                        state_quorum=q,initial_leader=meta["initial_leader"],
                        committee=meta["initial_members"])
                return input_cache[ikey]
            def add(params,g,mode,seed,facets,leader_plan=None,arm=None,max_switch_requests=None):
                prepared=get_input(params)
                # Gate is virtual selector penalty, not measured overhead.
                # Condition ID excludes gate/mode: forced actions use same PHY,
                # mobility, input, and protocol and can benchmark all policies.
                condition=digest([ep_id,params,seed,prepared["input_meta_sha256"],PROTOCOL])[:24]
                spec=dict(condition_id=condition,episode_id=ep_id,cluster_id=cluster,
                    params=params,gate=g,mode=mode,rng_run=seed,policy_seed=seed,
                    leader_plan=leader_plan,**prepared)
                if arm is not None:spec["arm"]=arm
                if max_switch_requests is not None:spec["max_switch_requests"]=max_switch_requests
                cid=digest(spec)[:28]
                if cid not in cases:cases[cid]=dict(case_id=cid,**spec,facets=[])
                for f in facets:
                    if f not in cases[cid]["facets"]:cases[cid]["facets"].append(f)
            for point,facets in points:
                params,g,method,*arms=point
                arm=arms[0] if arms else None
                leader_plan=scheduled_leader_plan(get_input(params)) if arm=="S" else None
                for seed in seeds:
                    add(params,g,method,seed,facets,leader_plan,arm,1 if arm=="O" else None)
            if oracle or "oracle" in groups:
                # Exact finite-horizon path oracle: fixed initial leader and
                # every 4^3 continuation. No claim about cross-epoch adaptation.
                oracle_exponents=[exponent] if diagnostic is None else diagnostic["oracle_exponents"]
                for alpha in oracle_exponents:
                    params={**BASE,"exponent":alpha,"channel":channel}
                    prep=get_input(params)
                    for seed in seeds:
                        for tail in itertools.product(prep["committee"],repeat=3):
                            add(params,gate,"fixed",seed,[],[prep["initial_leader"],*tail])
    # Source IDs sharing a hash cannot be promoted to independent clusters.
    mapping=defaultdict(set)
    for item in source_files:mapping[item["sha256"]].add(item["cluster_id"])
    if any(len(x)!=1 for x in mapping.values()):raise ValueError("same trace split into fake independent clusters")
    plan=dict(schema=SCHEMA,source_files=source_files,episodes=episodes,
              groups=list(groups),gate=gate,base_exponent=exponent,channel=channel,seeds=list(seeds),
              quick=quick,oracle=bool(oracle or "oracle" in groups),protocol=PROTOCOL,
              source_code_sha256=frozen_sources(),cases=list(cases.values()),
              notice="Controlled derived mobility; each original source trace is a statistical cluster. No synthetic radio outcomes.")
    if diagnostic is not None:
        plan["diagnostic_design"]={k:v for k,v in diagnostic.items() if k!="points"}
    plan["plan_sha256"]=digest(plan)
    dump(out/"plan.json",plan)
    return plan

def scheduled_leader_plan(prepared):
    initial=prepared["initial_leader"]
    target=max(u for u in prepared["committee"] if u!=initial)
    return [initial,initial,initial,target]


def make_three_arm_plan(out,trace_entries=None,*,phase="development",gate=1800,
                        exponents=THREE_ARM_EXPONENTS,seeds=(1,),channel="baseline"):
    """冻结三臂设计；独立性需要真实来源，不能由 RNG 或窗口数量代替。"""
    if phase not in ("development","formal"):
        raise ValueError("three-arm phase must be development or formal")
    exponents=list(exponents);seeds=list(seeds)
    if (len(exponents)!=3 or len(set(exponents))!=3 or
            any(not 1.5<=x<=5 for x in exponents) or not seeds or
            any(type(seed) is not int or seed<1 for seed in seeds) or
            len(set(seeds))!=len(seeds) or type(gate) is not int or
            not 0<=gate<=1800 or channel not in native.CHANNELS):
        raise ValueError("invalid three-arm design: supply three distinct exponents and valid RNG/gate/channel")
    original_sha=checksum(ORIGINAL_TRACE)
    original_content=digest(eval_inputs.read_trace(ORIGINAL_TRACE))
    if trace_entries is None and phase=="development":
        trace_entries=[dict(mobility=ORIGINAL_TRACE,starts=[STARTS[0]],family_id=ORIGINAL_FAMILY)]
    entries=[];families=set();hashes=set();contents=set()
    for row in trace_entries or ():
        path=Path(row["mobility"]).resolve()
        sha=checksum(path)
        content=digest(eval_inputs.read_trace(path))
        family=row.get("family_id",ORIGINAL_FAMILY if phase=="development" else None)
        starts=row["starts"]
        if (not isinstance(family,str) or not family.strip() or not starts or
                any(not math.isfinite(x) or x<0 for x in starts) or len(set(starts))!=len(starts)):
            raise ValueError("three-arm source must have a family_id and unique finite start times")
        family=family.strip().casefold()
        if family in families or sha in hashes or content in contents:
            raise ValueError("repeated trace family or trace content cannot be counted as independent")
        if phase=="formal" and (sha==original_sha or content==original_content or family==ORIGINAL_FAMILY):
            raise ValueError("the original development family is excluded from formal testing")
        if phase=="development" and (sha!=original_sha or family!=ORIGINAL_FAMILY):
            raise ValueError("the development pilot uses only the original development trace")
        entries.append(dict(mobility=str(path),starts=starts,cluster_id=family))
        families.add(family);hashes.add(sha);contents.add(content)
    if phase=="development" and (len(entries)!=1 or len(entries[0]["starts"])!=1 or len(seeds)!=1):
        raise ValueError("the development pilot uses one trace window and one RNG run")
    if phase=="formal" and len(entries)<2:
        raise ValueError("formal testing requires at least two independently sourced trace families")
    points=[]
    for alpha in exponents:
        params={**BASE,"exponent":alpha,"channel":channel}
        for arm in THREE_ARM_ORDER:
            points.append(([params,gate,"cost" if arm=="O" else "fixed",arm],[]))
    design=dict(kind="three_arm_one_switch_v1",phase=phase,exponents=exponents,points=points,
                scheduled_to_round=3,scheduled_target_rule="lexically_last_non_initial_committee_member",
                online_rule="native_cost_at_most_one_switch_request",online_max_switch_requests=1,
                original_source_sha256=original_sha,original_family_id=ORIGINAL_FAMILY,
                source_independence="family_id is externally supplied; distinct hashes are necessary, not proof of independence")
    return make_plan(out,entries,["three_arm"],gate,exponents[1],seeds,channel=channel,diagnostic=design)


def checked_plan(path,check_code=True):
    path=Path(path).resolve();plan=load(path)
    claimed=plan.pop("plan_sha256",None)
    if plan.get("schema")!=SCHEMA or claimed!=digest(plan):
        raise ValueError("invalid or modified frozen experiment plan")
    plan["plan_sha256"]=claimed
    if check_code and plan["source_code_sha256"]!=frozen_sources():
        raise ValueError("code changed after freezing the design; create a new plan")
    return path.parent,plan

def case_signature(case,plan):
    return digest([plan["plan_sha256"],case])

def verify_input(root,case):
    inp=root/case["input_dir"];mob=root/case["mobility"]
    if checksum(inp/"stage97_input.json")!=case["input_meta_sha256"] or checksum(mob)!=case["mobility_sha256"]:
        raise ValueError("derived mobility/input metadata changed after plan")
    eval_inputs.validate(inp,mob)
    return inp,mob

def native_case(root,plan,case,ns3,info,replace):
    inp,mob=verify_input(root,case)
    dest=root/"runs"/case["case_id"]
    gate=int(case["gate"]);h=min(300,gate)
    options={**plan["protocol"]}
    if "max_switch_requests" in case:
        options["max_switch_requests"]=case["max_switch_requests"]
    return native.run(ns3,inp,mob,dest,mode=case["mode"],
            rng_run=case["rng_run"],shadow_seed=case["rng_run"],
            channel_model=case["params"]["channel"],
            path_loss_exponent=case["params"]["exponent"],
            selector_switch_bytes=gate-h,selector_hysteresis_bytes=h,
            selector_gain_multiplier_bytes=24000,policy_seed=case["policy_seed"],
            leader_plan=case["leader_plan"],build_info=info,replace=replace,
            **options)

def execute(path,ns3,replace=False,retry_failed=False,limit=None,only=None):
    root,plan=checked_plan(path)
    ns3=Path(ns3).resolve()
    selected=[c for c in plan["cases"] if only is None or
              ((c["leader_plan"] is not None)==(only=="oracle"))]
    pending=[]
    for c in selected:
        dest=root/"runs"/c["case_id"];record=dest/"case_record.json"
        if record.exists():
            done=load(record)
            if done.get("case_signature")!=case_signature(c,plan):
                raise ValueError("case belongs to a different frozen design")
            if done.get("status") in (ONLINE,FORCED):continue
        if dest.exists() and any(dest.iterdir()):
            if not retry_failed:continue
            failed=root/"failed"/(c["case_id"]+"_"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f"))
            failed.parent.mkdir(parents=True,exist_ok=True);shutil.move(str(dest),str(failed))
        pending.append(c)
    if limit is not None:pending=pending[:limit]
    if not pending:return dict(pending=0,attempted=0)
    # Compile exactly once; native.run still checks source and binary hashes.
    info=native.build(ns3,root/"build_logs",replace=replace)
    successes=0
    for i,c in enumerate(pending,1):
        dest=root/"runs"/c["case_id"]
        rec=dict(case_id=c["case_id"],case_signature=case_signature(c,plan))
        try:
            result=native_case(root,plan,c,ns3,info,replace)
            rec.update(status=result["status"],
                study_sha256=checksum(dest/"study_result.json"),
                audit_sha256=checksum(dest/"native"/"stage982_strict_summary.json"),
                run_record_sha256=checksum(dest/"native"/"stage982_run_record.json"))
            successes+=1
        except Exception as exc:
            rec.update(status="NO_NATIVE_RESULT",error=str(exc))
        dump(dest/"case_record.json",rec)
        print(f"[{i}/{len(pending)}] {c['case_id']} {c['mode']} {rec['status']}",flush=True)
    return dict(attempted=len(pending),audited=successes,failed=len(pending)-successes)

def fingerprint(native_dir,round_idx):
    """Hash same-prefix signed TX/RX/local events before the next decision.

    Compare signatures, exact timestamps and endpoints, not simulator scores.
    Exclude future role prepare and verification after the comparison cut.
    """
    rows=csv_rows(native_dir/"round_outcomes.csv")
    start=float(next(x for x in rows if int(x["round"])==round_idx)["round_start_s"])
    cut=start+(.455 if round_idx<3 else
               float(next(x for x in rows if int(x["round"])==round_idx)["deadline_s"])-start)
    material=[]
    for filename,field in (("tx_messages.csv","time_s"),("rx_messages.csv","verified_s"),
                           ("local_messages.csv","ready_s")):
        entries=[r for r in csv_rows(native_dir/filename)
                 if int(r["round"])<=round_idx and float(r[field])<=cut+1e-6]
        # Compare full rows. IDs are deterministic within a common history.
        material.append([filename,entries])
    return digest(material)

def measured(root,plan,case,reaudit=True,decision_trace=None):
    """Return verified metrics or fail. No rejected or missing arm is a zero."""
    dest=root/"runs"/case["case_id"];nd=dest/"native"
    inp,mob=verify_input(root,case)
    rec=load(dest/"case_record.json")
    expected=FORCED if case["leader_plan"] else ONLINE
    if rec.get("case_signature")!=case_signature(case,plan) or rec.get("status")!=expected:
        raise ValueError("missing or non-audited arm")
    for filename,key in (("study_result.json","study_sha256"),
         ("native/stage982_strict_summary.json","audit_sha256"),
         ("native/stage982_run_record.json","run_record_sha256")):
        if checksum(dest/filename)!=rec[key]:raise ValueError("result provenance changed: "+filename)
    att=load(nd/"stage982_run_record.json");cfg=att["config"]
    gate=int(case["gate"])
    checks=dict(mode=case["mode"],path_loss_exponent=case["params"]["exponent"],
        channel_model=case["params"]["channel"],shadow_seed=case["rng_run"],
        policy_seed=case["policy_seed"],leader_plan=case["leader_plan"],
        fleet_size=case["params"]["n"],state_quorum=case["state_quorum"],
        collection_ms=case["params"]["freeze"],deadline_ms=case["params"]["deadline"],
        selector_switch_bytes=gate-min(300,gate),selector_hysteresis_bytes=min(300,gate),
        selector_gain_multiplier_bytes=24000)
    if "max_switch_requests" in case:
        checks["max_switch_requests"]=case["max_switch_requests"]
    if any(cfg.get(k)!=v for k,v in checks.items()) or att["rng_run"]!=case["rng_run"]:
        raise ValueError("native parameters differ from frozen case")
    for k,v in plan["protocol"].items():
        key={"sign_us":"sign_us_assumed","verify_us":"verify_us_assumed"}.get(k,k)
        if k=="radio_seed":
            if att.get(k)!=v:raise ValueError("radio seed mismatch")
        elif cfg.get(key)!=v:raise ValueError("unpaired protocol parameter: "+key)
    details=load(nd/"stage982_strict_summary.json")
    if reaudit:
        rebuilt=audit(inp,mob,nd,save=False,decision_trace=decision_trace)
        if rebuilt!=details:raise ValueError("independent re-audit differs from recorded audit")
    if details.get("verdict")!=expected:raise ValueError("bad audit verdict")
    rr=details["round_details"]
    if len(rr)!=4 or [r["round"] for r in rr]!=list(range(4)):raise ValueError("incomplete rounds")
    # Byte accounting uses actual accepted SendTo fragments and charged
    # preflight submissions. Do not call these PHY airtime or on-air bytes.
    raw=load(nd/"native_run.json")
    tx_rows=csv_rows(nd/"tx_fragments.csv")
    app=sum(int(r["app_wire_bytes"]) for r in tx_rows)
    pre=sum(int(r["udp_payload_bytes"]) for r in csv_rows(nd/"initialization_events.csv")
            if r["direction"]=="TX" and r["status"]=="SUBMITTED")
    if app!=raw["app_fragment_tx_bytes"] or pre!=raw["stage94_probe_udp_tx_bytes"]:
        raise ValueError("socket-byte totals differ from fragment/preflight logs")
    n=case["params"]["n"];q=case["state_quorum"];d=case["params"]["deadline"]
    successes=sum(int(r["timely_certified_ack"]) for r in rr)
    switches=sum(rr[i]["leader"]!=rr[i-1]["leader"] for i in range(1,4))
    metrics=dict(certification=100*successes/4,
        collection=100*statistics.mean(r["verified_timely_states"]/n for r in rr),
        quorum=100*statistics.mean(r["verified_timely_states"]>=q for r in rr),
        capped_delay=statistics.mean(r["latency_ms"] if r["timely_certified_ack"] else d for r in rr),
        bytes_per_round=(app+pre)/4,
        switch_rate=100*switches/3,
        installed=100*statistics.mean(r["activation_delivered_vehicles"]/n for r in rr),
        bytes_per_success=(app+pre)/successes if successes else None,
        success_count=successes,rounds=4,actual_switches=switches)
    # A valid switch decision is not a guarantee its new config was delivered.
    return metrics,rr,nd

def oracle_for_condition(paths):
    """Strict exact finite-horizon oracle from all 64 audited continuations.

    An observed path maximum is not a proof for other initial leaders,
    longer horizons, different committee or channel. Refuse inconsistent
    common-prefix evidence, rather than report the fixed-arm union as a bound.
    """
    if not paths:return None
    expected=paths[0]["case"]["committee"]
    initial=paths[0]["case"]["initial_leader"]
    universe={(initial,*tail) for tail in itertools.product(expected,repeat=3)}
    observed={}
    prefixes={}
    for row in paths:
        path=tuple(row["case"]["leader_plan"])
        if path in observed or path not in universe:return None
        rr=row["rounds"];nd=row["native"]
        if tuple(x["leader"] for x in rr)!=path:return None
        for i in range(4):
            key=path[:i+1]
            proof=fingerprint(nd,i)
            if key in prefixes and prefixes[key]!=proof:return None
            prefixes[key]=proof
        observed[path]=row
    if set(observed)!=universe:return None
    maximum=max(row["metrics"]["success_count"] for row in observed.values())
    fixed=observed[(initial,)*4]["metrics"]["success_count"]
    return dict(maximum=maximum,fixed=fixed,paths=observed,prefixes=prefixes)

def add_opportunity_metrics(record,oracle):
    if not oracle:return False
    rr=record["rounds"];path=tuple(r["leader"] for r in rr);nd=record["native"]
    # Online and forced executions must actually have identical history under
    # the same actions. Pinned random streams alone are not sufficient.
    if path not in oracle["paths"]:return False
    for i in range(4):
        if fingerprint(nd,i)!=oracle["prefixes"][path[:i+1]]:return False
    beneficial=harmful=neutral=0
    for i in range(1,4):
        if path[i]==path[i-1]:continue
        prefix=path[:i]
        # Same-history alternative: stay this round, arbitrary fixed suffix.
        stay=next(row for seq,row in oracle["paths"].items()
                  if seq[:i+1]==prefix+(path[i-1],))
        actual=int(rr[i]["timely_certified_ack"])
        counter=int(stay["rounds"][i]["timely_certified_ack"])
        beneficial+=actual>counter;harmful+=actual<counter;neutral+=actual==counter
    m=record["metrics"]
    m["beneficial_decisions"]=100*beneficial/3
    m["harmful_decisions"]=100*harmful/3
    m["neutral_switch_decisions"]=100*neutral/3
    m["oracle_gap"]=25*(oracle["maximum"]-m["success_count"])
    m["oracle_rate"]=25*oracle["maximum"]
    m["opportunity_utilization"]=(100*(m["success_count"]-oracle["fixed"])/
             (oracle["maximum"]-oracle["fixed"]) if oracle["maximum"]>oracle["fixed"] else None)
    return True

def mean_ci(values,seed=573,nboot=1000):
    """Trace-cluster mean and nonparametric cluster bootstrap CI."""
    clusters=list(values.values())
    if not clusters:return None,None,None
    averages=[statistics.mean(v) for v in clusters]
    mean=statistics.mean(averages)
    if len(averages)<2:return mean,None,None
    rng=random.Random(seed)
    draws=sorted(statistics.mean(rng.choices(averages,k=len(averages))) for _ in range(nboot))
    return mean,draws[math.floor(.025*nboot)],draws[min(nboot-1,math.ceil(.975*nboot)-1)]

def aggregate_three_arm(root,plan):
    """仅从重审通过的完整 F/S/O 三元组计算配对差。"""
    design=plan["diagnostic_design"]
    planned=defaultdict(dict)
    for case in plan["cases"]:
        arms=planned[case["condition_id"]]
        arm=case.get("arm")
        if arm not in THREE_ARM_ORDER or arm in arms:
            raise ValueError("invalid three-arm case group")
        arms[arm]=case
    expected={(e["episode_id"],rng,alpha) for e in plan["episodes"]
              for rng in plan["seeds"] for alpha in design["exponents"]}
    seen=set();attempts=[];run_rows=[];pairs=[]
    contrasts=(("S-F","S","F"),("O-F","O","F"),("O-S","O","S"))
    metrics=("success_count","certification","bytes_per_round","installed",
             "collection","quorum","capped_delay")
    for condition,arms in planned.items():
        if set(arms)!=set(THREE_ARM_ORDER):raise ValueError("incomplete frozen three-arm block")
        fixed=arms["F"]
        alpha=fixed["params"]["exponent"]
        keys=fixed["episode_id"],fixed["rng_run"],alpha
        if keys not in expected or keys in seen:raise ValueError("invalid frozen three-arm coverage")
        seen.add(keys)
        pair=dict(condition_id=condition,episode_id=fixed["episode_id"],
                  cluster_id=fixed["cluster_id"],rng_run=fixed["rng_run"],exponent=alpha)
        matching=("episode_id","cluster_id","params","gate","rng_run","policy_seed", "input_dir",
                  "input_meta_sha256","mobility","mobility_sha256","initial_leader","committee","state_quorum")
        data={}
        for arm in THREE_ARM_ORDER:
            case=arms[arm]
            path=scheduled_leader_plan(fixed) if arm=="S" else None
            if (any(case[k]!=fixed[k] for k in matching) or case["leader_plan"]!=path or
                case["mode"]!=("cost" if arm=="O" else "fixed") or
                case.get("max_switch_requests")!=(1 if arm=="O" else None)):
                raise ValueError("nonpaired or incorrectly configured frozen three-arm case")
            info=dict(**pair,arm=arm,case_id=case["case_id"])
            try:
                trace=[]
                m,rr,_=measured(root,plan,case,reaudit=True,decision_trace=trace)
                leaders=[r["leader"] for r in rr]
                changes=[r for r in range(1,4) if leaders[r]!=leaders[r-1]]
                if ([d["to_round"] for d in trace]!=[1,2,3] or
                    any((d["current"],d["chosen"])!=(leaders[i],leaders[i+1]) for i,d in enumerate(trace)) or
                    leaders[0]!=case["initial_leader"] or
                    (arm=="F" and changes) or (arm=="S" and leaders!=path) or
                    (arm=="O" and len(changes)>1)):
                    raise ValueError("audited role path violates the three-arm design")
                request=changes[0] if changes else None
                activation=rr[request]["activation_delivered_vehicles"] if request is not None else None
                row=dict(**info,**m,role_path=";".join(leaders),
                         role_change_requests=len(changes),request_to_round=request,
                         request_target=(leaders[request] if request is not None else None),
                         request_round_installed_vehicles=activation)
                run_rows.append(row);data[arm]=row
                status=FORCED if arm=="S" else ONLINE;error=""
            except Exception as exc:
                dest=root/"runs"/case["case_id"]
                status="NO_NATIVE_RESULT" if dest.exists() else "NOT_RUN";error=str(exc)
            attempts.append(dict(**info,status=status,error=error))
        if not all(a in data for a in THREE_ARM_ORDER):continue
        for arm,row in data.items():
            pair.update({f"{arm}_{k}":row[k] for k in (*metrics,"role_path","role_change_requests",
                         "request_to_round","request_target","request_round_installed_vehicles")})
        for label,lhs,rhs in contrasts:
            pair.update({f"{label}_{k}":data[lhs][k]-data[rhs][k] for k in metrics})
        pairs.append(pair)
    if seen!=expected:raise ValueError("missing frozen three-arm blocks")
    report=root/"summary";report.mkdir(exist_ok=True)
    write_rows(report/"attempts.csv",attempts)
    write_rows(report/"run_metrics.csv",run_rows)
    write_rows(report/"three_arm_pairs.csv",pairs)
    coverage=[];estimates=[]
    for alpha in design["exponents"]:
        intended=sum(x[2]==alpha for x in expected)
        eligible=[p for p in pairs if p["exponent"]==alpha]
        cluster_count=len({p["cluster_id"] for p in eligible})
        coverage.append(dict(exponent=alpha,planned_pairs=intended,complete_pairs=len(eligible),
                             complete_clusters=cluster_count))
        for label,_,_ in contrasts:
            for metric in metrics:
                clusters=defaultdict(list)
                for p in eligible:clusters[p["cluster_id"]].append(p[f"{label}_{metric}"])
                if design["phase"]=="formal" and len(pairs)!=len(expected):clusters.clear()
                avg,lo,hi=mean_ci(clusters)
                estimates.append(dict(exponent=alpha,contrast=label,metric=metric,mean=avg,
                    ci_low=lo,ci_high=hi,complete_pairs=len(eligible),complete_clusters=cluster_count))
    write_rows(report/"paired_coverage.csv",coverage)
    write_rows(report/"three_arm_contrasts.csv",estimates)
    result=dict(plan_sha256=plan["plan_sha256"],design=design["kind"],phase=design["phase"],
        planned=len(attempts),audited_online=sum(r["status"]==ONLINE for r in attempts),
        audited_scheduled=sum(r["status"]==FORCED for r in attempts),
        incomplete=len(attempts)-len(run_rows),planned_pairs=len(expected),complete_pairs=len(pairs),
        trace_clusters=len({e["cluster_id"] for e in plan["episodes"]}),reaudited=True,
        note="Complete-block paired differences; a role-change request is not successful installation. "
             "The scheduled arm is one prespecified path, not an oracle. Development is descriptive only.")
    dump(report/"summary.json",result)
    return result


def aggregate(path,reaudit=True):
    root,plan=checked_plan(path)
    if plan.get("diagnostic_design",{}).get("kind")=="three_arm_one_switch_v1":
        if not reaudit:raise ValueError("three-arm analysis always requires independent re-audit")
        return aggregate_three_arm(root,plan)
    attempted=[];valid=[];oracle_paths=defaultdict(list)
    for case in plan["cases"]:
        status="NOT_RUN";error=""
        try:
            m,rr,nd=measured(root,plan,case,reaudit)
            item=dict(case=case,metrics=m,rounds=rr,native=nd)
            if case["leader_plan"]:oracle_paths[case["condition_id"]].append(item);status=FORCED
            else:valid.append(item);status=ONLINE
        except Exception as exc:
            record=root/"runs"/case["case_id"]/"case_record.json"
            status="NO_NATIVE_RESULT" if record.exists() or record.parent.exists() else "NOT_RUN"
            error=str(exc)
        attempted.append(dict(case_id=case["case_id"],condition_id=case["condition_id"],
            episode_id=case["episode_id"],mode=case["mode"],gate=case["gate"],
            forced=bool(case["leader_plan"]),status=status,error=error))
    oracles={}
    oracle_rows=[]
    expected_conditions={c["condition_id"] for c in plan["cases"] if c["leader_plan"]}
    for cid in sorted(expected_conditions):
        o=oracle_for_condition(oracle_paths[cid])
        oracle_rows.append(dict(condition_id=cid,audited_paths=len(oracle_paths[cid]),
            oracle_available=bool(o),maximum=o["maximum"] if o else None,
            fixed=o["fixed"] if o else None))
        if o:oracles[cid]=o
    for r in valid:add_opportunity_metrics(r,oracles.get(r["case"]["condition_id"]))
    # Strict complete-case pairing across algorithms AND every x on a given
    # sweep. No policy gets a favorable denominator from excluded audit arms.
    lookup={(r["case"]["case_id"]):r for r in valid}
    facet_expected=defaultdict(dict)
    for c in plan["cases"]:
        if c["leader_plan"]:continue
        for f in c["facets"]:
            block=(c["episode_id"],c["rng_run"])
            cell=(f["x"],c["mode"])
            k=(f["group"],f["axis"])
            facet_expected[k].setdefault(block,{})[cell]=c["case_id"]
    output=[];paired=[];run_metrics=[]
    for r in valid:
        c=r["case"]
        run_metrics.append(dict(case_id=c["case_id"],condition_id=c["condition_id"],
            episode_id=c["episode_id"],cluster_id=c["cluster_id"],mode=c["mode"],
            gate=c["gate"],rng_run=c["rng_run"],**c["params"],**r["metrics"]))
    for (group,axis),blocks in facet_expected.items():
        cells=set.union(*(set(z) for z in blocks.values()))
        complete={b:z for b,z in blocks.items() if set(z)==cells and all(cid in lookup for cid in z.values())}
        paired.append(dict(group=group,axis=axis,expected_blocks=len(blocks),
                           complete_blocks=len(complete),expected_cells_per_block=len(cells)))
        metrics=set()
        for z in complete.values():
            for cid in z.values():metrics.update(lookup[cid]["metrics"])
        for x,method in sorted(cells):
            for metric in sorted(metrics):
                # A metric with unavailable counterfactual or zero denominator
                # is NA. Use only blocks where every method and x has it.
                eligible={b:z for b,z in complete.items()
                    if all(lookup[cid]["metrics"].get(metric) is not None for cid in z.values())}
                cluster_values=defaultdict(list)
                for z in eligible.values():
                    row=lookup[z[(x,method)]]
                    cluster_values[row["case"]["cluster_id"]].append(row["metrics"][metric])
                avg,lo,hi=mean_ci(cluster_values)
                output.append(dict(group=group,axis=axis,x=x,method=method,metric=metric,
                    mean=avg,ci_low=lo,ci_high=hi,complete_blocks=len(eligible),
                    planned_blocks=len(blocks),clusters=len(cluster_values)))
    report=root/"summary";report.mkdir(exist_ok=True)
    write_rows(report/"attempts.csv",attempted)
    write_rows(report/"run_metrics.csv",run_metrics)
    write_rows(report/"paired_coverage.csv",paired)
    write_rows(report/"curve_data.csv",output)
    write_rows(report/"oracle_paths.csv",oracle_rows)
    result=dict(plan_sha256=plan["plan_sha256"],planned=len(attempted),audited_online=len(valid),
        audited_forced=sum(len(x) for x in oracle_paths.values()),verified_oracles=len(oracles),
        incomplete=sum(r["status"] not in (ONLINE,FORCED) for r in attempted),
        trace_clusters=len({e["cluster_id"] for e in plan["episodes"]}),
        curve_rows=len(output),reaudited=reaudit)
    dump(report/"summary.json",result)
    return result

# Each panel consumes actual measured values only. Missing panels are labeled;
# there are no artificial fallback lines or made-up comparison data.
PANELS = {
    "channel":[("exponent","certification","Timely certification (%)"),
        ("exponent","collection","State collection (%)"),
        ("exponent","quorum","State quorum attained (%)"),
        ("exponent","capped_delay","Capped completion delay (ms)"),
        ("exponent","bytes_per_round","Socket bytes / round"),
        ("exponent","switch_rate","Leader changes / decisions (%)")],
    "topology":[(a,"certification","Timely certification (%)") for a in ("n","spacing","speed")]+
        [(a,"bytes_per_round","Socket bytes / round") for a in ("n","spacing","speed")],
    "constraints":[(a,"certification","Timely certification (%)") for a in ("quorum_ratio","freeze","deadline")]+
        [(a,"bytes_per_round","Socket bytes / round") for a in ("quorum_ratio","freeze","deadline")],
    "ablation":[("gate","certification","Timely certification (%)"),
        ("gate","switch_rate","Leader changes / decisions (%)"),
        ("gate","beneficial_decisions","Beneficial changes / decisions (%)"),
        ("gate","harmful_decisions","Harmful changes / decisions (%)"),
        ("gate","opportunity_utilization","Opportunity utilization (%)"),
        ("gate","installed","Configuration installed (%)")],
}
X_LABELS=dict(exponent="Path-loss exponent",n="Fleet size (vehicles)",
              spacing="Spacing scale",speed="Speed scale",quorum_ratio="State quorum ratio",
              freeze="Freeze window (ms)",deadline="Certification deadline (ms)",
              gate="Virtual switch gate (B)")
def plot(path,allow_incomplete=False):
    root,plan=checked_plan(path)
    report=root/"summary";summary=load(report/"summary.json")
    if summary["plan_sha256"]!=plan["plan_sha256"] or not summary["reaudited"]:
        raise ValueError("plot requires a re-audited summary from the same frozen plan")
    if summary["incomplete"] and not allow_incomplete:
        raise ValueError("incomplete experiment; finish runs or explicitly use --allow-incomplete for diagnostic figures")
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    rows=csv_rows(report/"curve_data.csv")
    if not rows or not any(r.get("mean","") for r in rows):raise ValueError("no measured data to plot")
    dest=root/"figures";dest.mkdir(exist_ok=True)
    markers=["o","s","^","D","v","P","X","h"]
    lines=["-","--","-.",":","-","--","-.",":"]
    # In a paper the entire figure is a single 2x3 panel, shared legend.
    plt.rcParams.update({"font.family":"serif","font.size":9,"axes.labelsize":9,
                         "pdf.fonttype":42,"ps.fonttype":42})
    generated=[]
    for group,panels in PANELS.items():
        if group not in plan["groups"]:continue
        methods=ABLATIONS if group=="ablation" else METHODS
        fig,axes=plt.subplots(2,3,figsize=(10,5.4))
        legend={}
        for i,(ax,(axis,metric,ylabel)) in enumerate(zip(axes.flat,panels)):
            any_data=False
            for j,method in enumerate(methods):
                selected=sorted((r for r in rows if r.get("group")==group and r["axis"]==axis
                    and r["metric"]==metric and r["method"]==method and r["mean"]!=""),
                    key=lambda r:float(r["x"]))
                if not selected:continue
                x=[float(r["x"]) for r in selected];y=[float(r["mean"]) for r in selected]
                line,=ax.plot(x,y,marker=markers[j],linestyle=lines[j],markersize=3.3,
                              linewidth=1.25,label=LABELS[method])
                legend[method]=line;any_data=True
                if all(r["ci_low"]!="" and r["ci_high"]!="" for r in selected):
                    ax.fill_between(x,[float(r["ci_low"]) for r in selected],
                        [float(r["ci_high"]) for r in selected],alpha=.10,color=line.get_color())
            ax.set_xlabel(X_LABELS[axis]);ax.set_ylabel(ylabel)
            ax.set_title(f"({chr(97+i)})",loc="left",fontsize=9)
            ax.grid(alpha=.18,linestyle=":")
            if ylabel.endswith("(%)") and metric!="opportunity_utilization":ax.set_ylim(-3,103)
            if not any_data:
                ax.text(.5,.5,"No audited comparable data",transform=ax.transAxes,
                        ha="center",va="center",fontsize=8)
        if legend:
            fig.legend([legend[m] for m in methods if m in legend],
                       [LABELS[m] for m in methods if m in legend],
                       loc="upper center",ncol=min(4,len(legend)),frameon=False,
                       bbox_to_anchor=(.5,1.0),fontsize=8)
        # No CI when all episodes come from a single source trace.
        note="Diagnostic: incomplete experiment" if summary["incomplete"] else ""
        if summary["trace_clusters"]<2:
            note=(note+" | " if note else "")+"Single source trace; no independent-trace CI"
        if note:fig.text(.5,.008,note,ha="center",fontsize=8)
        fig.tight_layout(rect=(0,.035,1,.90))
        for ext in ("pdf","png"):
            filename=dest/f"tmc_{group}_2x3.{ext}"
            fig.savefig(filename,dpi=300,bbox_inches="tight")
            generated.append(str(filename))
        plt.close(fig)
    return generated

def mutate_evidence(folder,fault):
    """Inject ONE offline log/evidence fault into a disposable native copy."""
    if fault=="decision_score":
        f=folder/"online_decisions.csv";rows=csv_rows(f)
        rows[0]["old_score"]=str(float(rows[0]["old_score"])+.125);write_rows(f,rows)
    elif fault=="probe_denominator":
        f=folder/"probe_observations.csv";rows=csv_rows(f)
        rows[0]["opportunities"]=str(int(rows[0]["opportunities"])+1);write_rows(f,rows)
    elif fault=="duplicate_rx":
        f=folder/"rx_messages.csv";rows=csv_rows(f)
        if not rows:raise LookupError("no RX record available for this fault")
        write_rows(f,rows+[rows[0]])
    elif fault=="bad_signature":
        # Re-hash the tampered signed TX so the Ed25519 verifier itself is reached.
        f=folder/"tx_messages.csv";rows=csv_rows(f)
        if not rows:raise LookupError("no TX record available for this fault")
        row=rows[0];packet=bytearray((folder/row["file"]).read_bytes())
        packet[-1]^=1
        sha=hashlib.sha256(packet).hexdigest()
        file=folder/"signed_payloads"/(sha+".bin")
        file.write_bytes(packet)
        row["sha256"]=sha;row["file"]="signed_payloads/"+file.name
        write_rows(f,rows)
    elif fault=="missing_signed_payload":
        rows=csv_rows(folder/"tx_messages.csv")
        if not rows:raise LookupError("no TX record available for this fault")
        (folder/rows[0]["file"]).unlink()
    elif fault=="channel_mismatch":
        f=folder/"native_run.json";row=load(f);row["path_loss_exponent"]+=.1;dump(f,row)
    else:raise ValueError("unknown fault")

def audit_study(path,max_runs=10):
    """Audit overhead and offline integrity checks, NOT a Byzantine radio trial."""
    root,plan=checked_plan(path)
    candidates=[]
    # Select fixed cases across fleet sizes and source episodes, independent
    # of their successful certification count.
    for c in sorted(plan["cases"],key=lambda x:(x["params"]["n"],x["episode_id"],x["case_id"])):
        if c["leader_plan"] or c["mode"]!="fixed":continue
        rec=root/"runs"/c["case_id"]/"case_record.json"
        if rec.exists() and load(rec).get("status")==ONLINE:candidates.append(c)
    by_size=defaultdict(list)
    for c in candidates:by_size[c["params"]["n"]].append(c)
    chosen=[]
    while len(chosen)<max_runs and any(by_size.values()):
        for n in sorted(by_size):
            if by_size[n] and len(chosen)<max_runs:chosen.append(by_size[n].pop(0))
    faults=("decision_score","probe_denominator","duplicate_rx","bad_signature",
            "missing_signed_payload","channel_mismatch")
    results=[]
    for c in chosen:
        inp,mob=verify_input(root,c);nd=root/"runs"/c["case_id"]/"native"
        measured(root,plan,c,reaudit=True)
        evidence_bytes=sum(f.stat().st_size for f in nd.rglob("*") if f.is_file()
            and (f.suffix in (".csv",".bin") or f.name=="stage982_run_record.json"))
        begin=time.perf_counter();accepted=audit(inp,mob,nd,save=False)
        elapsed=(time.perf_counter()-begin)*1000
        results.append(dict(case_id=c["case_id"],fleet_size=c["params"]["n"],fault="honest",
            expected="accept",accepted=accepted["verdict"]==ONLINE,detected=False,
            audit_wall_ms=elapsed,evidence_log_bytes=evidence_bytes,error=""))
        for fault in faults:
            with tempfile.TemporaryDirectory(prefix="macc_audit_") as td:
                copied=Path(td)/"native";shutil.copytree(nd,copied)
                try:mutate_evidence(copied,fault)
                except LookupError as exc:
                    results.append(dict(case_id=c["case_id"],fleet_size=c["params"]["n"],
                        fault=fault,expected="reject",accepted=None,detected=None,
                        audit_wall_ms=None,evidence_log_bytes=evidence_bytes,error=str(exc)))
                    continue
                begin=time.perf_counter()
                try:
                    audit(inp,mob,copied,save=False);ok=True;error=""
                except (ValueError,FileNotFoundError) as exc:ok=False;error=str(exc)
                results.append(dict(case_id=c["case_id"],fleet_size=c["params"]["n"],fault=fault,
                    expected="reject",accepted=ok,detected=not ok,
                    audit_wall_ms=(time.perf_counter()-begin)*1000,
                    evidence_log_bytes=evidence_bytes,error=error))
    if not results:raise ValueError("no audited native fixed arms available for the audit study")
    write_rows(root/"summary"/"audit_faults.csv",results)
    return dict(native_controls=len(chosen),injections=sum(r["fault"]!="honest" for r in results),
                detected=sum(r["detected"] is True for r in results),
                not_applicable=sum(r["detected"] is None for r in results),
                note="Offline integrity fault injection into genuine native logs; wall-clock timing on this host, not ECU performance.")


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    p=sub.add_parser("plan")
    source=p.add_mutually_exclusive_group(required=True)
    source.add_argument("--mobility",type=Path)
    source.add_argument("--trace-manifest",type=Path,
        help="JSON array of {mobility,starts,optional cluster_id}; paths relative to manifest")
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--starts",type=float,nargs="+",default=STARTS)
    p.add_argument("--groups",nargs="+",choices=[*AXES,"oracle"],default=list(AXES))
    p.add_argument("--seeds",type=int,nargs="+",default=[1,2,3])
    p.add_argument("--main-gate",type=int,default=1800)
    p.add_argument("--base-exponent",type=float,default=2.7)
    p.add_argument("--channel-model",choices=native.CHANNELS,default="baseline")
    p.add_argument("--quick",action="store_true",help="3 points per axis for pilot only")
    p.add_argument("--oracle",action="store_true",help="64 actual paths for each base episode/seed")
    p.add_argument("--committee-layout",action="store_true")
    t=sub.add_parser("plan-three-arm",help="冻结 F/S/O 三臂、无 oracle 的一次切换实验")
    t.add_argument("--out",type=Path,required=True)
    t.add_argument("--phase",choices=["development","formal"],default="development")
    origin=t.add_mutually_exclusive_group()
    origin.add_argument("--mobility",type=Path,default=ORIGINAL_TRACE)
    origin.add_argument("--trace-manifest",type=Path,
        help="正式轨迹 JSON 数组，各项包含 mobility（相对清单路径）、starts 和独立来源 family_id")
    t.add_argument("--starts",type=float,nargs="+",default=[STARTS[0]])
    t.add_argument("--seeds",type=int,nargs="+",default=[1])
    t.add_argument("--exponents",type=float,nargs=3,default=THREE_ARM_EXPONENTS)
    t.add_argument("--main-gate",type=int,default=1800)
    t.add_argument("--channel-model",choices=native.CHANNELS,default="baseline")
    r=sub.add_parser("run");r.add_argument("--plan",type=Path,required=True)
    r.add_argument("--ns3-dir",type=Path,required=True);r.add_argument("--replace",action="store_true")
    r.add_argument("--retry-failed",action="store_true");r.add_argument("--limit",type=int)
    r.add_argument("--only",choices=["online","oracle"])
    s=sub.add_parser("summarize");s.add_argument("--plan",type=Path,required=True)
    s.add_argument("--no-reaudit",action="store_true",help="diagnostic only; plot will refuse")
    a=sub.add_parser("audit-study");a.add_argument("--plan",type=Path,required=True)
    a.add_argument("--max-runs",type=int,default=10)
    f=sub.add_parser("plot");f.add_argument("--plan",type=Path,required=True)
    f.add_argument("--allow-incomplete",action="store_true")
    args=parser.parse_args(argv)
    if args.action=="plan":
        if not 0<=args.main_gate<=1800 or not 1.5<=args.base_exponent<=5 or min(args.seeds)<1:
            parser.error("invalid gate/exponent/RNG run")
        if args.trace_manifest:
            entries=load(args.trace_manifest)
            for entry in entries:entry["mobility"]=str((args.trace_manifest.parent/entry["mobility"]).resolve())
        else:entries=[dict(mobility=str(args.mobility),starts=args.starts)]
        plan=make_plan(args.out,entries,args.groups,args.main_gate,args.base_exponent,args.seeds,
                       args.quick,args.oracle,args.committee_layout,args.channel_model)
        print(json.dumps({"plan":str(args.out/"plan.json"),"cases":len(plan["cases"]),
            "forced_paths":sum(bool(c["leader_plan"]) for c in plan["cases"]),
            "source_trace_clusters":len({e["cluster_id"] for e in plan["episodes"]})},indent=2))
    elif args.action=="plan-three-arm":
        if args.phase=="formal" and not args.trace_manifest:
            parser.error("formal three-arm plans require --trace-manifest")
        if args.trace_manifest:
            entries=load(args.trace_manifest)
            for entry in entries:entry["mobility"]=str((args.trace_manifest.parent/entry["mobility"]).resolve())
        else:entries=[dict(mobility=args.mobility,starts=args.starts)]
        try:
            plan=make_three_arm_plan(args.out,entries,phase=args.phase,gate=args.main_gate,
                                     exponents=args.exponents,seeds=args.seeds,channel=args.channel_model)
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(dict(plan=str(args.out/"plan.json"),phase=args.phase,
                              cases=len(plan["cases"]),paired_blocks=len(plan["cases"])//3),indent=2))
    elif args.action=="run":print(json.dumps(execute(args.plan,args.ns3_dir,args.replace,
                   args.retry_failed,args.limit,args.only),indent=2))
    elif args.action=="summarize":print(json.dumps(aggregate(args.plan,not args.no_reaudit),indent=2))
    elif args.action=="audit-study":print(json.dumps(audit_study(args.plan,args.max_runs),indent=2))
    else:print("\n".join(plot(args.plan,args.allow_incomplete)))

if __name__=="__main__":main()
