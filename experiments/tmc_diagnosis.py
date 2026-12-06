#!/usr/bin/env python3
"""Stage 9.8.2 phase II: native gate sweep and common-history diagnosis.

Requires the TMC v0.1 supplement. Uses the original protocol, the strict
signed-event auditor, and the same mobility/PHY/RNG controls. No generated
radio results. The diagnostic outputs are never used as online features.
"""
from __future__ import annotations
import argparse
import itertools
import json
import math
import random
import statistics
from collections import Counter, defaultdict
from pathlib import Path

import tmc_supplement as v1

EXPONENTS=(2.65,2.70,2.75,2.80)
GATES=(0,300,600,900,1200,1500,1800)
BASELINES=("fixed","random","distance","probe","score")
GATED=("cost","opportunity","cost_no_residency","opportunity_no_residency")
LABELS={**v1.LABELS,"cost_no_residency":"Cost w/o residency",
        "opportunity_no_residency":"Opportunity w/o residency"}
DESIGN="macc_tmc_phase2_diagnosis_v1"
FEATURES=("score","probe_smoothed","latest_probe_ratio","geometry_score")
CAUSES=("exploited","unavailable","ranking","residency","gate","other_miss",
        "stay_feasible","all_actions_fail")
# All rates use observed numerators and denominators, not guessed values.
METRICS={
    "certification":("success_count","rounds",100.),
    "collection":("state_sum","state_slots",100.),
    "switch_rate":("actual_switches","decisions",100.),
    "bytes_per_round":("socket_bytes","rounds",1.),
    "bytes_per_success":("socket_bytes","success_count",1.),
    "capped_delay":("delay_sum","rounds",1.),
    "post_quorum_success":("success_count","quorum_rounds",100.),
    "gate_block":("block_gate","decisions",100.),
    "residency_block":("block_residency","decisions",100.),
    "ranking_block":("block_ranking","decisions",100.),
    "no_alternative":("block_unavailable","decisions",100.),
    "beneficial":("cause_exploited","decisions",100.),
    "harmful":("harmful","decisions",100.),
    "opportunity_rate":("opportunities","decisions",100.),
    "opportunity_recall":("cause_exploited","opportunities",100.),
    "unavailable_miss":("cause_unavailable","opportunities",100.),
    "ranking_miss":("cause_ranking","opportunities",100.),
    "gate_miss":("cause_gate","opportunities",100.),
    "residency_miss":("cause_residency","opportunities",100.),
    "other_miss":("cause_other_miss","opportunities",100.),
    "all_actions_fail":("cause_all_actions_fail","decisions",100.),
    "oracle_gap":("oracle_gap_count","rounds",100.),
    "oracle_rate":("oracle_success_count","rounds",100.),
    "observed_gain":("gain_over_fixed","rounds",100.),
    "opportunity_utilization":("gain_over_fixed","oracle_gain_count",100.),
}
ONLINE_METRICS=tuple(list(METRICS)[:11])
CAUSAL_METRICS=tuple(k for k in METRICS if k not in ONLINE_METRICS)


def design(exponents,gates,channel):
    raw_exponents=list(exponents);raw_gates=list(gates)
    exponents=sorted(set(float(x) for x in raw_exponents))
    gates=sorted(set(int(g) for g in raw_gates))
    if len(exponents)!=len(raw_exponents) or len(gates)!=len(raw_gates):
        raise ValueError("duplicate exponent or gate")
    if any(int(g)!=g for g in raw_gates):raise ValueError("gate must be an integer")
    if not exponents or any(not 1.5<=x<=5 for x in exponents):
        raise ValueError("bad exponent grid")
    if not gates or any(not 0<=g<=1800 for g in gates):
        raise ValueError("bad gate grid")
    points=[]
    for alpha in exponents:
        params={**v1.BASE,"exponent":alpha,"channel":channel}
        for method in BASELINES:
            # One real baseline run per condition; reused as a reference at
            # every gate (the gate is not an input to these decisions).
            points.append(([dict(params),1800,method],[]))
        for method,g in itertools.product(GATED,gates):
            points.append(([dict(params),g,method],[]))
    return dict(schema=DESIGN,exponents=exponents,gates=gates,
                methods=list(BASELINES+GATED),oracle_exponents=exponents,
                driver_sha256=v1.checksum(Path(__file__)),points=points)


def make_plan(out,entries,exponents=EXPONENTS,gates=GATES,seeds=(1,),channel="baseline"):
    spec=design(exponents,gates,channel)
    return v1.make_plan(out,entries,["diagnosis"],1800,spec["exponents"][0],
                        list(seeds),oracle=True,channel=channel,diagnostic=spec)


def checked(path):
    root,p=v1.checked_plan(path)
    spec=p.get("diagnostic_design",{})
    if spec.get("schema")!=DESIGN or spec.get("driver_sha256")!=v1.checksum(Path(__file__)):
        raise ValueError("not a frozen phase-II design, or diagnostic code changed")
    return root,p


def prefix_hashes(nd):
    """Evidence consistency, not a snapshot of all internal simulator state.

    Include signed TX/RX/local, fragment events, initialisation and native
    PHY observations. Exclude policy-specific decision records. A decision
    at +455 ms does not yet send the next prepare (positive signing delay).
    """
    outcomes=v1.csv_rows(nd/"round_outcomes.csv")
    if sorted(int(x["round"]) for x in outcomes)!=list(range(4)):
        raise ValueError("invalid outcome history")
    outcomes=sorted(outcomes,key=lambda r:int(r["round"]))
    cuts=[float(r["round_start_s"])+.455 if i<3 else float(r["deadline_s"])
          for i,r in enumerate(outcomes)]
    specs=[("tx_messages.csv","time_s",True),
           ("rx_messages.csv","verified_s",True),
           ("local_messages.csv","ready_s",True),
           ("tx_fragments.csv","time_s",False),
           ("rx_fragments.csv","time_s",False),
           ("evidence_frames_tx.csv","time_s",True),
           ("evidence_frames_rx.csv","time_s",True),
           ("initialization_events.csv","time_s",False),
           ("phy_frames.csv","time_s",False)]
    material=[[] for _ in cuts]
    for filename,clock,has_round in specs:
        rows=v1.csv_rows(nd/filename) # missing required evidence fails closed
        for i,cut in enumerate(cuts):
            selected=[r for r in rows if float(r[clock])<=cut+1e-6
                      and (not has_round or int(r["round"])<=i)]
            material[i].append([filename,selected])
    return tuple(v1.digest(x) for x in material)


def path_oracle(items,expected_committee,initial):
    """All 64 paths must exist, have the same build, and agree at prefixes."""
    universe={(initial,*tail) for tail in itertools.product(expected_committee,repeat=3)}
    paths={};prefixes={};binaries=set()
    for item in items:
        seq=tuple(item["case"]["leader_plan"])
        if seq not in universe or seq in paths:
            raise ValueError("duplicate or invalid forced path")
        if tuple(r["leader"] for r in item["rounds"])!=seq:
            raise ValueError("forced path differs from authenticated runtime roles")
        binaries.add(item["binary"])
        if len(item["hashes"])!=4:raise ValueError("missing prefix evidence")
        for i,proof in enumerate(item["hashes"]):
            prefix=seq[:i+1]
            if prefix in prefixes and prefixes[prefix]!=proof:
                raise ValueError("same-prefix evidence mismatch")
            prefixes[prefix]=proof
        paths[seq]=item
    if set(paths)!=universe:raise ValueError(f"missing paths: {len(paths)}/64")
    if len(binaries)!=1:raise ValueError("multiple native binaries within oracle condition")
    # Every continuation is actually executed; no predicted outcomes.
    max_success=max(x["counts"]["success_count"] for x in paths.values())
    fixed=paths[(initial,)*4]["counts"]["success_count"]
    return dict(paths=paths,prefixes=prefixes,binary=next(iter(binaries)),
                maximum=max_success,fixed=fixed)


def action_outcomes(oracle,prefix,committee):
    """Counterfactual outcomes in next round, plus best finite suffix."""
    r=len(prefix)
    actions={}
    for u in committee:
        branch=[x for seq,x in oracle["paths"].items() if seq[:r+1]==prefix+(u,)]
        if not branch:raise ValueError("no branch for candidate")
        states={x["rounds"][r]["verified_timely_states"] for x in branch}
        results={int(x["rounds"][r]["timely_certified_ack"]) for x in branch}
        if len(states)!=1 or len(results)!=1:
            raise ValueError("suffix changed immediate outcome")
        actions[u]=dict(success=next(iter(results)),states=next(iter(states)),
                        suffix_max=max(sum(int(rr["timely_certified_ack"])
                                           for rr in x["rounds"][r:]) for x in branch))
    return actions


def classify(trace,actions):
    """Exclusive explanation of a *one-step* opportunity, not a global cause.

    If more than one constraint applies, use availability -> ranking ->
    residency -> gate, and separately export the underlying flags.
    """
    current,chosen,best=(trace[k] for k in ("current","chosen","best"))
    stay=actions[current]["success"];actual=actions[chosen]["success"]
    winners={u for u,a in actions.items() if u!=current and a["success"]}
    available={x["candidate"] for x in trace["candidates"] if x["available"]}
    potential=not stay and bool(winners)
    if stay:reason="stay_feasible"
    elif not winners:reason="all_actions_fail"
    elif actual:reason="exploited"
    elif not winners&available:reason="unavailable"
    elif best not in winners:reason="ranking"
    elif trace["blocked_by"]=="residency":reason="residency"
    elif trace["blocked_by"]=="break_even":reason="gate"
    else:reason="other_miss"
    return dict(cause=reason,opportunity=int(potential),
                beneficial=int(actual>stay),harmful=int(actual<stay),
                neutral_switch=int(chosen!=current and actual==stay),
                stay_success=stay,actual_success=actual,
                successful_alternatives=len(winners),
                available_successful_alternatives=len(winners&available),
                best_success=actions[best]["success"],
                immediate_regret=max(a["success"] for a in actions.values())-actual,
                suffix_regret=max(a["suffix_max"] for a in actions.values())-actions[chosen]["suffix_max"])


def native_counts(case,m,rr,traces):
    if len(traces)!=3 or [d["to_round"] for d in traces]!=[1,2,3]:
        raise ValueError("incomplete audited decision trace")
    blocks=Counter(d["blocked_by"] for d in traces)
    n=case["params"]["n"];q=case["state_quorum"]
    return dict(success_count=m["success_count"],rounds=4,
        state_sum=sum(r["verified_timely_states"] for r in rr),state_slots=4*n,
        actual_switches=m["actual_switches"],decisions=3,
        socket_bytes=int(round(m["bytes_per_round"]*4)),
        delay_sum=m["capped_delay"]*4,
        quorum_rounds=sum(r["verified_timely_states"]>=q for r in rr),
        block_gate=blocks["break_even"],block_residency=blocks["residency"],
        block_ranking=blocks["not_better"],block_unavailable=blocks["no_available_alternative"])


def checked_measure(root,plan,case,causal=True):
    trace=[]
    m,rr,nd=v1.measured(root,plan,case,reaudit=True,decision_trace=trace)
    record=v1.load(nd/"stage982_run_record.json")
    expected_sources={p.name:v1.checksum(p) for p in v1.native.sources()}
    if record.get("source_sha256")!=expected_sources:
        raise ValueError("native source differs from the frozen phase-II code")
    counts=native_counts(case,m,rr,trace)
    return dict(case=case,rounds=rr,trace=trace,counts=counts,
                hashes=prefix_hashes(nd) if causal else (),
                binary=record["binary_sha256"])


def decision_analysis(item,oracle):
    seq=tuple(r["leader"] for r in item["rounds"])
    if (item["binary"]!=oracle["binary"] or seq not in oracle["paths"] or
        any(item["hashes"][i]!=oracle["prefixes"][seq[:i+1]] for i in range(4))):
        raise ValueError("online/forced action path or common history mismatch")
    c=item["case"]; counts=Counter();decisions=[];candidates=[];pairs=[]
    for trace in item["trace"]:
        r=trace["to_round"];prefix=seq[:r]
        actions=action_outcomes(oracle,prefix,c["committee"])
        outcome=classify(trace,actions)
        counts[outcome["cause"]]+=1
        counts["opportunities"]+=outcome["opportunity"]
        counts["harmful"]+=outcome["harmful"]
        counts["neutral_switches"]+=outcome["neutral_switch"]
        counts["immediate_regret"]+=outcome["immediate_regret"]
        key=dict(case_id=c["case_id"],condition_id=c["condition_id"],
                 episode_id=c["episode_id"],cluster_id=c["cluster_id"],
                 rng_run=c["rng_run"],exponent=c["params"]["exponent"],
                 mode=c["mode"],gate=c["gate"],to_round=r,
                 history=";".join(prefix))
        decisions.append({**key,**{k:v for k,v in trace.items() if k!="candidates"},**outcome})
        for feature in trace["candidates"]:
            u=feature["candidate"]
            candidates.append(dict(**key,**feature,actual_action=u==trace["chosen"],
                current_action=u==trace["current"],**actions[u]))
        # Feature comparison is within the SAME history and candidate pair.
        # Use exactly the same eligible pairs for all features; missing feature
        # values are not imputed and ties receive half credit.
        eligible=[a for a in trace["candidates"] if a["available"] and
                  all(a.get(f) is not None for f in FEATURES)]
        for a,b in itertools.combinations(eligible,2):
            ya=actions[a["candidate"]]["success"];yb=actions[b["candidate"]]["success"]
            if ya==yb:continue
            winner,loser=(a,b) if ya>yb else (b,a)
            row=dict(**key,winner=winner["candidate"],loser=loser["candidate"])
            for f in FEATURES:
                diff=winner[f]-loser[f]
                row[f]=1. if diff>1e-12 else 0. if diff<-1e-12 else .5
            pairs.append(row)
    # All missed-opportunity causes are exhaustive and disjoint.
    if counts["opportunities"]!=sum(counts[k] for k in CAUSES[:6]):
        raise ValueError("opportunity decomposition inconsistent")
    extra={"cause_"+k:counts[k] for k in CAUSES}
    extra.update({k:counts[k] for k in ("opportunities","harmful","neutral_switches","immediate_regret")})
    success=item["counts"]["success_count"]
    extra.update(oracle_success_count=oracle["maximum"],
                 oracle_gap_count=oracle["maximum"]-success,
                 gain_over_fixed=success-oracle["fixed"],
                 oracle_gain_count=oracle["maximum"]-oracle["fixed"])
    if extra["oracle_gap_count"]<0:raise ValueError("online exceeds path maximum")
    return extra,decisions,candidates,pairs


def ratio_ci(items,num,den,scale,nboot=1000):
    """Equal-weight source-trace ratio of mean counts, clustered bootstrap.

    Failed certification contributes bytes and zero successes. The ratio is
    missing only when the pooled denominator is zero; undefined bootstrap
    replicates are counted, and CIs suppressed if any is undefined.
    """
    groups=defaultdict(list)
    for it in items:
        if num not in it["counts"] or den not in it["counts"]:
            raise ValueError("metric missing from a supposedly complete block")
        groups[it["case"]["cluster_id"]].append(it["counts"])
    vals=[(statistics.mean(x[num] for x in v),statistics.mean(x[den] for x in v))
          for v in groups.values()]
    def ratio(v):
        d=sum(x[1] for x in v)
        return scale*sum(x[0] for x in v)/d if d>0 else None
    mean=ratio(vals)
    lo=hi=None
    if mean is not None and len(vals)>=2:
        rng=random.Random(573)
        draws=[ratio(rng.choices(vals,k=len(vals))) for _ in range(nboot)]
        if all(x is not None for x in draws):
            draws.sort();lo=draws[int(.025*nboot)];hi=draws[math.ceil(.975*nboot)-1]
    return mean,lo,hi,len(vals),sum(it["counts"][den] for it in items)


def cell(case):
    return (case["params"]["exponent"],case["mode"],case["gate"])


def summarize(path,online_only=False,allow_incomplete=False):
    root,plan=checked(path)
    valid={};forced=defaultdict(list);attempts=[];oracle_errors=[];decisions=[];candidates=[];pairs=[]
    # Native run records are checked even in diagnostic mode. Never fill
    # unaudited runs with zero successes or trust cached summary CSVs.
    for c in plan["cases"]:
        if online_only and c["leader_plan"]:continue
        try:
            it=checked_measure(root,plan,c,causal=not online_only)
            if c["leader_plan"]:forced[c["condition_id"]].append(it)
            else:valid[c["case_id"]]=it
            status="AUDITED";error=""
        except Exception as ex:
            status="UNAVAILABLE";error=str(ex)
        attempts.append(dict(case_id=c["case_id"],mode=c["mode"],gate=c["gate"],
            exponent=c["params"]["exponent"],condition_id=c["condition_id"],
            forced=bool(c["leader_plan"]),status=status,error=error))
    if len({i["binary"] for i in valid.values()}|{i["binary"] for a in forced.values() for i in a})>1:
        raise ValueError("native binary mismatch across experimental matrix")
    oracles={}
    if not online_only:
        expected={c["condition_id"]:c for c in plan["cases"] if c["leader_plan"]}
        for cid,c in expected.items():
            try:
                oracles[cid]=path_oracle(forced[cid],c["committee"],c["initial_leader"])
                err=""
            except ValueError as ex:err=str(ex)
            o=oracles.get(cid)
            oracle_errors.append(dict(condition_id=cid,exponent=c["params"]["exponent"],
                episode_id=c["episode_id"],rng_run=c["rng_run"],audited_paths=len(forced[cid]),
                oracle_valid=bool(o),max_success=o["maximum"] if o else None,
                fixed_success=o["fixed"] if o else None,error=err))
    causal_valid=set()
    causal_status=[]
    for cid,it in valid.items():
        if not online_only:
            try:
                o=oracles[it["case"]["condition_id"]]
                extra,dd,cc,pp=decision_analysis(it,o)
                it["counts"].update(extra);decisions.extend(dd);candidates.extend(cc);pairs.extend(pp)
                causal_valid.add(cid);err=""
            except (KeyError,ValueError) as ex:err=str(ex)
            causal_status.append(dict(case_id=cid,causal_valid=cid in causal_valid,error=err))
    # Raw online decisions are still useful before the oracle runs.
    online_trace=[];online_candidates=[]
    for cid,it in valid.items():
        c=it["case"]
        for d in it["trace"]:
            k=dict(case_id=cid,episode_id=c["episode_id"],cluster_id=c["cluster_id"],
                   rng_run=c["rng_run"],exponent=c["params"]["exponent"],mode=c["mode"],gate=c["gate"])
            online_trace.append(dict(**k,**{key:value for key,value in d.items() if key!="candidates"}))
            online_candidates.extend(dict(**k,to_round=d["to_round"],**a) for a in d["candidates"])
    blocks=defaultdict(dict)
    for c in plan["cases"]:
        if not c["leader_plan"]:
            k=(c["episode_id"],c["rng_run"])
            if cell(c) in blocks[k]:raise ValueError("duplicate online cell")
            blocks[k][cell(c)]=c["case_id"]
    cells=set.union(*(set(v) for v in blocks.values()))
    online_blocks=[z for z in blocks.values() if set(z)==cells and all(cid in valid for cid in z.values())]
    causal_blocks=[z for z in online_blocks if all(cid in causal_valid for cid in z.values())]
    report=root/"diagnosis";report.mkdir(exist_ok=True)
    v1.write_rows(report/"attempts.csv",attempts)
    v1.write_rows(report/"oracle_status.csv",oracle_errors)
    v1.write_rows(report/"causal_status.csv",causal_status)
    v1.write_rows(report/"online_decisions.csv",online_trace)
    v1.write_rows(report/"online_candidates.csv",online_candidates)
    v1.write_rows(report/"counterfactual_decisions.csv",decisions)
    v1.write_rows(report/"counterfactual_candidates.csv",candidates)
    v1.write_rows(report/"feature_pairs.csv",pairs)
    v1.write_rows(report/"run_counts.csv",[dict(case_id=cid,exponent=it["case"]["params"]["exponent"],
        mode=it["case"]["mode"],gate=it["case"]["gate"],episode_id=it["case"]["episode_id"],
        rng_run=it["case"]["rng_run"],**it["counts"]) for cid,it in valid.items()])
    curves=[]
    for x,method,g in sorted(cells):
        for metric,(num,den,scale) in METRICS.items():
            matched=online_blocks if metric in ONLINE_METRICS else causal_blocks
            if online_only and metric in CAUSAL_METRICS:continue
            items=[valid[z[(x,method,g)]] for z in matched]
            avg,lo,hi,clusters,support=ratio_ci(items,num,den,scale)
            curves.append(dict(exponent=x,mode=method,gate=g,metric=metric,mean=avg,
                ci_low=lo,ci_high=hi,blocks=len(matched),planned_blocks=len(blocks),
                clusters=clusters,denominator_count=support))
    v1.write_rows(report/"curve_data.csv",curves)
    # Pairwise diagnostic is descriptive: policies can visit different
    # histories. Only the same pair of candidates is used for each feature.
    matched_ids={cid for z in causal_blocks for cid in z.values()}
    feature_rows=[]
    by_feature=defaultdict(list)
    for p in pairs:
        if p["case_id"] in matched_ids:
            by_feature[(p["exponent"],p["mode"],p["gate"])].append(p)
    for (alpha,mode,gate),rows in sorted(by_feature.items()):
        for feature in FEATURES:
            # Equal-weight trace clusters, all compared features share pairs.
            fake=[{"case":{"cluster_id":r["cluster_id"]},
                   "counts":{"correct":r[feature],"pairs":1}} for r in rows]
            avg,lo,hi,clusters,support=ratio_ci(fake,"correct","pairs",100.)
            feature_rows.append(dict(exponent=alpha,mode=mode,gate=gate,feature=feature,
                accuracy=avg,ci_low=lo,ci_high=hi,clusters=clusters,pair_count=support))
    v1.write_rows(report/"feature_ranking.csv",feature_rows)
    result=dict(schema=DESIGN,plan_sha256=plan["plan_sha256"],online_only=online_only,
                planned_online=sum(not c["leader_plan"] for c in plan["cases"]),
                audited_online=len(valid),planned_forced=sum(bool(c["leader_plan"]) for c in plan["cases"]),
                audited_forced=sum(len(v) for v in forced.values()),
                valid_oracle_conditions=len(oracles),causal_valid_online=len(causal_valid),
                planned_blocks=len(blocks),online_complete_blocks=len(online_blocks),
                causal_complete_blocks=len(causal_blocks),
                source_clusters=len({e["cluster_id"] for e in plan["episodes"]}),
                curve_sha256=v1.checksum(report/"curve_data.csv"),
                note="NA is undefined or unavailable, not zero; online/causal matched blocks may differ.")
    v1.dump(report/"summary.json",result)
    if len(online_blocks)<len(blocks) and not allow_incomplete:
        raise RuntimeError("online matrix incomplete; see diagnosis/attempts.csv")
    if not online_only and len(causal_blocks)<len(blocks) and not allow_incomplete:
        raise RuntimeError("causal matrix incomplete; see diagnosis/oracle_status.csv and causal_status.csv")
    return result


ONLINE_PANELS=(
    ("certification","Timely certification (%)"),("collection","State collection (%)"),
    ("switch_rate","Leader changes / decisions (%)"),("capped_delay","Capped delay (ms)"),
    ("bytes_per_round","Socket bytes / round"),("bytes_per_success","Socket bytes / success"))
CAUSAL_PANELS=(
    ("beneficial","Beneficial changes / decisions (%)"),("harmful","Harmful changes / decisions (%)"),
    ("opportunity_recall","Opportunity recall (%)"),("ranking_miss","Ranking miss / opportunities (%)"),
    ("gate_miss","Gate miss / opportunities (%)"),("residency_miss","Residency miss / opportunities (%)"))
RESIDENCY_PANELS=(
    ("certification","Timely certification (%)"),("switch_rate","Leader changes / decisions (%)"),
    ("bytes_per_success","Socket bytes / success"),("opportunity_recall","Opportunity recall (%)"),
    ("harmful","Harmful changes / decisions (%)"),("oracle_gap","Path-oracle gap (pp)"))


def plot(path,allow_incomplete=False):
    root,plan=checked(path);report=root/"diagnosis"
    stats=v1.load(report/"summary.json")
    if (stats["plan_sha256"]!=plan["plan_sha256"] or
        stats["curve_sha256"]!=v1.checksum(report/"curve_data.csv")):
        raise ValueError("summary or curve data does not match the frozen design")
    if stats["online_complete_blocks"]==0:raise ValueError("no complete paired online block")
    if not allow_incomplete and (stats["online_complete_blocks"]<stats["planned_blocks"] or
        (not stats["online_only"] and stats["causal_complete_blocks"]<stats["planned_blocks"])):
        raise ValueError("incomplete paired design; explicit --allow-incomplete for diagnosis only")
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family":"serif","font.size":9,"axes.labelsize":9,
                         "pdf.fonttype":42,"ps.fonttype":42})
    rows=v1.csv_rows(report/"curve_data.csv")
    lookup={(float(r["exponent"]),r["mode"],int(r["gate"]),r["metric"]):r for r in rows}
    spec=plan["diagnostic_design"];gates=spec["gates"];alphas=spec["exponents"]
    dest=root/"figures";dest.mkdir(exist_ok=True);generated=[]
    def draw(filename,panels,series):
        fig,axes=plt.subplots(2,3,figsize=(10.5,5.7))
        handles={}
        for i,(ax,(metric,label)) in enumerate(zip(axes.flat,panels)):
            has_data=False
            for j,(alpha,mode,legend) in enumerate(series):
                real_gates=[1800]*len(gates) if mode in BASELINES else gates
                points=[lookup.get((alpha,mode,g,metric),{}) for g in real_gates]
                y=[float(p["mean"]) if p.get("mean","")!="" else math.nan for p in points]
                if not any(math.isfinite(v) for v in y):continue
                # NA gaps remain gaps. Do not connect over missing conditions.
                line,=ax.plot(gates,y,marker=("o","s","^","D","v","P","X","h")[j%8],
                    linestyle=("-","--","-.",":")[j%4],markersize=3.1,linewidth=1.2,label=legend)
                handles[legend]=line;has_data=True
                lo=[float(p["ci_low"]) if p.get("ci_low","")!="" else math.nan for p in points]
                hi=[float(p["ci_high"]) if p.get("ci_high","")!="" else math.nan for p in points]
                if any(math.isfinite(x) for x in lo):
                    ax.fill_between(gates,lo,hi,alpha=.09,color=line.get_color())
            ax.set_title(f"({chr(97+i)})",loc="left",fontsize=9)
            ax.set_xlabel("Virtual switch gate (B)");ax.set_ylabel(label)
            ax.grid(alpha=.18,linestyle=":")
            if label.endswith("(%)"):ax.set_ylim(-3,103)
            if not has_data:ax.text(.5,.5,"Undefined / no paired evidence",
                                   transform=ax.transAxes,ha="center",va="center",fontsize=8)
        if handles:fig.legend(list(handles.values()),list(handles),loc="upper center",
            ncol=min(4,len(handles)),frameon=False,fontsize=8)
        notes=[f"Online blocks: {stats['online_complete_blocks']}/{stats['planned_blocks']}"]
        if any(m in CAUSAL_METRICS for m,_ in panels):
            notes.append(f"Causal blocks: {stats['causal_complete_blocks']}/{stats['planned_blocks']}")
        if stats["source_clusters"]<2:notes.append("Single source trace; no independent-trace CI")
        if stats["online_complete_blocks"]<stats["planned_blocks"]:notes.append("Diagnostic only")
        fig.text(.5,.008," | ".join(notes),ha="center",fontsize=8)
        fig.tight_layout(rect=(0,.035,1,.87))
        for ext in ("pdf","png"):
            f=dest/f"{filename}.{ext}";fig.savefig(f,dpi=300,bbox_inches="tight");generated.append(str(f))
        plt.close(fig)
    main=[(a,m,f"{LABELS[m]} ({a:.2f})") for a in alphas for m in ("cost","opportunity")]
    draw("phase2_gate_online_2x3",ONLINE_PANELS,main)
    if not stats["online_only"] and stats["causal_complete_blocks"]:
        draw("phase2_gate_causal_2x3",CAUSAL_PANELS,main)
        panels=RESIDENCY_PANELS
    else:
        panels=ONLINE_PANELS
    for a in alphas:
        draw(f"phase2_residency_{a:.2f}_2x3",panels,
             [(a,m,LABELS[m]) for m in (*GATED,"fixed","score")])
    return generated


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("plan");source=a.add_mutually_exclusive_group(required=True)
    source.add_argument("--mobility",type=Path);source.add_argument("--trace-manifest",type=Path)
    a.add_argument("--out",type=Path,required=True)
    a.add_argument("--starts",type=float,nargs="+",default=[25.8])
    a.add_argument("--seeds",type=int,nargs="+",default=[1])
    a.add_argument("--exponents",type=float,nargs="+",default=list(EXPONENTS))
    a.add_argument("--gates",type=int,nargs="+",default=list(GATES))
    a.add_argument("--channel-model",choices=v1.native.CHANNELS,default="baseline")
    r=sub.add_parser("run");r.add_argument("--plan",type=Path,required=True)
    r.add_argument("--ns3-dir",type=Path,required=True);r.add_argument("--replace",action="store_true")
    r.add_argument("--retry-failed",action="store_true");r.add_argument("--limit",type=int)
    r.add_argument("--only",choices=["online","oracle"])
    s=sub.add_parser("summarize");s.add_argument("--plan",type=Path,required=True)
    s.add_argument("--online-only",action="store_true")
    s.add_argument("--allow-incomplete",action="store_true")
    f=sub.add_parser("plot");f.add_argument("--plan",type=Path,required=True)
    f.add_argument("--allow-incomplete",action="store_true")
    args=p.parse_args(argv)
    if args.action=="plan":
        if min(args.seeds)<1:raise ValueError("RNG run must be positive")
        if args.trace_manifest:
            entries=v1.load(args.trace_manifest)
            for e in entries:e["mobility"]=str((args.trace_manifest.parent/e["mobility"]).resolve())
        else:entries=[dict(mobility=str(args.mobility),starts=args.starts)]
        plan=make_plan(args.out,entries,args.exponents,args.gates,args.seeds,args.channel_model)
        online=sum(not c["leader_plan"] for c in plan["cases"])
        print(json.dumps(dict(cases=len(plan["cases"]),online=online,forced=len(plan["cases"])-online,
              plan=str(args.out/"plan.json")),indent=2))
    elif args.action=="run":
        checked(args.plan)
        if args.limit is not None and args.limit<=0:raise ValueError("limit must be positive")
        result=v1.execute(args.plan,args.ns3_dir,args.replace,args.retry_failed,args.limit,args.only)
        print(json.dumps(result,indent=2))
        if result.get("failed",0):raise SystemExit(1)
    elif args.action=="summarize":
        print(json.dumps(summarize(args.plan,args.online_only,args.allow_incomplete),indent=2))
    else:print("\n".join(plot(args.plan,args.allow_incomplete)))

if __name__=="__main__":main()
