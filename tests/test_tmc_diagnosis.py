"""Phase II diagnostic logic tests; synthetic fixtures are NOT native results."""
from pathlib import Path
import itertools
import sys
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"experiments"))
import tmc_diagnosis as d
from macc_platoon.stage982.selector import History,select_detailed
TRACE=ROOT/"examples/sumo_1.27.0_20vehicles_mobility.csv"

def test_opportunity_residency_only():
    hs={u:History(opportunities=2,received=2,proposals=2,
                  observed_probe_senders=(5 if u==9 else 35),
                  probe_opportunities=38,
                  sample=(1000,50000,200,2000,True,1<<(u-1)))
        for u in (9,10,11,12)}
    def choose(mode,res):
        return select_detailed((9,10,11,12),9,hs,1200,500,2,mode,res,0,
                               12000,0,24000,20,13,1,0)
    a=choose("opportunity",1);b=choose("opportunity_no_residency",1)
    assert a.best_uid==b.best_uid and a.best_score==b.best_score
    assert a.blocked_by=="residency" and a.chosen==9
    assert b.chosen!=9 and b.blocked_by=="switched"
    assert choose("opportunity",2)==choose("opportunity_no_residency",2)

def test_full_design_counts_and_binding(tmp_path):
    out=tmp_path/"design"
    plan=d.make_plan(out,[dict(mobility=str(TRACE),starts=[25.8])])
    cases=plan["cases"]
    online=[c for c in cases if c["leader_plan"] is None]
    forced=[c for c in cases if c["leader_plan"]]
    assert len(online)==132 and len(forced)==256
    assert len({c["condition_id"] for c in cases})==4
    assert len({c["input_dir"] for c in cases})==1
    for alpha in d.EXPONENTS:
        rows=[c for c in cases if c["params"]["exponent"]==alpha]
        assert len(rows)==97
        assert len({c["condition_id"] for c in rows})==1
        assert len({tuple(c["leader_plan"]) for c in rows if c["leader_plan"]})==64
        for m in d.GATED:
            assert {c["gate"] for c in rows if c["mode"]==m and not c["leader_plan"]}==set(d.GATES)
    assert d.checked(out/"plan.json")[1]==plan
    with pytest.raises(RuntimeError,match="online matrix incomplete"):
        d.summarize(out/"plan.json",online_only=True)
    s=d.summarize(out/"plan.json",online_only=True,allow_incomplete=True)
    assert s["audited_online"]==s["online_complete_blocks"]==0
    assert all(r["mean"]=="" for r in d.v1.csv_rows(out/"diagnosis/curve_data.csv"))
    with pytest.raises(ValueError,match="no complete paired"):
        d.plot(out/"plan.json")

def mk_trace(best="B",chosen="A",reason="break_even",available=("A","B","C","D")):
    return dict(current="A",chosen=chosen,best=best,blocked_by=reason,
                candidates=[dict(candidate=u,available=u in available) for u in "ABCD"])

def outcomes(success):
    return {u:dict(success=int(u in success),states=13 if u in success else 12,
                   suffix_max=int(u in success)) for u in "ABCD"}

@pytest.mark.parametrize("trace,success,cause",[
    (mk_trace(chosen="B",reason="switched"),"B","exploited"),
    (mk_trace(available=("A","C")),"B","unavailable"),
    (mk_trace(best="C"),"B","ranking"),
    (mk_trace(reason="residency"),"B","residency"),
    (mk_trace(),"B","gate"),
    (mk_trace(reason="unknown"),"B","other_miss"),
    (mk_trace(chosen="B"),"A","stay_feasible"),
    (mk_trace(chosen="B"),"","all_actions_fail"),
])
def test_classification(trace,success,cause):
    r=d.classify(trace,outcomes(success))
    assert r["cause"]==cause
    assert r["opportunity"]==int(cause in d.CAUSES[:6])
    assert r["harmful"]==int(cause=="stay_feasible")
    assert r["beneficial"]==int(cause=="exploited")

def path_fixture():
    items=[]
    for tail in itertools.product("ABCD",repeat=3):
        seq=("A",*tail)
        items.append(dict(case={"leader_plan":list(seq)},binary="one_build",
             hashes=tuple("".join(seq[:i+1]) for i in range(4)),
             rounds=[dict(leader=u,verified_timely_states=13 if u=="B" else 12,
                         timely_certified_ack=u=="B") for u in seq],
             counts={"success_count":seq.count("B")}))
    return items

def test_complete_paths_and_prefix_fail_closed():
    items=path_fixture()
    o=d.path_oracle(items,list("ABCD"),"A")
    assert o["maximum"]==3 and o["fixed"]==0
    assert d.action_outcomes(o,("A",),list("ABCD"))["B"]==dict(success=1,states=13,suffix_max=3)
    with pytest.raises(ValueError,match="missing paths"):
        d.path_oracle(items[:-1],list("ABCD"),"A")
    items[-1]["hashes"]=("wrong",*items[-1]["hashes"][1:])
    with pytest.raises(ValueError,match="same-prefix"):
        d.path_oracle(items,list("ABCD"),"A")

def test_ratio_includes_zero_success_bytes():
    items=[{"case":{"cluster_id":"one"},"counts":{"b":100,"s":1}},
           {"case":{"cluster_id":"one"},"counts":{"b":100,"s":0}}]
    assert d.ratio_ci(items,"b","s",1)==(200,None,None,1,1)
    assert d.ratio_ci(items[1:],"b","s",1)==(None,None,None,1,0)
    assert d.ratio_ci([],"b","s",1)==(None,None,None,0,0)


def test_summary_pipeline_and_plot_with_mocked_measurement(tmp_path,monkeypatch):
    # Logic-only fixture. A deliberately fake measurement provider is scoped
    # to this test; the real CLI never uses this provider.
    out=tmp_path/"test_only"
    p=d.make_plan(out,[dict(mobility=str(TRACE),starts=[25.8])],
                  exponents=[2.70],gates=[0,1800])
    def stub(root,plan,case,causal=True):
        committee=case["committee"];initial=case["initial_leader"]
        seq=case["leader_plan"] or [initial]*4
        target=next(u for u in committee if u!=initial)
        rounds=[dict(leader=u,verified_timely_states=13 if u==target else 12,
                     timely_certified_ack=u==target) for u in seq]
        traces=[]
        for i in range(1,4):
            candidates=[dict(candidate=u,available=True,score=.8 if u==target else .2,
                             probe_smoothed=.8 if u==target else .2,
                             latest_probe_ratio=.7 if u==target else .3,
                             geometry_score=.9 if u==target else .1) for u in committee]
            traces.append(dict(to_round=i,from_round=i-1,current=seq[i-1],chosen=seq[i],
                best=target,blocked_by="break_even",candidates=candidates))
        m=dict(success_count=sum(r["timely_certified_ack"] for r in rounds),
               actual_switches=sum(a!=b for a,b in zip(seq,seq[1:])),
               bytes_per_round=1000,capped_delay=420)
        return dict(case=case,rounds=rounds,trace=traces,counts=d.native_counts(case,m,rounds,traces),
                    hashes=tuple(";".join(seq[:i+1]) for i in range(4)),binary="TEST_FIXTURE")
    monkeypatch.setattr(d,"checked_measure",stub)
    stats=d.summarize(out/"plan.json")
    assert stats["valid_oracle_conditions"]==1
    assert stats["causal_complete_blocks"]==1
    assert stats["audited_online"]==13 and stats["audited_forced"]==64
    rows=d.v1.csv_rows(out/"diagnosis/curve_data.csv")
    row=next(r for r in rows if r["mode"]=="opportunity" and r["gate"]=="1800" and r["metric"]=="gate_miss")
    assert float(row["mean"])==100.
    row=next(r for r in rows if r["mode"]=="opportunity" and r["gate"]=="1800" and r["metric"]=="bytes_per_success")
    assert row["mean"]==""
    assert d.v1.csv_rows(out/"diagnosis/feature_ranking.csv")
    pytest.importorskip("matplotlib")
    paths=d.plot(out/"plan.json")
    assert len(paths)==6 and all(Path(x).stat().st_size>1000 for x in paths)
