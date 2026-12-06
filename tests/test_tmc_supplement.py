"""Supplemental design tests, not radio-performance experiments."""
from pathlib import Path
import importlib.util
import json
import shutil
import subprocess
import pytest
from macc_platoon.stage982 import eval_inputs
from macc_platoon.stage982.selector import ALL_MODES,History,select_detailed,quorum_tail
ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("tmc_supplement",ROOT/"experiments/tmc_supplement.py")
driver=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(driver)
TRACE=ROOT/"examples/sumo_1.27.0_20vehicles_mobility.csv"

def test_real_trace_subset_preparation(tmp_path):
    frames=eval_inputs.read_trace(TRACE)
    mob=tmp_path/"mob.csv"
    deriv=driver.make_window(frames,25.8,10,1.2,1.25,mob)
    inp=tmp_path/"inputs"
    meta=eval_inputs.prepare(mob,inp,start_s=3.5,n=10,state_quorum=7,
                            collection_ms=40,deadline_ms=360)
    assert len(deriv["source_ids"])==10
    assert meta["vehicles"]==10 and meta["min_evidence"]==7
    assert len(driver.csv_rows(inp/"public_keys.csv"))==11
    assert len(driver.csv_rows(inp/"states.csv"))==40
    assert eval_inputs.validate(inp,mob)==meta
    with (inp/"states.csv").open("a") as f:f.write("tamper\n")
    with pytest.raises(ValueError,match="tampered"):
        eval_inputs.validate(inp,mob)

def test_plan_exact_oracle_and_no_fake_independence(tmp_path):
    root=tmp_path/"p"
    p=driver.make_plan(root,[dict(mobility=str(TRACE),starts=[25.8])],
                       ["channel","ablation"],600,2.7,[1],True,True)
    paths=[c for c in p["cases"] if c["leader_plan"]]
    assert len(paths)==64 and len({tuple(c["leader_plan"]) for c in paths})==64
    assert all(c["leader_plan"][0]==c["initial_leader"] for c in paths)
    assert len({c["condition_id"] for c in paths})==1
    assert len({e["cluster_id"] for e in p["episodes"]})==1
    assert len({c["case_id"] for c in p["cases"]})==len(p["cases"])
    assert driver.checked_plan(root/"plan.json")[1]==p
    stats=driver.aggregate(root/"plan.json")
    assert stats["audited_online"]==stats["audited_forced"]==0
    assert stats["incomplete"]==len(p["cases"])
    with pytest.raises(ValueError,match="incomplete"):
        driver.plot(root/"plan.json")
    tampered=json.loads((root/"plan.json").read_text());tampered["gate"]=0
    (root/"plan.json").write_text(json.dumps(tampered))
    with pytest.raises(ValueError,match="modified"):
        driver.checked_plan(root/"plan.json")

def test_cluster_bootstrap_not_round_bootstrap():
    assert driver.mean_ci({"one":[0.,25.,50.]})==(25.,None,None)
    mean,lo,hi=driver.mean_ci({"one":[0.,0.,0.],"two":[100.]})
    assert mean==50. and lo<=mean<=hi

def test_quorum_tail():
    assert quorum_tail(20,1,.2)==pytest.approx(1)
    assert quorum_tail(20,13,.9)>quorum_tail(20,13,.5)
    assert quorum_tail(10,7,.5)>quorum_tail(10,9,.5)

def test_independent_cpp_python_selector_parity(tmp_path):
    if not shutil.which("g++"):pytest.skip("g++ unavailable")
    code=r"""
#include "selector982.hpp"
#include <iostream>
#include <iomanip>
int main(){
  using namespace macc98select;
  std::vector<uint8_t> committee{4,5,6,7};
  std::map<uint8_t,History> h;
  for(auto u:committee){
    auto& a=h[u];a.opportunities=3;a.received=(u==4?0:2);
    a.proposals=(u==4?0:1);a.probeOpportunities=(u==4?0:18);
    a.observedProbeSenders=(u==4?0:unsigned(u+5));a.hasLatest=(u!=4);
    a.latest.sampleMs=1000;a.latest.xCm=50000+u*400;
    a.latest.yCm=200;a.latest.speedCms=1500;
  }
  for(auto m:{"fixed","score","cost_legacy","cost","random","distance","probe",
             "opportunity","cost_bit_legacy","cost_no_probe","cost_no_geo","cost_no_residency","opportunity_no_residency"}){
    auto c=select(committee,4,h,1200,500.,2.,m,2,300,12000,300,24000,10,7,7,2);
    std::cout<<m<<" "<<unsigned(c.chosen)<<" "<<std::setprecision(16)
             <<c.previousScore<<" "<<c.chosenScore<<" "<<unsigned(c.bestUid)
             <<" "<<c.bestGainBytes<<" "<<c.blockedBy<<"\n";
  }
}
"""
    source=tmp_path/"parity.cc";source.write_text(code)
    exe=tmp_path/"parity"
    subprocess.run(["g++","-std=c++17","-O2","-I",str(ROOT/"src/macc_platoon/stage982"),
                    str(source),"-o",str(exe)],check=True)
    result=subprocess.check_output([str(exe)],text=True)
    h={u:History(opportunities=3,received=0 if u==4 else 2,
        proposals=0 if u==4 else 1,probe_opportunities=0 if u==4 else 18,
        observed_probe_senders=0 if u==4 else u+5,
        sample=None if u==4 else (1000,50000+u*400,200,1500,True,0))
        for u in (4,5,6,7)}
    assert len(result.splitlines())==len(ALL_MODES)
    for row in result.splitlines():
        mode,chosen,old,new,best,gain,blocked=row.split()
        py=select_detailed((4,5,6,7),4,h,1200,500,2,mode,2,300,12000,300,24000,10,7,7,2)
        assert int(chosen)==py.chosen and int(best)==py.best_uid and blocked==py.blocked_by
        assert float(old)==pytest.approx(py.previous_score,abs=1e-12)
        assert float(new)==pytest.approx(py.chosen_score,abs=1e-12)
        assert float(gain)==pytest.approx(py.best_gain_bytes,abs=1e-8)
