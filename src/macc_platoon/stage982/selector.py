"""Independent Python port of Stage97 C++ selector for auditor cross-checks.

The value is a HEURISTIC deliverability score, never a calibrated probability.
"""
from __future__ import annotations
from dataclasses import dataclass
from math import hypot

@dataclass
class History:
    opportunities: int = 0
    received: int = 0
    proposals: int = 0
    observed_probe_senders: int = 0
    probe_opportunities: int = 0
    sample: tuple[int,int,int,int,bool,int] | None = None  # ms,xcm,ycm,speedcms,proposal


PROBE_MODES = {"cost", "cost_bit_legacy", "cost_no_geo", "cost_no_residency", "probe", "opportunity", "opportunity_no_residency"}
GATED_MODES = {"cost", "cost_bit_legacy", "cost_no_geo", "cost_no_probe",
               "cost_no_residency", "cost_legacy", "opportunity", "opportunity_no_residency"}
ALL_MODES = ("fixed", "score", "cost_legacy", "cost", "random", "distance", "probe",
             "opportunity", "cost_bit_legacy", "cost_no_probe", "cost_no_geo", "cost_no_residency", "opportunity_no_residency")


def mix32(value: int) -> int:
    value &= 0xffffffff
    value ^= value >> 16
    value = (value * 0x7feb352d) & 0xffffffff
    value ^= value >> 15
    value = (value * 0x846ca68b) & 0xffffffff
    return value ^ (value >> 16)


def quorum_tail(n: int, q: int, p: float) -> float:
    from math import comb
    return min(1., max(0., sum(comb(n-1,k)*p**k*(1-p)**(n-1-k)
                               for k in range(max(0,q-1), n))))


def policy_score(uid, h, decision_ms, rsu_x, rsu_y, mode,
                 fleet_size=20, state_quorum=13, policy_seed=1, decision_index=0):
    received = (h.received+1.0)/(h.opportunities+2.0)
    pprop=(h.proposals+1.0)/(h.received+2.0)
    delivery=0.65*received+0.35*pprop
    geom=0.0;available=False
    if h.sample is not None:
        when,x,y,v,*_=h.sample
        if 0<=decision_ms-when<=2300:
            lead=min(2.3,max(0.0,(decision_ms-when)/1000.0))
            predicted=x/100.0+v/100.0*lead
            geom=max(0.0,min(1.0,1.0-hypot(predicted-rsu_x,y/100.0-rsu_y)/250.0))
            available=True
    probe=(h.observed_probe_senders+1.0)/(h.probe_opportunities+2.0)
    if mode in PROBE_MODES:
        available=available and h.probe_opportunities>0
        if h.probe_opportunities==0 and mode in ("cost","cost_bit_legacy","cost_no_residency"):
            return .70*delivery+.30*geom,False
        if mode=="probe":return probe,available
        if mode=="cost_no_geo":return (.75*probe+.15*delivery)/.90,available
        if mode in ("opportunity","opportunity_no_residency"):return quorum_tail(fleet_size,state_quorum,probe)*delivery,available
        return .75*probe+.15*delivery+.10*geom,available
    if mode=="cost_no_probe":return (.15*delivery+.10*geom)/.25,available
    if mode=="distance":return geom,available
    if mode=="random":
        return mix32(policy_seed ^ ((decision_index*0x9e3779b9)&0xffffffff) ^ uid)/4294967296.,available
    return .70*delivery+.30*geom,available


def score(h: History, decision_ms: int, rsu_x: float, rsu_y: float, link: bool=False) -> tuple[float,bool]:
    return policy_score(0,h,decision_ms,rsu_x,rsu_y,"cost" if link else "score")


@dataclass
class Detail:
    chosen: int
    previous_score: float
    chosen_score: float
    best_uid: int
    best_score: float
    best_gain_bytes: float
    gate_bytes: float
    blocked_by: str


def select_detailed(committee: tuple[int,...],current:int,hist:dict[int,History],
                    decision_ms:int,rsu_x:float,rsu_y:float,mode:str,
                    rounds_since_switch:int=10,switch_bytes:int=1500,
                    penalty_bytes:float=12000.,hysteresis_bytes:float=300.,
                    observed_gain_multiplier_bytes:float=24000.,fleet_size:int=20,
                    state_quorum:int=13,policy_seed:int=1,decision_index:int=0) -> Detail:
    """Same rule as the C++ selector, plus the observability fields.

    best_* describe the best alternative under the observations the RSU had
    actually received when it decided; they never feed the decision itself.
    """
    if mode not in ALL_MODES or current not in committee:
        raise ValueError('bad selector mode/current member')
    estimates={c:policy_score(c,hist.get(c,History()),decision_ms,rsu_x,rsu_y,mode,
                 fleet_size,state_quorum,policy_seed,decision_index) for c in committee}
    base=estimates[current][0];best=base;chosen=current
    multiplier=observed_gain_multiplier_bytes if mode in GATED_MODES and mode!='cost_legacy' else penalty_bytes
    best_uid=current
    for uid in committee:
        estimate,available=estimates[uid]
        if uid==current or not available:continue
        if estimate>best+1e-9:best_uid=uid;best=estimate
    best_gain=(best-base)*multiplier
    gate=float(switch_bytes)+hysteresis_bytes
    if mode=='fixed':
        return Detail(chosen,base,base,best_uid,best,best_gain,gate,'fixed_mode')
    chosen=current;chosen_score=base
    alternative_available=any(estimates[u][1] for u in committee if u!=current)
    for uid in committee:
        estimate,available=estimates[uid]
        if uid==current or not available:continue
        if mode not in GATED_MODES:valid=True
        else:valid=(mode in ('cost_no_residency','opportunity_no_residency') or rounds_since_switch>=2) and (estimate-base)*multiplier>gate
        if valid and estimate>chosen_score+1e-9:chosen=uid;chosen_score=estimate
    if chosen!=current:blocked='switched'
    elif not alternative_available:blocked='no_available_alternative'
    elif best_uid==current:blocked='not_better'
    elif mode in GATED_MODES and mode not in ('cost_no_residency','opportunity_no_residency') and rounds_since_switch<2:blocked='residency'
    else:blocked='break_even'
    return Detail(chosen,base,chosen_score,best_uid,best,best_gain,gate,blocked)


def select(committee: tuple[int,...], current:int,hist:dict[int,History],
           decision_ms:int,rsu_x:float,rsu_y:float,mode:str,
           rounds_since_switch:int=10,switch_bytes:int=1500,
           penalty_bytes:float=12000.,hysteresis_bytes:float=300.,
           observed_gain_multiplier_bytes:float=24000.) -> tuple[int,float,float]:
    d=select_detailed(committee,current,hist,decision_ms,rsu_x,rsu_y,mode,
                      rounds_since_switch,switch_bytes,penalty_bytes,hysteresis_bytes,
                      observed_gain_multiplier_bytes)
    return d.chosen,d.previous_score,d.chosen_score
