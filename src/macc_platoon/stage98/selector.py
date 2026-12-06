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


def score(h: History, decision_ms: int, rsu_x: float, rsu_y: float, link: bool=False) -> tuple[float,bool]:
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
    if link:
        if h.probe_opportunities==0:return 0.0,False
        pprobe=(h.observed_probe_senders+1.0)/(h.probe_opportunities+2.0)
        return 0.75*pprobe+0.15*delivery+0.10*geom,available
    return 0.70*delivery+0.30*geom,available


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
                    penalty_bytes:float=12000.,hysteresis_bytes:float=300.) -> Detail:
    """Same rule as the C++ selector, plus the observability fields.

    best_* describe the best alternative under the observations the RSU had
    actually received when it decided; they never feed the decision itself.
    """
    if mode not in ('fixed','score','cost','cost_legacy') or current not in committee:
        raise ValueError('bad selector mode/current member')
    estimates={c:score(hist.get(c,History()),decision_ms,rsu_x,rsu_y,mode=='cost') for c in committee}
    base=estimates[current][0];best=base;chosen=current
    multiplier=24000. if mode=='cost' else penalty_bytes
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
        if mode=='score':valid=True
        else:valid=rounds_since_switch>=2 and (estimate-base)*multiplier>gate
        if valid and estimate>chosen_score+1e-9:chosen=uid;chosen_score=estimate
    if chosen!=current:blocked='switched'
    elif not alternative_available:blocked='no_available_alternative'
    elif best_uid==current:blocked='not_better'
    elif rounds_since_switch<2:blocked='residency'
    else:blocked='break_even'
    return Detail(chosen,base,chosen_score,best_uid,best,best_gain,gate,blocked)


def select(committee: tuple[int,...], current:int,hist:dict[int,History],
           decision_ms:int,rsu_x:float,rsu_y:float,mode:str,
           rounds_since_switch:int=10,switch_bytes:int=1500,
           penalty_bytes:float=12000.,hysteresis_bytes:float=300.) -> tuple[int,float,float]:
    d=select_detailed(committee,current,hist,decision_ms,rsu_x,rsu_y,mode,
                      rounds_since_switch,switch_bytes,penalty_bytes,hysteresis_bytes)
    return d.chosen,d.previous_score,d.chosen_score
