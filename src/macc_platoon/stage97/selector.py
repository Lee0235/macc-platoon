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
    sample: tuple[int,int,int,int,bool] | None = None  # ms,xcm,ycm,speedcms,proposal


def score(h: History, decision_ms: int, rsu_x: float, rsu_y: float) -> tuple[float,bool]:
    received = (h.received+1.0)/(h.opportunities+2.0)
    pprop=(h.proposals+1.0)/(h.received+2.0)
    delivery=0.65*received+0.35*pprop
    geom=0.0;available=False
    if h.sample is not None:
        when,x,y,v,_=h.sample
        if 0<=decision_ms-when<=2300:
            lead=min(2.3,max(0.0,(decision_ms-when)/1000.0))
            predicted=x/100.0+v/100.0*lead
            geom=max(0.0,min(1.0,1.0-hypot(predicted-rsu_x,y/100.0-rsu_y)/250.0))
            available=True
    return 0.70*delivery+0.30*geom,available


def select(committee: tuple[int,...], current:int,hist:dict[int,History],
           decision_ms:int,rsu_x:float,rsu_y:float,mode:str,
           rounds_since_switch:int=10,switch_bytes:int=1500,
           penalty_bytes:float=12000.,hysteresis_bytes:float=300.) -> tuple[int,float,float]:
    if mode not in ('fixed','score','cost') or current not in committee:
        raise ValueError('bad selector mode/current member')
    estimates={c:score(hist.get(c,History()),decision_ms,rsu_x,rsu_y) for c in committee}
    base=estimates[current][0];best=base;chosen=current
    if mode=='fixed':return chosen,base,best
    for uid in committee:
        estimate,available=estimates[uid]
        if uid==current or not available:continue
        if mode=='score':valid=True
        else:valid=rounds_since_switch>=2 and (estimate-base)*penalty_bytes>switch_bytes+hysteresis_bytes
        if valid and estimate>best+1e-9:chosen=uid;best=estimate
    return chosen,base,best
