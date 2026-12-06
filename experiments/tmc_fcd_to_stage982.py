#!/usr/bin/env python3
"""Convert a prespecified complete fixed-member SUMO FCD interval to Stage982.
No radio outcomes, no padding missing vehicles. Requires x/y/speed samples.
"""
from pathlib import Path
import argparse
import math
import xml.etree.ElementTree as ET
import tmc_generalization as g
v1=g.v1


def convert(src,out,ids,begin,end):
    if len(ids)!=20 or len(set(ids))!=20 or not (math.isfinite(begin) and math.isfinite(end) and 0<=begin<end):
        raise ValueError('require exactly 20 distinct fixed-member IDs and a finite interval')
    out=Path(out).resolve(); src=Path(src).resolve()
    side=out.with_suffix(out.suffix+'.provenance.json')
    if out.exists() or side.exists():raise ValueError('refusing to overwrite trace/provenance')
    mapping={u:f'V{i:03d}' for i,u in enumerate(sorted(ids),1)}
    frames=[]; previous=None
    for _,e in ET.iterparse(src,events=('end',)):
        if e.tag!='timestep':continue
        t=float(e.attrib['time'])
        if begin-1e-8<=t<=end+1e-8:
            selected=[v for v in e.findall('vehicle') if v.attrib['id'] in mapping]
            members={v.attrib['id']:v.attrib for v in selected}
            if len(selected)!=20 or set(members)!=set(mapping):raise ValueError(f'incomplete or duplicate membership at t={t}')
            if previous is not None and not 0<t-previous<=.20001:raise ValueError('non-increasing or sparse FCD sampling')
            previous=t
            for u,v in sorted(members.items(),key=lambda kv:mapping[kv[0]]):
                x,y,speed=(float(v[k]) for k in ('x','y','speed'))
                if not all(map(math.isfinite,(t,x,y,speed))) or speed<0:raise ValueError('invalid FCD coordinates')
                frames.append(dict(time_s=f'{t:.6f}',node=mapping[u],x_m=f'{x:.6f}',y_m=f'{y:.6f}',speed_mps=f'{speed:.6f}',active=1))
        e.clear()
    if len(frames)<25*20:raise ValueError('need at least 25 complete frames; typically more for windows')
    if float(frames[0]['time_s'])-begin>.20001 or end-float(frames[-1]['time_s'])>.20001:
        raise ValueError('FCD does not cover requested interval')
    out.parent.mkdir(parents=True,exist_ok=True)
    v1.write_csv(out,v1.eval_inputs.MOBILITY_HEADER,frames)
    try:v1.eval_inputs.read_trace(out)
    except Exception:
        out.unlink();raise
    v1.dump(side,dict(source=str(src),source_sha256=v1.checksum(src),output_sha256=v1.checksum(out),
                     vehicle_mapping=mapping,begin=begin,end=end,notice='Mobility input only; not radio or certification measurements.'))
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--vehicles',nargs=20,required=True);p.add_argument('--begin',type=float,required=True);p.add_argument('--end',type=float,required=True)
    a=p.parse_args();print(convert(a.input,a.out,a.vehicles,a.begin,a.end))
