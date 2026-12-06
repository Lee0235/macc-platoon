"""Strict streaming conversion from actual SUMO FCD output to ns-3 mobility.

Missing vehicles are moved off the simulated road at every timestep (rather
than silently being left at an obsolete position).  FCD coordinates must be
local metric x/y; --fcd-output.geo=true is unsupported.
"""
from __future__ import annotations

import csv
import math
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ID_RE = re.compile(r"V[0-9]{3,5}\Z")
MAX_VEHICLES = 10000
MAX_SAMPLES = 3_000_000


def convert_fcd(fcd: str | Path, dest: str | Path, expected_ids: list[str],
                *, max_time_s: float | None = None) -> dict:
    """Convert .xml FCD trace to time_s,node,x,y,speed_mps,active CSV.

    Each timestep has exactly one row per expected vehicle; zero activity means
    that vehicle did not exist in the SUMO simulation at that timestep.
    Unexpected SUMO IDs are ignored (and counted), never assigned a new identity.
    """
    if not expected_ids or len(expected_ids) > MAX_VEHICLES:
        raise ValueError('expected vehicle count is outside limits')
    if len(set(expected_ids)) != len(expected_ids) or any(not ID_RE.fullmatch(v) for v in expected_ids):
        raise ValueError('expected IDs must be unique and use MACC V001 format')
    src, dst = Path(fcd), Path(dest)
    if src.resolve() == dst.resolve():
        raise ValueError('FCD input and mobility output must differ')
    dst.parent.mkdir(parents=True, exist_ok=True)
    steps = 0
    examples = set(expected_ids)
    extras = set()
    observations = 0
    previous = -1.0
    first_time: float | None = None
    max_t = -1.0
    try:
        with dst.open('w', newline='', encoding='utf-8') as out:
            writer = csv.writer(out, lineterminator="\n")
            writer.writerow(['time_s', 'node', 'x_m', 'y_m', 'speed_mps', 'active'])
            # ET clears processed child nodes so long trajectory files stay bounded.
            for ev, elem in ET.iterparse(src, events=('end',)):
                if elem.tag != 'timestep':
                    continue
                t = float(elem.attrib['time'])
                if not math.isfinite(t) or t < 0 or t <= previous:
                    raise ValueError('nonmonotonic or nonfinite SUMO timestep')
                if max_time_s is not None and t > max_time_s:
                    break
                previous = t
                first_time = t if first_time is None else first_time
                seen: dict[str, tuple[float, float, float]] = {}
                for v in elem.findall('vehicle'):
                    uid = v.attrib['id']
                    if uid not in examples:
                        extras.add(uid)
                        continue
                    if uid in seen:
                        raise ValueError(f'duplicate FCD identity {uid} at time {t}')
                    x, y, speed = (float(v.attrib[key]) for key in ('x', 'y', 'speed'))
                    if not all(math.isfinite(a) for a in (x, y, speed)) or speed < 0:
                        raise ValueError(f'invalid position/speed for {uid}')
                    seen[uid] = (x, y, speed)
                    observations += 1
                for i, uid in enumerate(expected_ids):
                    if uid in seen:
                        x, y, speed = seen[uid]
                        writer.writerow([f'{t:.6f}', uid, f'{x:.4f}', f'{y:.4f}',
                                         f'{speed:.5f}', 1])
                    else:
                        # 'far away' must be truly radio-isolated.
                        writer.writerow([f'{t:.6f}', uid, f'{10_000_000+i*100:.1f}', '0', '0', 0])
                steps += 1
                if steps > MAX_SAMPLES:
                    raise ValueError('maximum number of SUMO timesteps exceeded')
                max_t = t
                elem.clear()
    except Exception:
        dst.unlink(missing_ok=True)
        raise
    if not steps or not observations:
        dst.unlink(missing_ok=True)
        raise ValueError('empty FCD or none of the expected vehicles occur')
    return {'source': str(src), 'mobility_csv': str(dst), 'timesteps': steps,
            'vehicle_count': len(expected_ids), 'active_observations': observations,
            'unrecognized_ids': len(extras), 'first_s': first_time, 'last_s': max_t,
            'source_kind': 'SUMO_FCD' if src.suffix.lower() == '.xml' else 'FCD_XML'}


def make_sumo_inputs(dest: str | Path, n_vehicles: int,
                     *, sim_length_s: float = 75.0, depart_step_s: float = 0.45) -> dict:
    """Write deterministic real-SUMO scenario inputs, not synthetic output FCD.

    One straight 2500m edge, with entry spacing controlled by depart times.
    Requires `netconvert` and `sumo` to produce actual FCD positions.
    """
    from xml.sax.saxutils import escape
    if not 4 <= n_vehicles <= 250 or not 20 <= sim_length_s <= 10000:
        raise ValueError('unsupported native scenario scale')
    if not .1 <= depart_step_s <= 5:
        raise ValueError('invalid inter-vehicle departure interval')
    p = Path(dest)
    p.mkdir(parents=True, exist_ok=True)
    (p / 'platoon.nod.xml').write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<nodes><node id="A" x="0.0" y="0.0"/><node id="B" x="2500.0" y="0.0"/></nodes>\n',
        encoding='utf-8')
    (p / 'platoon.edg.xml').write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<edges><edge id="E0" from="A" to="B" numLanes="1" speed="27.78"/></edges>\n',
        encoding='utf-8')
    trips = ['<?xml version="1.0" encoding="UTF-8"?>', '<routes>',
             '  <vType id="car" accel="2" decel="4.5" sigma="0.2" length="4.7" minGap="2.0" maxSpeed="25.0"/>',
             '  <route id="route0" edges="E0"/>']
    for i in range(n_vehicles):
        trips.append(f'  <vehicle id="V{i+1:03d}" type="car" route="route0" '
                     f'depart="{i*depart_step_s:.3f}" departSpeed="20" departPos="base"/>')
    trips.append('</routes>')
    (p / 'platoon.rou.xml').write_text('\n'.join(trips) + '\n', encoding='utf-8')
    return {'directory': str(p), 'vehicles': n_vehicles, 'duration_s': sim_length_s,
            'netconvert': ['netconvert', '--node-files', str(p/'platoon.nod.xml'),
                           '--edge-files', str(p/'platoon.edg.xml'),
                           '--output-file', str(p/'platoon.net.xml')],
            'sumo': ['sumo', '--net-file', str(p/'platoon.net.xml'),
                     '--route-files', str(p/'platoon.rou.xml'),
                     '--step-length', '0.1', '--end', str(sim_length_s),
                     '--device.fcd.period', '0.2',
                     '--fcd-output', str(p/'platoon.fcd.xml'), '--no-step-log', 'true']}
