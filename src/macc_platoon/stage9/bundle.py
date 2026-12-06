"""Stage 9 SUMO-grounded, causally gated 4-round native-802.11p experiment.

All cryptographic envelopes derive from an immutable SUMO sample, *never*
from the synthetic reference car positions. Bundles deliberately use a fully
received evidence set for the minimum honest-case demonstration. The native
receiver gates each subsequent transmission on earlier radio deliveries.
"""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
import math
from pathlib import Path
from dataclasses import dataclass

from macc_platoon.stage5.core import Config, IdentityRegistry, canonical, digest, merkle_root
from macc_platoon.stage5.evidence_transport import encode
from macc_platoon.stage5.protocol import DynamicPlatoonSimulator
from macc_platoon.quorum_policy import quorum_size

SCHEMA = ['flow_id', 'round', 'tag', 'source', 'targets', 'send_s', 'vote_mask',
          'payload_file', 'sha256', 'payload_bytes']
MOBILITY_SCHEMA = ['time_s', 'node', 'x_m', 'y_m', 'speed_mps', 'active']
VEHICLES = [f'V{i:03d}' for i in range(1, 21)]


@dataclass(frozen=True)
class Stage9Profile:
    """Named limits. Only paper_420ms matches Stage5 reference timing.

    This replay preselects an immutable SUMO-nearest evidence set (not a
    fully online subset-selection implementation); the RF channel may fail.
    """
    name: str
    period_ms: int
    collection_window_ms: int
    consensus_deadline_ms: int
    coverage_min: float
    evidence_count: int


PROFILES = {
    'demo_4s': Stage9Profile('demo_4s', 4000, 1000, 1500, 1.0, 20),
    'paper_420ms': Stage9Profile('paper_420ms', 700, 80, 420, .65, 13),
}


def evidence_candidates(snapshot: dict, collector: str, count: int) -> list[str]:
    """Immutable, explicitly labeled candidate subset, not a receipt oracle."""
    cx, cy = snapshot[collector][:2]
    nearest = sorted(VEHICLES, key=lambda uid: (
        (snapshot[uid][0]-cx)**2 + (snapshot[uid][1]-cy)**2, uid
    ))
    return sorted(nearest[:count])


def parse_profile(name: str, period_s: float | None) -> Stage9Profile:
    if name not in PROFILES:
        raise ValueError(f'unknown Stage9 profile: {name}')
    result = PROFILES[name]
    if period_s is not None and (not math.isfinite(period_s) or
                                 abs(period_s*1000-result.period_ms)>1e-6):
        raise ValueError('round period differs from signed profile policy')
    return result


def read_mobility(path: str | Path) -> dict[float, dict[str, tuple[float,float,float,bool]]]:
    """Fail closed if samples are incomplete, duplicated or nonmonotone."""
    times: dict[float,dict] = {}
    with Path(path).open(newline='', encoding='utf-8') as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != MOBILITY_SCHEMA:
            raise ValueError('invalid Stage8 SUMO mobility CSV header')
        previous = -1.0
        for row in reader:
            t = float(row['time_s']); uid = row['node']
            x, y, v = (float(row[k]) for k in ('x_m','y_m','speed_mps'))
            if (not all(map(math.isfinite,(t,x,y,v))) or t < 0 or
                    v < 0 or row['active'] not in ('0','1') or uid not in VEHICLES):
                raise ValueError('invalid SUMO mobility record')
            if t < previous:
                raise ValueError('out-of-order mobility timestamp')
            previous = t
            if uid in times.setdefault(t, {}):
                raise ValueError(f'duplicate SUMO sample {t} {uid}')
            times[t][uid] = (x,y,v,row['active'] == '1')
    if not times or any(set(shot) != set(VEHICLES) for shot in times.values()):
        raise ValueError('each SUMO sample must cover all 20 expected vehicle IDs')
    if len(times) < 25:
        raise ValueError('too few SUMO samples')
    return times


def _sample(samples: dict, when_s: float):
    """Use precisely the same piecewise-constant time sample as ns-3."""
    times = [t for t in samples if t <= when_s + 1e-9]
    if not times:
        raise ValueError('event predates SUMO trace')
    t = max(times)
    if when_s-t > .20001:
        raise ValueError('SUMO sampling gap exceeds 200 ms')
    return t, samples[t]


def _find_start(samples: dict, period_s: float, rounds: int) -> float:
    times = sorted(samples)
    # Starting only after all twenty vehicles have entered avoids oracle TX.
    for t in times:
        if not all(v[3] for v in samples[t].values()):
            continue
        candidate = next((x for x in times if x >= t+1.0-1e-8), None)
        if candidate is None:
            break
        end = candidate + (rounds-1)*period_s + 1.0
        if times[-1] < end:
            continue
        if all(all(v[3] for v in shot.values())
               for st, shot in samples.items() if candidate <= st <= end):
            return candidate
    raise ValueError('SUMO trace never has 20 continuously active vehicles for four rounds')


def create_bundle(mobility: str | Path, dest: str | Path, *, seed: int = 1,
                  rounds: int = 4, period_s: float | None = None,
                  start_s: float | None = None, fault_budget: int = 1,
                  profile: str = 'demo_4s',
                  rsu_x_m: float = 500.0, rsu_y_m: float = 2.0) -> dict:
    policy = parse_profile(profile,period_s)
    period_s = policy.period_ms / 1000
    if rounds != 4 or fault_budget != 1 or seed < 1:
        raise ValueError('Stage9 reference case requires 4 rounds and f=1')
    if (not math.isfinite(rsu_x_m) or not math.isfinite(rsu_y_m) or
            not -100000 <= rsu_x_m <= 100000 or not -100000 <= rsu_y_m <= 100000):
        raise ValueError('invalid roadside unit coordinates')
    rsu_x_cm,rsu_y_cm = round(rsu_x_m*100),round(rsu_y_m*100)
    # Quantize geometry once, then use EXACT same value for role selection,
    # the signed RSU configuration, ns-3 parameters and the verifier.
    rsu_x_m,rsu_y_m = rsu_x_cm/100,rsu_y_cm/100
    samples = read_mobility(mobility)
    start = _find_start(samples, period_s, rounds) if start_s is None else float(start_s)
    if not math.isfinite(start) or start < 0:
        raise ValueError('invalid start time')
    if start+(rounds-1)*period_s+policy.consensus_deadline_ms/1000 > max(samples):
        raise ValueError('SUMO recording too short for full experiment')
    out = Path(dest)
    out.mkdir(parents=True, exist_ok=True)
    payload_dir = out/'payloads'
    payload_dir.mkdir(exist_ok=True)
    auth = IdentityRegistry(seed, VEHICLES)
    sim = DynamicPlatoonSimulator(Config(seed=seed,n_vehicles=20,rounds=4,
                                         fault_budget=1,committee_min=4,
                                         committee_max=4,rsu_x_m=rsu_x_m), 'adaptive')
    messages: list[dict] = []
    rounds_meta = []
    previous_roles: tuple[str, ...] | None = None
    epoch = 0

    def emit(r: int, tag: str, sender: str, targets: list[str],
             at: float | None, value: dict | bytes, vote_mask: int = 0):
        if not targets or any(t not in VEHICLES+['RSU'] for t in targets):
            raise ValueError('invalid wireless recipient')
        blob = value if isinstance(value, bytes) else canonical(value)
        sha = hashlib.sha256(blob).hexdigest()
        rel = f'payloads/{sha}.bin'
        (out/rel).write_bytes(blob)
        record = dict(flow_id=len(messages)+1, round=r, tag=tag, source=sender,
                      targets=';'.join(targets), send_s= '' if at is None else f'{at:.6f}',
                      vote_mask=vote_mask, payload_file=rel, sha256=sha,
                      payload_bytes=len(blob))
        messages.append(record)
        return record

    for r in range(rounds):
        t0 = start + r*period_s
        _, at_start = _sample(samples,t0)
        if not all(at_start[uid][3] for uid in VEHICLES):
            raise ValueError(f'20 vehicles not active at round {r} start')
        # Select committee/collector on the EXACT SUMO x/speed state at round start.
        sim.events.now_ms = t0*1000
        for uid in VEHICLES:
            v = sim.vehicles[uid]
            v.reference_x_m, v.reference_time_ms = at_start[uid][0], t0*1000
            v.speed_mps, v.active = at_start[uid][2], True
        collector, backup, committee = sim._pick_roles(VEHICLES)
        if len(committee) != 4 or collector not in committee or len(set(committee)) != 4:
            raise ValueError('invalid fixed-fault-budget adaptive committee')
        required_evidence = evidence_candidates(at_start,collector,policy.evidence_count)
        if collector not in required_evidence:
            raise ValueError('collector omitted from evidence candidate set')
        roles = tuple(committee)
        if roles != previous_roles:
            epoch += 1
        previous_roles = roles
        q = quorum_size(4,1)
        cfg_body = dict(platoon='P01',round=r,epoch=epoch,members=VEHICLES,
                        committee=committee,quorum=q,fault_budget=1,
                        collector=collector,backup=backup,observed_at_ms=round(t0*1000),
                        rsu_x_cm=rsu_x_cm,rsu_y_cm=rsu_y_cm,
                        round_period_ms=policy.period_ms,
                        collection_window_ms=policy.collection_window_ms,
                        consensus_deadline_ms=policy.consensus_deadline_ms,
                        evidence_members=required_evidence)
        signed_cfg = auth.sign('RSU', cfg_body)
        for i, uid in enumerate(committee):
            emit(r,'config','RSU',[uid],t0+.010+i*.015,signed_cfg)

        state_packets = {}
        state_samples = {}
        candidate_send_order = required_evidence + [uid for uid in VEHICLES
                                                      if uid not in required_evidence]
        for i, uid in enumerate(candidate_send_order):
            if policy.name == 'paper_420ms':
                # All 13 fixed candidate states are sent before the genuine
                # Stage5 80ms collection deadline. The other 7 still transmit
                # but do not silently mutate the pre-signed evidence set.
                emit_t = (t0+.012+i*.004 if i < policy.evidence_count
                          else t0+.090+(i-policy.evidence_count)*.006)
            else:
                emit_t = t0+.130+VEHICLES.index(uid)*.035
            if emit_t - t0 > policy.collection_window_ms/1000+1e-9:
                if uid in required_evidence:
                    raise ValueError('required evidence TX past collection cutoff')
            if emit_t - t0 > policy.consensus_deadline_ms/1000+1e-9:
                raise ValueError('fixed state TX past round deadline')
            observed, shot = _sample(samples, emit_t)
            x, y, speed, active = shot[uid]
            if not active:
                raise ValueError(f'{uid} not active in SUMO at transmit {emit_t:.3f}')
            body = dict(type='state',platoon='P01',vehicle=uid,round=r,
                        position_cm=round(x*100),position_y_cm=round(y*100),
                        speed_cms=round(speed*100),observed_at_ms=round(observed*1000),
                        emergency=False)
            state_packets[uid] = auth.sign(uid,body)
            state_samples[uid] = dict(tx_s=round(emit_t,6),observed_s=observed,
                                      x_cm=body['position_cm'],y_cm=body['position_y_cm'],
                                      speed_cms=body['speed_cms'])
            emit(r,'local_state' if uid == collector else 'state',uid,[collector],
                 emit_t,state_packets[uid])
        ev = [state_packets[uid] for uid in required_evidence]
        report = dict(platoon='P01',round=r,epoch=epoch,expected_members=VEHICLES,
                      received_members=required_evidence,
                      missing_members=sorted(set(VEHICLES)-set(required_evidence)),
                      mean_speed_cms=round(sum(x['body']['speed_cms'] for x in ev)/len(ev)),
                      emergency_ids=[],evidence_root=merkle_root(ev))
        proposal = dict(report=report,evidence=ev,config_hash=digest(cfg_body))
        prop = emit(r,'proposal',collector,[uid for uid in committee if uid != collector],
                    None,encode(proposal,'broadcast_zlib'))

        votes = {}
        for uid in committee:
            vote = auth.sign(uid,dict(platoon='P01',round=r,epoch=epoch,
                                      config_hash=digest(cfg_body),report_digest=digest(report),
                                      voter=uid))
            votes[uid] = vote
            emit(r,'local_vote' if uid==collector else 'vote',uid,[collector],None,vote)
        leader_bit = 1<<committee.index(collector)
        report_masks = []
        for other_members in itertools.combinations([uid for uid in committee if uid!=collector],q-1):
            selected = [collector,*other_members]
            mask = sum(1<<committee.index(uid) for uid in selected)
            qc = dict(digest=digest(report),config=signed_cfg,
                      votes=[votes[uid] for uid in sorted(selected)])
            report_packet = auth.sign(collector,dict(type='platoon_report',sender=collector,
                                                  round=r,report=report,certificate=qc))
            emit(r,'report',collector,['RSU'],None,report_packet,vote_mask=mask)
            report_masks.append(mask)
        ack = auth.sign('RSU',dict(type='report_ack',round=r,
                                  report_digest=digest(report),recipient=collector))
        emit(r,'ack','RSU',[collector],None,ack)
        rounds_meta.append(dict(round=r,start_s=round(t0,6),epoch=epoch,
                                collector=collector,backup=backup,committee=committee,
                                quorum=q,leader_bit=leader_bit,report_masks=sorted(report_masks),
                                evidence_members=required_evidence,
                                round_deadline_s=round(t0+policy.consensus_deadline_ms/1000,6),
                                collection_end_s=round(t0+policy.collection_window_ms/1000,6),
                                report_digest=digest(report),config_hash=digest(cfg_body),
                                state_observations=state_samples,proposal_flow_id=int(prop['flow_id'])))

    manifest = out/'messages.csv'
    with manifest.open('w',newline='',encoding='utf-8') as stream:
        wr = csv.DictWriter(stream, fieldnames=SCHEMA,lineterminator='\n')
        wr.writeheader(); wr.writerows(messages)
    meta = dict(schema='macc_stage9_closed_loop_v2', trace_kind='ACTUAL_SUMO_FCD_MOBILITY',
                radio_kind='NATIVE_NS3_80211P_REQUIRED', semantics='CAUSAL_RX_GATED_HONEST_CASE',
                signers='TEST_ONLY_DETERMINISTIC_ED25519', strategy='adaptive',seed=seed,
                fault_budget=fault_budget,vehicles=20,rounds=rounds,period_s=period_s,
                profile=policy.name,rsu_x_cm=rsu_x_cm,rsu_y_cm=rsu_y_cm,
                round_period_ms=policy.period_ms,
                collection_window_ms=policy.collection_window_ms,
                consensus_deadline_ms=policy.consensus_deadline_ms,
                coverage_min=policy.coverage_min,
                evidence_policy='SUMO_NEAREST_FIXED_CANDIDATE_SUBSET',
                start_s=start, mobility_sha256=hashlib.sha256(Path(mobility).read_bytes()).hexdigest(),
                manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                recorded_rounds=rounds_meta,
                limitations=['One-hop honest-case; immutable SUMO-nearest evidence candidates; strict mode requires 13 of 20 selected states before 80ms; NOT online dynamic subset selection.',
                             'Pre-signed candidate quorum certificates, receiver gating in ns-3; signature audit performed by Python, not inside ns-3.',
                             'No Stage7 NACK or arbitrary malicious actor behavior in this demonstration.'])
    (out/'bundle.json').write_text(json.dumps(meta,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    return {'manifest':str(manifest),'meta':str(out/'bundle.json'),
            'profile':policy.name,'deadline_ms':policy.consensus_deadline_ms,
            'rsu_x_m':rsu_x_m,'rsu_y_m':rsu_y_m,
            'flows':len(messages),'rounds':4,'first_round_s':start,
            'committee_by_round':[x['committee'] for x in rounds_meta]}
