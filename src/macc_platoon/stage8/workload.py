"""Export exact serialized Stage 6 signed network transmissions for ns-3.

The network is run once under a reproducible reference model to obtain the
application-generated *offered load*.  ns-3 replay never feeds radio outcomes
back into the Python protocol: no coupled consensus success claims are made.
"""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import replace
from pathlib import Path

from macc_platoon.stage5.core import Config, canonical
from macc_platoon.stage5.protocol import DynamicPlatoonSimulator


COLUMNS = ['flow_id', 'send_s', 'source', 'targets', 'kind', 'round', 'tag',
           'payload_file', 'sha256', 'payload_bytes', 'strategy', 'evidence_mode']


def collect_reference_traffic(dest: str | Path, *, n_vehicles: int = 20,
                              rounds: int = 4, seed: int = 1,
                              strategy: str = 'adaptive',
                              evidence_mode: str = 'broadcast_zlib',
                              offset_s: float = 20., fault_budget: int = 1) -> dict:
    """Generate a replay manifest using actual Stage 6 signed application data.

    Stored files include original signatures, proof fields and real compression.
    Packets are not replayed through the Python reference radio twice.
    """
    if strategy not in ('direct', 'aggregation', 'fixed', 'adaptive'):
        raise ValueError('unrecognized strategy')
    if evidence_mode not in ('raw', 'broadcast_raw', 'unicast_zlib',
                             'unicast_zlib_self', 'broadcast_zlib'):
        raise ValueError('unknown evidence mode')
    if offset_s < 0 or not 1 <= rounds <= 1000:
        raise ValueError('invalid start offset or number of rounds')
    base = Config(seed=seed, n_vehicles=n_vehicles, rounds=rounds,
                  fault_budget=fault_budget, fixed_committee=7,
                  committee_min=4, committee_max=7,
                  v2v_loss=0.0, v2i_loss=0.0, retry_limit=0,
                  evidence_transport=evidence_mode,
                  v2v_range_m=10_000., v2i_range_m=10_000.)
    sim = DynamicPlatoonSimulator(base, strategy)
    out = Path(dest)
    packets = out/'payloads'
    packets.mkdir(parents=True, exist_ok=True)
    events = []
    counters = {'send': 0, 'broadcast': 0}
    send_original = sim.network.send
    broadcast_original = sim.network.send_broadcast

    def record(source: str, targets: str, tag: str, rnd: int, payload, kind: str):
        blob = payload if isinstance(payload, bytes) else canonical(payload)
        digest = hashlib.sha256(blob).hexdigest()
        fname = f'payloads/{digest}.bin'
        path = out/fname
        if not path.exists():
            path.write_bytes(blob)
        events.append({
            'flow_id': len(events) + 1, 'send_s': f'{offset_s + sim.events.now_ms/1000:.6f}',
            'source': source, 'targets': targets, 'kind': kind, 'round': rnd,
            'tag': tag, 'payload_file': fname, 'sha256': digest,
            'payload_bytes': len(blob), 'strategy': strategy,
            'evidence_mode': evidence_mode,
        })
        counters['broadcast' if kind == 'broadcast' else 'send'] += 1

    def send(source, dest_id, tag, rnd, payload, callback, retries=None):
        record(source, dest_id, tag, rnd, payload, 'unicast')
        return send_original(source, dest_id, tag, rnd, payload, callback, retries)

    def broadcast(source, dest_ids, tag, rnd, payload, callback):
        record(source, ';'.join(sorted(set(dest_ids))), tag, rnd, payload, 'broadcast')
        return broadcast_original(source, dest_ids, tag, rnd, payload, callback)

    sim.network.send = send
    sim.network.send_broadcast = broadcast
    result = sim.run()
    if not result['simulation_complete']:
        raise RuntimeError('reference network did not fully drain')
    csv_path = out/'workload.csv'
    with csv_path.open('w', newline='', encoding='utf-8') as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(events)
    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    meta = {
        'producer': 'MACC_Platoon_Stage6_v0.5.0',
        'source_kind': 'SIMULATED_PROTOCOL_GENERATED_OFFERED_LOAD',
        'semantics': 'OPEN_LOOP_REPLAY_NOT_FEEDBACK_COUPLED_CONSENSUS',
        'security_budget_f': fault_budget,
        'seed': seed, 'n_vehicles': n_vehicles, 'rounds': rounds,
        'strategy': strategy, 'evidence_mode': evidence_mode,
        'start_offset_s': offset_s, 'total_flows': len(events),
        'proposal_flows': sum(e['tag'] == 'proposal' for e in events),
        'application_bytes': sum(e['payload_bytes'] for e in events),
        'reference_delivered_rounds': result['report_delivered_rounds'],
        'reference_result_is_not_ns3': True,
        'workload_sha256': digest,
    }
    (out/'workload_metadata.json').write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')
    return {'manifest': str(csv_path), 'metadata': str(out/'workload_metadata.json'), **meta}


def verify_workload(manifest: str | Path) -> dict:
    """Fail closed on corrupted/missing payloads, unsafe paths and duplicate IDs."""
    src = Path(manifest)
    with src.open(newline='', encoding='utf-8') as inp:
        reader = csv.DictReader(inp)
        if reader.fieldnames != COLUMNS:
            raise ValueError('workload columns do not match Stage 8 protocol')
        previous = set()
        count = 0
        for row in reader:
            key = int(row['flow_id'])
            if key <= 0 or key in previous:
                raise ValueError('invalid or duplicate flow_id')
            previous.add(key)
            rel = Path(row['payload_file'])
            if rel.is_absolute() or '..' in rel.parts or not rel.parts or rel.parts[0] != 'payloads':
                raise ValueError('unsafe workload payload path')
            blob = (src.parent/rel).read_bytes()
            if (len(blob) != int(row['payload_bytes']) or
                    hashlib.sha256(blob).hexdigest() != row['sha256']):
                raise ValueError(f'corrupted signed payload at flow {key}')
            if row['kind'] not in ('broadcast', 'unicast'):
                raise ValueError('unknown transmission kind')
            if row['source'] != 'RSU' and not row['source'].startswith('V'):
                raise ValueError('invalid source name')
            if not row['targets'] or not row['tag']:
                raise ValueError('missing recipient or message tag')
            count += 1
    if not count:
        raise ValueError('empty workload')
    return {'verified_flows': count, 'manifest': str(src)}
