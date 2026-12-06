"""Offline-only truth assessment; NEVER an online protocol validation input.

SUMO motion values are accessible to the researcher, not to committee nodes.
This metric does not imply physical authenticity of malicious sensor claims.
"""
from __future__ import annotations
import json
from pathlib import Path
from .prepare import read_csv,STATE_HEADER
from .verify import decode,unpack,strings,read_rows,TX,PUB_HEADER


def offline_quality(inputs:Path,native:Path)->dict:
    inputs=Path(inputs);native=Path(native)
    # The sampled SUMO states are independently retained by the experiment
    # harness, not by online evidence or report validators.
    truth={(int(r['round']),r['vehicle']):r for r in read_csv(inputs/'states.csv',STATE_HEADER)}
    pub={r['node']:bytes.fromhex(r['public_key_hex'])
         for r in read_csv(inputs/'public_keys.csv',PUB_HEADER)}
    accepted=[];state_errors=[]
    for row in read_rows(native/'tx_messages.csv',TX):
        if int(row['kind'])!=5:continue
        signed=(native/row['file']).read_bytes();report=decode(signed,pub)
        parts=unpack(report.body)
        if len(parts)!=7:continue
        evidence=unpack(parts[5]);round_id=report.round
        declared=[];actual=[];bad=[]
        for raw in evidence:
            m=decode(raw,pub);p=strings(m.body);who=f'V{m.sender:03d}'
            ref=truth.get((round_id,who))
            if ref is None:continue
            declared.append(int(p[3]));actual.append(int(ref['speed_cms']))
            if (int(p[1]),int(p[2]),int(p[3]),int(p[4])) != (
                int(ref['x_cm']),int(ref['y_cm']),int(ref['speed_cms']),int(ref['observed_ms'])):
                bad.append(who)
        if declared:
            accepted.append(dict(round=round_id,states=len(declared),
               declared_mean_cms=(sum(declared)+len(declared)//2)//len(declared),
               sumo_truth_mean_cms=(sum(actual)+len(actual)//2)//len(actual),
               wrong_claimed_members=bad))
            state_errors.extend((round_id,who) for who in bad)
    return dict(schema='macc_stage97_offline_truth_only_v1',
                reports_assessed=len(accepted),false_sensor_claims=len(state_errors),
                reports=accepted,
                notice='Not part of cryptographic certificate validity or ns-3 online decision')
