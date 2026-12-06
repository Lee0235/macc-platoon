"""Independent Stage 6 signed-payload audit for native ns-3 inputs.

A receiver output hash match is meaningful only if its original content was
independently accepted as genuine by the protocol's crypto domain.  This audit
verifies all signable envelopes and full proposal evidence/commitments.
"""
from __future__ import annotations
import csv
import json
from pathlib import Path

from macc_platoon.stage5.core import IdentityRegistry, digest, merkle_root
from macc_platoon.stage5.evidence_transport import decode, restore
from macc_platoon.quorum_policy import quorum_size, validate_signed_quorum
from .workload import verify_workload


def audit_signed_workload(manifest: str | Path) -> dict:
    src = Path(manifest)
    verify_workload(src)
    meta_file = src.parent/'workload_metadata.json'
    if not meta_file.exists():
        raise ValueError('missing cryptographic replay metadata')
    meta = json.loads(meta_file.read_text(encoding='utf-8'))
    ids = [f'V{i+1:03d}' for i in range(meta['n_vehicles'])]
    auth = IdentityRegistry(int(meta['seed']), ids)
    with src.open(newline='', encoding='utf-8') as fh:
        rows = list(csv.DictReader(fh))
    configs = {}
    for row in rows:
        if row['tag'] != 'committee_config':
            continue
        packet = json.loads((src.parent/row['payload_file']).read_bytes())
        if not auth.verify('RSU', packet):
            raise ValueError('invalid signed committee configuration')
        k = int(row['round'])
        if k in configs and packet != configs[k]:
            raise ValueError('conflicting signed committee configuration')
        configs[k] = packet

    envelope_count = 0
    verified_evidence = 0
    proposal_count = 0
    reduced_proposals = 0
    verified_reports = 0
    for row in rows:
        tag = row['tag']
        blob = (src.parent/row['payload_file']).read_bytes()
        sender = row['source']
        if tag == 'proposal':
            proposal = decode(blob if row['evidence_mode'] in (
                'broadcast_zlib', 'unicast_zlib', 'unicast_zlib_self') else json.loads(blob),
                row['evidence_mode'])
            rnd = int(row['round'])
            if rnd not in configs or proposal.get('config_hash') != digest(configs[rnd]['body']):
                raise ValueError('proposal has missing/mismatched signed config')
            cfg = configs[rnd]['body']
            if 'local_evidence_vehicle' in proposal:
                # Verification requires an explicit independent local cache;
                # never fabricate the omitted certificate/evidence.
                reduced_proposals += 1
                for item in proposal['evidence']:
                    if not auth.verify(item.get('body',{}).get('vehicle'), item):
                        raise ValueError('bad signature inside reduced proposal')
                    verified_evidence += 1
                continue
            ev = proposal['evidence']
            for item in ev:
                body = item.get('body', {})
                if not auth.verify(body.get('vehicle'), item) or body.get('round') != rnd:
                    raise ValueError('proposal contains invalid signed evidence')
                verified_evidence += 1
            ids_in = [e['body']['vehicle'] for e in ev]
            if (len(ids_in) != len(set(ids_in)) or
                not set(ids_in).issubset(set(cfg['members']))):
                raise ValueError('proposal has duplicate/unknown signed members')
            report = proposal['report']
            speeds = [m['body']['speed_cms'] for m in ev]
            expected = {
                'platoon': 'P01', 'round': rnd, 'epoch': cfg['epoch'],
                'expected_members': cfg['members'],
                'received_members': sorted(ids_in),
                'missing_members': sorted(set(cfg['members']) - set(ids_in)),
                'mean_speed_cms': int(round(sum(speeds)/len(speeds))) if speeds else None,
                'emergency_ids': sorted(m['body']['vehicle'] for m in ev if m['body']['emergency']),
                'evidence_root': merkle_root(sorted(ev, key=lambda m: m['body']['vehicle'])),
            }
            if report != expected:
                raise ValueError('proposal report does not match signed evidence')
            proposal_count += 1
        else:
            packet = json.loads(blob)
            if not auth.verify(sender, packet):
                raise ValueError(f'bad signed envelope in flow {row["flow_id"]} tag={tag}')
            envelope_count += 1
            if tag == 'report' and packet['body'].get('certificate'):
                body = packet['body']; cert = body['certificate']
                rnd = int(row['round'])
                cfg_signed = configs.get(rnd)
                if not cfg_signed or cert.get('config') != cfg_signed:
                    raise ValueError('report has inconsistent signed config')
                cfg = cfg_signed['body']
                report = body['report']
                if cert['digest'] != digest(report) or report['round'] != rnd:
                    raise ValueError('invalid report digest')
                quorum = quorum_size(len(cfg['committee']), cfg['fault_budget'])
                if not validate_signed_quorum(
                    cert['votes'], cfg['committee'], quorum,
                    get_signer=lambda v: v.get('body', {}).get('voter'),
                    validate_vote=lambda v: auth.verify(v.get('body', {}).get('voter'), v)
                      and v['body'].get('round') == rnd
                      and v['body'].get('epoch') == cfg['epoch']
                      and v['body'].get('report_digest') == digest(report)
                      and v['body'].get('config_hash') == digest(cfg),
                ):
                    raise ValueError('invalid report quorum certificate')
                verified_reports += 1
    return {'authentic_signed_envelopes': envelope_count,
            'full_verified_proposals': proposal_count,
            'evidence_signatures_checked': verified_evidence,
            'certificate_checked_reports': verified_reports,
            'reduced_proposals_not_fully_checked': reduced_proposals,
            'identity': 'test_only_deterministic_Ed25519',
            'verdict': 'PARTIAL_LOCAL_CACHE_REQUIRED' if reduced_proposals else 'PASS'}
