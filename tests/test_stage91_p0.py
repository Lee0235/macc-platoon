"""Stage 9.1 P0: signed RSU coordinates and strict 420ms timing policy.

Native reception CSVs below are SYNTHETIC UNIT TEST FIXTURES and are NEVER
wireless/ns-3 measurements. Real 802.11p success still needs ns-3 installed.
"""
import csv
import hashlib
import json
from pathlib import Path

import pytest

from macc_platoon.stage9.bundle import create_bundle, PROFILES
from macc_platoon.stage9.cli import _run_ns3
from macc_platoon.stage9.verify import validate_bundle, validate_native
from test_stage9_closed_loop import FCD, _native_test_fixture


def _create(tmp_path, profile='paper_420ms',rsu_x_m=500.):
    plan=create_bundle(FCD,tmp_path/'signed',profile=profile,rsu_x_m=rsu_x_m)
    manifest=Path(plan['manifest'])
    assert validate_bundle(manifest,FCD)['verdict']=='PASS'
    return plan, manifest


def test_two_rsu_choices_reselect_committee_using_sumo(tmp_path):
    _,m500=_create(tmp_path/'a',rsu_x_m=500.)
    _,m200=_create(tmp_path/'b',rsu_x_m=200.)
    a=json.loads((m500.parent/'bundle.json').read_text())
    b=json.loads((m200.parent/'bundle.json').read_text())
    assert a['rsu_x_cm']==50000 and b['rsu_x_cm']==20000
    assert a['recorded_rounds'][0]['collector']=='V006'
    assert b['recorded_rounds'][0]['collector']=='V013'
    assert a['recorded_rounds'][0]['committee']!=b['recorded_rounds'][0]['committee']
    assert a['manifest_sha256']!=b['manifest_sha256']


def test_signature_binds_rsu_and_round_limits(tmp_path):
    _,manifest=_create(tmp_path)
    meta_path=manifest.parent/'bundle.json';meta=json.loads(meta_path.read_text())
    meta['rsu_x_cm']=20000
    meta_path.write_text(json.dumps(meta))
    with pytest.raises(ValueError,match='signed RSU position/timing'):
        validate_bundle(manifest,FCD)


@pytest.mark.parametrize('field,wrong',[
    ('round_period_ms',4000),('collection_window_ms',1000),
    ('consensus_deadline_ms',1500),('coverage_min',1.0)
])
def test_cannot_weaken_signed_paper_policy(tmp_path,field,wrong):
    _,manifest=_create(tmp_path)
    path=manifest.parent/'bundle.json';meta=json.loads(path.read_text())
    meta[field]=wrong;path.write_text(json.dumps(meta))
    with pytest.raises(ValueError,match='signed profile/collection/deadline'):
        validate_bundle(manifest,FCD)


def test_strict_policy_covers_13_from_20_before_80ms(tmp_path):
    plan,manifest=_create(tmp_path)
    att=validate_bundle(manifest,FCD);meta=att['meta']
    assert plan['profile']=='paper_420ms'
    assert (meta['round_period_ms'],meta['collection_window_ms'],
            meta['consensus_deadline_ms'],meta['coverage_min'])==(700,80,420,.65)
    assert att['position_observations_checked']==80
    assert att['candidate_quorum_certificates_checked']==12
    assert len(att['flows'])==132
    for r in range(4):
        round_meta=meta['recorded_rounds'][r]
        t0=round_meta['start_s']
        assert len(round_meta['evidence_members'])==13
        assert round_meta['round_deadline_s']==pytest.approx(t0+.420)
        assert round_meta['collection_end_s']==pytest.approx(t0+.080)
        assert t0==pytest.approx(meta['start_s']+r*.7)
        for row in csv.DictReader(manifest.open()):
            if int(row['round'])==r and row['tag'] in ('state','local_state'):
                t=float(row['send_s'])
                assert t<=t0+.420+1e-8
                if row['source'] in round_meta['evidence_members']:
                    assert t<=t0+.080+1e-8


def test_strict_ack_after_420ms_never_counts_as_success(tmp_path):
    _,manifest=_create(tmp_path)
    native=_native_test_fixture(manifest,tmp_path)
    accepted=validate_native(manifest,FCD,native,tmp_path/'initial.json')
    assert accepted['success_rounds']==4  # synthetic fixture, NOT ns-3
    tx_path=native/'tx.csv';rx_path=native/'delivered.csv'
    tx=list(csv.DictReader(tx_path.open()));rx=list(csv.DictReader(rx_path.open()))
    ack_id=next(int(row['flow_id']) for row in csv.DictReader(manifest.open())
                if row['tag']=='ack' and int(row['round'])==0)
    start=accepted['round_details'][0]['deadline_s']-.420
    for row in tx:
        if int(row['flow_id'])==ack_id:row['time_s']=f'{start+.500:.6f}'
    for row in rx:
        if int(row['flow_id'])==ack_id:row['complete_s']=f'{start+.505:.6f}'
    with tx_path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=tx[0].keys());w.writeheader();w.writerows(tx)
    with rx_path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rx[0].keys());w.writeheader();w.writerows(rx)
    rejected=validate_native(manifest,FCD,native,tmp_path/'late.json')
    assert rejected['success_rounds']==3
    assert not rejected['round_details'][0]['closed_loop_success']


def test_strict_missing_required_evidence_blocks_proposal(tmp_path):
    _,manifest=_create(tmp_path)
    native=_native_test_fixture(manifest,tmp_path)
    meta=json.loads((manifest.parent/'bundle.json').read_text())
    uid=next(u for u in meta['recorded_rounds'][0]['evidence_members']
             if u!=meta['recorded_rounds'][0]['collector'])
    fid=int(next(r['flow_id'] for r in csv.DictReader(manifest.open())
                 if int(r['round'])==0 and r['tag']=='state' and r['source']==uid))
    p=native/'delivered.csv';rows=list(csv.DictReader(p.open()))
    rows=[row for row in rows if int(row['flow_id'])!=fid]
    with p.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys());w.writeheader();w.writerows(rows)
    result=validate_native(manifest,FCD,native,tmp_path/'missing.json')
    assert result['success_rounds']==3


def test_native_rsu_and_deadline_mismatch_refused(tmp_path):
    _,manifest=_create(tmp_path)
    native=_native_test_fixture(manifest,tmp_path)
    path=native/'native_run.json';run=json.loads(path.read_text())
    run['rsu_x_cm']=20000;path.write_text(json.dumps(run))
    with pytest.raises(ValueError,match='native RSU geometry differs'):
        validate_native(manifest,FCD,native,tmp_path/'notok.json')
    run['rsu_x_cm']=50000;run['consensus_deadline_ms']=3000
    path.write_text(json.dumps(run))
    with pytest.raises(ValueError,match='native runtime deadline/period'):
        validate_native(manifest,FCD,native,tmp_path/'notok.json')


def test_cli_cannot_override_signed_rsu(tmp_path):
    _,manifest=_create(tmp_path)
    fake_ns3=tmp_path/'ns3';fake_ns3.mkdir()
    (fake_ns3/'ns3').write_text('#!/bin/sh\nexit 1\n')
    with pytest.raises(ValueError,match='requested native RSU position differs'):
        _run_ns3(fake_ns3,manifest,FCD,tmp_path/'native',rsu_x=200.)


def test_demo_and_strict_profiles_cannot_be_mislabeled(tmp_path):
    _,manifest=_create(tmp_path,profile='demo_4s')
    meta=json.loads((manifest.parent/'bundle.json').read_text())
    assert meta['profile']=='demo_4s'
    assert meta['round_period_ms']==4000 and meta['consensus_deadline_ms']==1500
    assert meta['coverage_min']==1.0
    assert validate_bundle(manifest,FCD)['verdict']=='PASS'
    with pytest.raises(ValueError,match='round period differs'):
        create_bundle(FCD,tmp_path/'inconsistent',profile='paper_420ms',period_s=4.)


def test_native_source_shipped_and_embedded_copy_identical():
    root=Path(__file__).resolve().parents[1]
    a=(root/'native_ns3/scratch/macc-stage9.cc').read_bytes()
    b=(root/'src/macc_platoon/stage9/native_cpp.cc').read_bytes()
    assert a==b
    for guard in [b'consensusDeadlineMs',b'collectionWindowMs',b'requiredMasks',
                  b'blocked_after_deadline',b'late_state_ignored',b'rsu_y_cm']:
        assert guard in a
