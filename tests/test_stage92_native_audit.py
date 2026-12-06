"""Stage 9.2 unit tests NEVER run ns-3 or claim native wireless results."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import pytest

from macc_platoon.stage9.bundle import create_bundle
from macc_platoon.stage9.verify import validate_bundle
from macc_platoon.stage9 import stage92

FCD = Path(__file__).resolve().parents[1] / 'examples' / 'sumo_1.27.0_20vehicles_mobility.csv'


@pytest.fixture(scope='module')
def input_data(tmp_path_factory):
    root = tmp_path_factory.mktemp('stage92_signed_fixture')
    signed = create_bundle(FCD, root / 'signed', seed=1, profile='paper_420ms')
    manifest = Path(signed['manifest'])
    return manifest, validate_bundle(manifest, FCD)


def fixture_only_radio_ledger(tmp_path, signed):
    """Synthetic trace to test *structural* checks only: NOT a native run."""
    manifest, audited = signed
    root = tmp_path / 'synthetic_structural_only'
    root.mkdir()
    (root/'deliveries').mkdir()
    flows = audited['flows']
    chosen = [next(x for x in flows.values() if x['tag'] == name and int(x['round']) == 0)
              for name in ('state','proposal','vote','report','ack')]
    chunk = 900
    tx, rx_frags, delivered, events = [], [], [], []
    for row in chosen:
        fid = int(row['flow_id']); payload = (manifest.parent / row['payload_file']).read_bytes()
        recipients = row['targets'].split(';')
        target = 'BCAST' if row['tag'] == 'proposal' else recipients[0]
        start = float(row['send_s']) if row['send_s'] else audited['meta']['start_s'] + .1
        events.append(dict(time_s=f'{start:.6f}', round=0, event='begin_tx',
                           node=row['source'], detail=str(fid)))
        n = (len(payload)+chunk-1)//chunk
        for i in range(n):
            t = start + 0.001*i
            size = len(payload[i*chunk:(i+1)*chunk])+16
            tx.append(dict(time_s=f'{t:.6f}', flow_id=fid, source=row['source'],
                           target=target, kind=1, fragment=i, app_wire_bytes=size))
            for rec in recipients:
                rx_frags.append(dict(time_s=f'{t+0.0001:.6f}',flow_id=fid,
                    receiver=rec,source=row['source'], fragment=i,total=n,app_wire_bytes=size))
        for rec in recipients:
            t = start+(n-1)*.001+.0002
            file=f'{fid}_{rec}.bin'
            (root/'deliveries'/file).write_bytes(payload)
            delivered.append(dict(flow_id=fid,receiver=rec,complete_s=f'{t:.6f}',
                                  app_bytes=len(payload), file=file))
            events.append(dict(time_s=f'{t:.6f}', round=0, event='complete_rx',
                               node=rec, detail=str(fid)))
    native = dict(simulator='ns-3', mode='rx_gated_closed_loop',
                  node_count=21,pcap_enabled=True,chunk_bytes=chunk,
                  app_tx_bytes=sum(int(r['app_wire_bytes']) for r in tx),
                  app_tx_packets=len(tx), fixture_note='THIS IS NOT NATIVE')
    (root/'native_run.json').write_text(json.dumps(native))
    for name,rows,headers in [
        ('tx.csv',tx,stage92.TX_COLUMNS),
        ('rx_fragments.csv',rx_frags,stage92.RX_COLUMNS),
        ('delivered.csv',delivered,stage92.DELIVERY_COLUMNS),
        ('protocol_events.csv',events,stage92.EVENT_COLUMNS)]:
        with (root/name).open('w', newline='') as f:
            w=csv.DictWriter(f, fieldnames=headers); w.writeheader(); w.writerows(rows)
    (root/'macc-80211p-0-0.pcap').write_bytes(b'\xd4\xc3\xb2\xa1'+b'\x00'*24)
    return root


def _edit_csv(p, f):
    with p.open(newline='') as inp:
        rows=list(csv.DictReader(inp)); fieldnames=list(rows[0])
    f(rows)
    with p.open('w',newline='') as out:
        w=csv.DictWriter(out,fieldnames=fieldnames);w.writeheader();w.writerows(rows)


def test_stage92_input_uses_exact_sumo_420ms_geometry(input_data):
    _, b=input_data
    m=b['meta']
    assert m['profile']=='paper_420ms'
    assert (m['rsu_x_cm'],m['rsu_y_cm'])==(50000,200)
    assert m['round_period_ms']==700
    assert m['consensus_deadline_ms']==420
    assert b['position_observations_checked']==80


def test_stage92_doctor_never_claims_radio_success():
    d=stage92.doctor(Path('/nonexistent/not-ns3'))
    assert not d['launcher_exists']
    assert 'check only' in d['advice']


def test_stage92_strict_requires_new_run_record(input_data,tmp_path):
    manifest, _=input_data
    root=fixture_only_radio_ledger(tmp_path,input_data)
    with pytest.raises(ValueError,match='run_record.json missing'):
        stage92.strict_audit(manifest,FCD,root)


def test_stage92_rejects_unit_test_fixture_even_if_run_record_forged(input_data,tmp_path):
    manifest,_=input_data
    root=fixture_only_radio_ledger(tmp_path,input_data)
    (root/'native_source.cc').write_bytes(stage92._native_source().read_bytes())
    for name in ('ns3_stdout.txt','ns3_stderr.txt','configure.log','build.log'):
        (root/name).write_text('TEST ONLY\n')
    record=dict(schema=stage92.SCHEMA,run_returncode=0,configure_returncode=0,
        build_returncode=0,manifest_sha256=stage92.sha(manifest),
        mobility_sha256=stage92.sha(FCD),run_token='a'*32,
        native_source_sha256=stage92.sha(stage92._native_source()),
        executable_sha256='f'*64,ns3_launcher_sha256='e'*64,ns3_version='3.47',
        artifacts=stage92._raw_artifacts(root))
    (root/'run_record.json').write_text(json.dumps(record))
    with pytest.raises(ValueError,match='completion announcement missing'):
        stage92.strict_audit(manifest,FCD,root)
    (root/'ns3_stdout.txt').write_text('Finished native RX-gated 802.11p quorum case: TEST ONLY\n')
    record['artifacts']=stage92._raw_artifacts(root)
    (root/'run_record.json').write_text(json.dumps(record))
    with pytest.raises(ValueError,match='token/seed/input differs'):
        stage92.strict_audit(manifest,FCD,root)
    native=json.loads((root/'native_run.json').read_text())
    native.update(run_token='a'*32,seed=1,rng_run=1,bundle_id=stage92.sha(manifest))
    (root/'native_run.json').write_text(json.dumps(native))
    record.update(radio_seed=1,rng_run=1,artifacts=stage92._raw_artifacts(root))
    (root/'run_record.json').write_text(json.dumps(record))
    with pytest.raises(ValueError,match='unit-test fixture'):
        stage92.strict_audit(manifest,FCD,root)


def test_fragment_ledger_positive_is_only_structural(input_data,tmp_path):
    root=fixture_only_radio_ledger(tmp_path,input_data)
    r=stage92._trace_audit(root,input_data[1])
    assert r['complete_message_delivery_ratio']==1.0
    assert r['fragment_reception_ratio']==1.0
    assert len(r['pcap_files'])==1
    # Does NOT imply this synthetic ledger satisfies strict native provenance.
    with pytest.raises(ValueError):
        stage92.strict_audit(input_data[0],FCD,root)


def test_fragment_ledger_rejects_orphan_segment(input_data,tmp_path):
    root=fixture_only_radio_ledger(tmp_path,input_data)
    _edit_csv(root/'tx.csv',lambda rows:rows.pop(0))
    with pytest.raises(ValueError,match='TX|fragment RX has no prior'):
        stage92._trace_audit(root,input_data[1])


def test_fragment_ledger_rejects_receiver_time_travel(input_data,tmp_path):
    root=fixture_only_radio_ledger(tmp_path,input_data)
    def bad(rows):
        rows[0]['time_s']='0.001000'
    _edit_csv(root/'rx_fragments.csv',bad)
    with pytest.raises(ValueError,match='prior matching target-specific TX'):
        stage92._trace_audit(root,input_data[1])


def test_fragment_ledger_rejects_fake_complete(input_data,tmp_path):
    root=fixture_only_radio_ledger(tmp_path,input_data)
    _edit_csv(root/'rx_fragments.csv',lambda rows: rows.pop(0))
    with pytest.raises(ValueError,match='completed packet without all earlier fragment'):
        stage92._trace_audit(root,input_data[1])


def test_fragment_ledger_rejects_after_deadline_tx(input_data,tmp_path):
    root=fixture_only_radio_ledger(tmp_path,input_data)
    deadline=input_data[1]['meta']['recorded_rounds'][0]['round_deadline_s']
    def late(rows): rows[0]['time_s']=f'{deadline+.01:.6f}'
    _edit_csv(root/'tx.csv',late)
    with pytest.raises(ValueError,match='outside signed 420 ms deadline'):
        stage92._trace_audit(root,input_data[1])


def test_capture_missing_is_rejected(input_data,tmp_path):
    root=fixture_only_radio_ledger(tmp_path,input_data)
    next(root.glob('*.pcap')).unlink()
    with pytest.raises(ValueError,match='no native PCAP'):
        stage92._trace_audit(root,input_data[1])


def test_ns3_compile_requires_real_source_directory(tmp_path):
    with pytest.raises(ValueError,match='real ns-3 source checkout'):
        stage92.compile_native(tmp_path/'missing',tmp_path/'build')


def test_stage92_no_baseline_results_marked_native(tmp_path):
    with pytest.raises(ValueError,match='no Stage92 native runs'):
        stage92.summarize(tmp_path)


def test_seed_bootstrap_refuses_small_sample_ci():
    assert stage92._bootstrap_ci([1.,0.,1.,1.,0.])==(None,None)
    lo,hi=stage92._bootstrap_ci([i/10 for i in range(10)])
    assert 0 <= lo <= hi <= 1


def test_stage92_compile_logs_but_mock_run_never_counts_as_ns3(input_data,tmp_path):
    """A fake launcher exercises failure handling only. It is NOT real ns-3."""
    import os
    ns3=tmp_path/'not_real_ns3'
    (ns3/'scratch').mkdir(parents=True)
    (ns3/'build'/'scratch').mkdir(parents=True)
    (ns3/'VERSION').write_text('3.47\n')
    launcher=ns3/'ns3'
    launcher.write_text('''#!/usr/bin/env python3
import os,sys,pathlib
args=sys.argv[1:]
if args and args[0]=='build':
 p=pathlib.Path('build/scratch/not-real-ns3-macc-stage9-debug')
 p.write_text('#!/bin/sh\\necho NOT REAL\\n')
 p.chmod(0o755)
if args and args[0]=='run':
 print('NOT REAL NS3 -- no native logs')
 sys.exit(7)
sys.exit(0)
''')
    launcher.chmod(0o755)
    build=stage92.compile_native(ns3,tmp_path/'build_record',replace=True)
    assert build['build_returncode']==0
    assert (tmp_path/'build_record'/'build.log').is_file()
    with pytest.raises(RuntimeError,match='returned code 7'):
        stage92.run_native(ns3,input_data[0],FCD,tmp_path/'failed_native',build,rng_run=1)
    assert (tmp_path/'failed_native'/'failure.json').is_file()
    assert not (tmp_path/'failed_native'/'run_record.json').exists()
    assert not (tmp_path/'failed_native'/'strict_summary.json').exists()
