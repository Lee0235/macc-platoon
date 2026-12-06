"""Stage94: deterministic 2x2 preflight/scheduling experiment and fail-closed results.
All generated PCAP test data below are MOCKS, never native wireless measurements.
"""
from __future__ import annotations
import csv,json,shutil,struct,subprocess,sys
from pathlib import Path
import pytest
from macc_platoon.stage94.plan import prepare,validate_plan,pick_start,read_csv,schedule_rows
from macc_platoon.stage94.pcap_arp import parse_arp_frames,summarize_arp,_records
from macc_platoon.stage94.cli import run
from macc_platoon.stage94.diagnose import diagnose

ROOT=Path(__file__).resolve().parent.parent
MOBILITY=ROOT/'examples/sumo_1.27.0_20vehicles_mobility.csv'

@pytest.fixture
def planned(tmp_path):
    base=tmp_path/'prepared';prepare(MOBILITY,base)
    return base


def test_stage94_plan_rounds_and_fully_active_fleet(planned):
    plan=validate_plan(planned,MOBILITY)
    assert plan['start_s']>=25.0 and plan['first_preflight_at_s']<plan['start_s']
    assert plan['mobility_sha256']
    assert set(plan['arms'])=={'cold_burst','cold_spread','preflight_burst','preflight_spread'}
    assert sorted(set(row['vehicle'] for row in read_csv(planned/'states.csv')))==[f'V{i:03d}' for i in range(1,21)]
    assert not list(planned.glob('*qc*'))
    assert not list(planned.glob('*vote*'))


def test_comparable_schedule_seed_and_policy(planned):
    x=read_csv(planned/'schedule_burst.csv');y=read_csv(planned/'schedule_spread.csv')
    assert len(x)==len(y)==80
    assert [(a['round'],a['vehicle']) for a in x]==[(a['round'],a['vehicle']) for a in y]
    assert {int(a['send_offset_ms']) for a in x}<=set(range(8,36))
    assert {int(a['send_offset_ms']) for a in y}==set(range(3,61,3))
    for r in range(4):
        offsets=[int(z['send_offset_ms']) for z in y if z['round']==str(r)]
        assert len(set(offsets))==20 and max(offsets)<=65
    assert schedule_rows(1,'spread')==schedule_rows(1,'spread')


def test_schedule_tamper_rejected(planned):
    file=planned/'schedule_spread.csv'
    file.write_text(file.read_text().replace('3\n','4\n',1))
    with pytest.raises(ValueError,match='digest mismatch'):
        validate_plan(planned,MOBILITY)


def test_preflight_cannot_run_before_fleet_is_active(tmp_path):
    with pytest.raises(ValueError,match='before every SUMO vehicle'):
        prepare(MOBILITY,tmp_path/'bad',start_s=23.4,lead_ms=2000)
    with pytest.raises(ValueError,match='lead'):
        pick_start(MOBILITY,lead_ms=100)


def test_preparation_reproducible_for_paired_experiments(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b'
    prepare(MOBILITY,a,seed=2);prepare(MOBILITY,b,seed=2)
    for item in ['rounds.csv','states.csv','public_keys.csv','test_only_keys.csv',
                 'schedule_burst.csv','schedule_spread.csv','stage94_plan.json']:
        assert (a/item).read_bytes()==(b/item).read_bytes()


def _fake_pcap_packets(path,frames):
    with path.open('wb') as file:
        file.write(b'\xd4\xc3\xb2\xa1'+struct.pack('<HHIIII',2,4,0,0,65535,105))
        for when,frame in frames:
            secs=int(when);us=int((when-secs)*1e6)
            file.write(struct.pack('<IIII',secs,us,len(frame),len(frame))+frame)


def _arp(source,target,op=1):
    # Precisely shaped classic IEEE 802.11 + LLC/SNAP + ARP packet.
    payload=b'\xaa\xaa\x03\x00\x00\x00\x08\x06'
    payload+=b'\x00\x01\x08\x00\x06\x04'+op.to_bytes(2,'big')
    payload+=b'\x00\x11\x22\x33\x44\x55'+bytes(int(i) for i in source.split('.'))
    payload+=b'\x00'*6+bytes(int(i) for i in target.split('.'))
    return b'\x08\x00'+bytes(22)+payload


def test_arp_pcap_retry_accounting_and_resolution_timing(tmp_path):
    tx=_arp('10.93.0.2','10.93.0.7',1)
    answer=_arp('10.93.0.7','10.93.0.2',2)
    _fake_pcap_packets(tmp_path/'online-80211p-1-0.pcap',[(1.0,tx),(2.0,tx),(2.001,answer)])
    _fake_pcap_packets(tmp_path/'online-80211p-6-0.pcap',[(2.0,tx),(2.001,answer)])
    frames=parse_arp_frames(tmp_path)
    counts=summarize_arp(frames)
    assert len(frames)==5
    assert counts['retry_pairs']==1 and counts['retry_request_count']==1
    pair=counts['pairs'][0]
    assert pair['source']=='V001' and pair['target']=='V006'
    assert pair['requests']==2 and pair['replied'] is True
    assert abs(pair["resolution_delay_ms"]-1001.0)<0.002
    assert counts['local_arp_captured_frames']==3


def test_non_pcap_rejected(tmp_path):
    p=tmp_path/'online-80211p-1-0.pcap';p.write_bytes(b'bad'*30)
    with pytest.raises(ValueError,match='format'):
        parse_arp_frames(tmp_path)


def test_runner_refuses_missing_ns3_and_no_fabricated_results(planned,tmp_path):
    output=tmp_path/'run'
    with pytest.raises(RuntimeError,match='genuine ns-3.38'):
        run(tmp_path/'missing_ns3',planned,MOBILITY,output)
    assert (output/'native/failure.json').is_file()
    assert not (output/'native/native_run.json').exists()
    assert not (output/'native/strict_summary.json').exists()


def test_diagnostic_rejects_non_native_fixture_and_arm_mismatch(planned,tmp_path):
    native=tmp_path/'native';native.mkdir()
    (native/'native_run.json').write_text(json.dumps({'stage94_initialization_mode':'cold',
       'stage94_schedule_policy':'spread','stage94_preflight_lead_ms':2000}))
    (native/'schedule_used.csv').write_bytes((planned/'schedule_burst.csv').read_bytes())
    with pytest.raises(ValueError,match='unverified schedule'):
        diagnose(planned,MOBILITY,native,tmp_path/'reports',require_native=False)


def test_stage94_cpp_sync_and_core_compiles(tmp_path):
    a=ROOT/'native_ns3/scratch/macc-stage94.cc'
    b=ROOT/'src/macc_platoon/stage94/native_cpp.cc'
    assert a.read_bytes()==b.read_bytes()
    t=a.read_text()
    assert 'schedule_preflight();' in t and 'load_schedule(schedule);' in t
    assert 'initMode' in t and 'preflight_probe' in t and 'stage94_probe_udp_tx_bytes' in t
    compiler=shutil.which('g++')
    if not compiler:pytest.skip('no C++ compiler')
    header=ROOT/'src/macc_platoon/stage94/online_core94.hpp'
    harness=tmp_path/'core_header.cc'
    harness.write_text('#include "online_core94.hpp"\nint main(){return 0;}\n')
    outcome=subprocess.run([compiler,'-std=c++17','-fsyntax-only','-I'+str(header.parent),str(harness)],
                           capture_output=True,text=True)
    assert outcome.returncode==0,outcome.stderr
