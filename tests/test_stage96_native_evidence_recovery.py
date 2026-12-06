"""Stage96 unit/negative tests. These are NOT ns-3 throughput measurements."""
import csv
import hashlib
import json
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
import pytest
from macc_platoon.stage96.cli import (run,summarize,TRANSPORTS,sources)
from macc_platoon.stage96.verify import (
    _verified_transport_from_chunks,_audit_fragments,TXFRAG,RXFRAG,AIR_TX,AIR_RX,Signed)
from macc_platoon.stage95.plan import prepare

ROOT=Path(__file__).parents[1]
MOBILITY=ROOT/'examples/sumo_1.27.0_20vehicles_mobility.csv'


def make_one_evidence_frame(fid,proposal,compress=True):
    content=(zlib.compress(proposal,6) if compress else proposal)
    body=len(proposal).to_bytes(4,'big')+hashlib.sha256(proposal).digest()+content
    size=30
    chunks=[body[i:i+size] for i in range(0,len(body),size)]
    frames=[]
    for part,chunk in enumerate(chunks):
        frames.append(struct.pack('!IIHHBBH',0x4D393346,fid,part,len(chunks),2,
                  int(bool(compress)),len(chunk))+chunk)
    return frames


def test_zlib_lossless_bounded_and_tamper_rejected():
    proposal=b'SIGNED_PROPOSAL_1234567890'*25
    encoded=len(proposal).to_bytes(4,'big')+hashlib.sha256(proposal).digest()+zlib.compress(proposal,6)
    assert _verified_transport_from_chunks([encoded],proposal,1)==len(encoded)
    with pytest.raises(ValueError,match='digest'):
        _verified_transport_from_chunks([encoded],proposal+b'X',1)
    with pytest.raises((ValueError,zlib.error)):
        _verified_transport_from_chunks([encoded[:-3]],proposal,1)
    with pytest.raises(ValueError,match='proposal'):
        _verified_transport_from_chunks([encoded[:36]+b'not-zlib'],proposal,0)


def test_plan_does_not_impute_missing_native_trials():
    rows=[]
    for treatment,number,bytes_ in [('raw_unicast',1,2000),('nack_selective',3,1800)]:
        rows.append(dict(scheme='fixed4',rng_run=1,transport=treatment,
             status='NATIVE_INDEPENDENTLY_AUDITED',completed_rounds=number,
             socket_submission_bytes=bytes_,evidence_air_socket_bytes=bytes_-100))
    summary=summarize(rows)
    assert len(summary['native_contrasts'])==1
    assert summary['native_contrasts'][0]['delta_certified_success_rounds']==2
    assert summary['native_contrasts'][0]['delta_socket_submission_bytes']==-200
    assert not summarize(rows[1:])['native_contrasts']
    assert not summarize([{**rows[0],'status':'FAILED'},rows[1]])['native_contrasts']


def test_native_source_and_wheel_sources_are_isolated():
    src,hdr,transport=sources()
    assert all(p.is_file() for p in (src,hdr,transport))
    assert 'void issue_nack' in src.read_text()
    assert 'void accept_nack' in src.read_text()
    assert 'evidence_fragment_tx' in src.read_text()
    assert 'stage96_transport' in src.read_text()
    assert 'M::NACK' in src.read_text()
    assert 'Zlib' in transport.read_text()
    assert (ROOT/'native_ns3/scratch/macc-stage96.cc').read_bytes()==src.read_bytes()


def test_no_real_ns3_yields_failure_not_false_success(tmp_path):
    inputs=tmp_path/'inputs';prepare(MOBILITY,inputs)
    target=tmp_path/'broken'
    with pytest.raises(RuntimeError,match='genuine ns-3.38'):
        run(tmp_path/'not_an_ns3',inputs,MOBILITY,target,scheme='fixed4',transport='nack_fallback')
    assert (target/'native/failure.json').exists()
    assert not (target/'native/strict_summary.json').exists()


def test_actual_libz_and_ed25519_harness(tmp_path):
    compiler=shutil.which('g++')
    if not compiler:pytest.skip('g++ missing')
    inputs=tmp_path/'inputs';prepare(MOBILITY,inputs)
    exe=tmp_path/'core96'
    build=subprocess.run([compiler,'-std=c++17','-O2',
        str(ROOT/'tests/stage96_transport_harness.cc'),'-ldl','-o',str(exe)],
        capture_output=True,text=True)
    assert build.returncode==0,build.stderr
    test=subprocess.run([str(exe),str(inputs/'arms/fixed4/test_only_keys.csv')],
        capture_output=True,text=True)
    assert test.returncode==0,test.stderr
    assert 'STAGE96_ZLIB_ED25519_AND_SELECTIVE_NACK_PASS' in test.stdout


def fixture_radio(root:Path,phase='initial_broadcast',with_nack=False):
    root.mkdir(parents=True,exist_ok=True)
    signed=b'M93C\x01'+bytes([3,0])+b'0'*200  # signed decoding NOT claimed by this fixture
    fid=12
    frames=make_one_evidence_frame(fid,signed,True)
    payloads=root/'air_frames';payloads.mkdir()
    txrows=[];rxrows=[];gentx=[];genrx=[]
    for j,f in enumerate(frames):
        digest=hashlib.sha256(f).hexdigest();file=payloads/(digest+'.bin');file.write_bytes(f)
        t=1.0+j*0.002
        phase_row=phase
        txrows.append(dict(time_s=f'{t:.6f}',id=fid,round=0,source='V001',target='V002' if phase=='fallback_retx' else 'BCAST',
            fragment=j,total=len(frames),codec=1,phase=phase_row,sha256=digest,bytes=len(f),file='air_frames/'+file.name))
        rxrows.append(dict(time_s=f'{t+.001:.6f}',id=fid,round=0,receiver='V002',source='V001',fragment=j,total=len(frames),
            codec=1,sha256=digest,bytes=len(f),file='air_frames/'+file.name))
        gentx.append(dict(time_s=f'{t:.6f}',id=fid,source='V001',target=txrows[-1]['target'],
           fragment=j,total=len(frames),app_wire_bytes=len(f)))
        genrx.append(dict(time_s=f'{t+.001:.6f}',id=fid,receiver='V002',source='V001',
           fragment=j,total=len(frames),app_wire_bytes=len(f)))
    def write(name,headers,rows):
        with (root/name).open('w',newline='') as out:
            csvw=csv.DictWriter(out,fieldnames=headers);csvw.writeheader();csvw.writerows(rows)
    write('evidence_frames_tx.csv',AIR_TX,txrows)
    write('evidence_frames_rx.csv',AIR_RX,rxrows)
    write('tx_fragments.csv',TXFRAG,gentx)
    write('rx_fragments.csv',RXFRAG,genrx)
    codec='ZLIB_LEVEL6'
    (root/'native_run.json').write_text(json.dumps(dict(stage96_transport='nack_selective' if phase=='nack_retx' else 'nack_fallback' if phase=='fallback_retx' else 'compressed_broadcast',
       stage96_nack_tx=0,stage96_nack_rx=0,stage96_evidence_air_tx_bytes=sum(len(x) for x in frames))))
    proposal=Signed(3,0,1,1,0,b'',signed)
    sent={fid:(.9,proposal)}
    rx=[(1.+(len(frames)-1)*.002+.001,1.01,fid,2,proposal)]
    return sent,rx


def test_independent_air_reassembly_and_missing_fragment_rejected(tmp_path):
    native=tmp_path/'good'
    tx,rx=fixture_radio(native)
    r=_audit_fragments(native,tx,rx)
    assert r['evidence_fragment_rx']==r['evidence_fragment_tx']>0
    entries=list(csv.DictReader((native/'evidence_frames_rx.csv').open()))
    with (native/'evidence_frames_rx.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=AIR_RX);w.writeheader();w.writerows(entries[:-1])
    with pytest.raises(ValueError):_audit_fragments(native,tx,rx)


def test_recovery_air_send_requires_actual_delivered_signed_nack(tmp_path):
    native=tmp_path/'unjustified'
    tx,rx=fixture_radio(native,phase='nack_retx')
    with pytest.raises(ValueError,match='recovery TX preceded'):
        _audit_fragments(native,tx,rx)
