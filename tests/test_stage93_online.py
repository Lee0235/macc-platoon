"""Stage93 online crypto/causality tests; all fabricated traces are flagged fixture-only.
No test may claim to have run ns-3.38.
"""
from __future__ import annotations
import csv
import hashlib
import json
import math
import os
import shutil
import subprocess
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from macc_platoon.stage93.prepare import prepare,fields
from macc_platoon.stage93.verify import (
    audit,decode,unpack,evidence_of,validate_report,validate_proposal,check_vote,
    expected_states,validate_prepared,read_csv,TX,RX,LOCAL,TXFRAG,RXFRAG)

SOURCE = Path(__file__).resolve().parent.parent
MOBILITY = SOURCE/'examples/sumo_1.27.0_20vehicles_mobility.csv'


def write_csv(path,columns,rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=columns,lineterminator='\n');w.writeheader();w.writerows(rows)


@pytest.fixture
def prepared(tmp_path):
    dest=tmp_path/'prepared'
    report=prepare(MOBILITY,dest)
    return dest,report


def keyring(path):
    with (path/'test_only_keys.csv').open(newline='',encoding='utf-8') as f:
        return {row['node']:bytes.fromhex(row['private_key_hex']) for row in csv.DictReader(f)}


def packet(keys,kind,r,epoch,sender,receiver,body):
    source=21 if sender=='RSU' else int(sender[1:])
    target=0 if receiver=='BCAST' else 21 if receiver=='RSU' else int(receiver[1:])
    unsigned=b'M93C\x01'+bytes([kind,r])+int(epoch).to_bytes(2,'big')+bytes([source,target])+len(body).to_bytes(4,'big')+body
    sig=Ed25519PrivateKey.from_private_bytes(keys[sender]).sign(unsigned)
    return unsigned+sig


def read_ready(prepared):
    base,_=prepared
    with (base/'rounds.csv').open(newline='',encoding='utf-8') as f:rd=list(csv.DictReader(f))
    with (base/'states.csv').open(newline='',encoding='utf-8') as f:states=list(csv.DictReader(f))
    with (base/'public_keys.csv').open(newline='',encoding='utf-8') as f:pub={z['node']:bytes.fromhex(z['public_key_hex']) for z in csv.DictReader(f)}
    expect=expected_states(states);expect['__pubkeys']=pub
    return rd,states,pub,expect,keyring(base)


def mk_evidence(rd,states,keys,pub,expect,n=13):
    chosen=states[:n];signed=[]
    for row in chosen:
        body=fields([rd['config_sha256'],row['x_cm'],row['y_cm'],row['speed_cms'],row['observed_ms']])
        signed.append(packet(keys,2,int(rd['round']),int(rd['epoch']),row['vehicle'],rd['leader'],body))
    decoded=[decode(p,pub) for p in signed]
    return signed,evidence_of(decoded,rd,expect)


def test_prepare_reproducible_and_no_presigned_certificates(prepared,tmp_path):
    base,report=prepared
    assert report['state_rows']==80 and not report['precomputed_qc'] and not report['precomputed_votes'] and not report['precomputed_ack']
    with (base/'states.csv').open(newline='',encoding='utf-8') as f:states=list(csv.DictReader(f))
    assert sorted(set(x['vehicle'] for x in states))==[f'V{i:03d}' for i in range(1,21)]
    assert all(0<=int(row['send_offset_ms'])<80 for row in states)
    second=tmp_path/'again';prepare(MOBILITY,second)
    for f in ('experiment.json','rounds.csv','states.csv','public_keys.csv','test_only_keys.csv'):
        assert (base/f).read_bytes()==(second/f).read_bytes()
    assert validate_prepared(base,MOBILITY)['meta']['schema']=='macc_stage93_online_v1'


def test_signed_config_and_sumo_tampering_rejected(prepared):
    base,_=prepared
    csv_path=base/'states.csv';data=csv_path.read_text()
    first, rest = data.split('\n', 1)
    sample, tail = rest.split('\n', 1)
    parts = sample.split(',');parts[3] = str(int(parts[3])+1)
    csv_path.write_text(first+'\n'+','.join(parts)+'\n'+tail)
    with pytest.raises(ValueError,match='input hash mismatch'):
        validate_prepared(base,MOBILITY)


def test_online_evidence_proposal_and_certificate_cryptographically_bound(prepared):
    rd,states,pub,expect,keys=read_ready(prepared)
    first=rd[0];state0=[x for x in states if x['round']=='0']
    signed,ev=mk_evidence(first,state0,keys,pub,expect,13)
    proposal=packet(keys,3,0,int(first['epoch']),first['leader'],'BCAST',
          fields([first['config_sha256'],ev['root'],str(ev['bitmap']),str(ev['mean']),ev['digest'],ev['evidence']]))
    actual,embedded=validate_proposal(decode(proposal,pub),first,expect)
    assert actual['members']==list(range(1,14))
    assert [m.raw for m in embedded]==signed
    three=first['committee'].split(';')[:3]
    ballots=[]
    for uid in three:
        ballot=packet(keys,4,0,int(first['epoch']),uid,first['leader'],
           fields([first['config_sha256'],ev['digest'],ev['root']]))
        check_vote(decode(ballot,pub),first,ev)
        ballots.append(ballot)
    report=packet(keys,5,0,int(first['epoch']),first['leader'],'RSU',
         fields([first['config_sha256'],ev['digest'],ev['root'],str(ev['bitmap']),str(ev['mean']),ev['evidence'],fields(ballots)]))
    proof,voters=validate_report(decode(report,pub),first,expect)
    assert len(voters)==3 and proof['root']==ev['root']
    with pytest.raises(ValueError,match='insufficient valid signed evidence'):
        mk_evidence(first,state0,keys,pub,expect,12)
    altered=bytearray(signed[0]);altered[25]^=1
    with pytest.raises(ValueError,match='signature'):
        decode(bytes(altered),pub)
    bad_report=packet(keys,5,0,int(first['epoch']),first['leader'],'RSU',
       fields([first['config_sha256'],ev['digest'],ev['root'],str(ev['bitmap']),str(ev['mean']),ev['evidence'],fields(ballots[:2])]))
    with pytest.raises(ValueError,match='quorum'):
        validate_report(decode(bad_report,pub),first,expect)
    duplicate_report=packet(keys,5,0,int(first['epoch']),first['leader'],'RSU',
       fields([first['config_sha256'],ev['digest'],ev['root'],str(ev['bitmap']),str(ev['mean']),ev['evidence'],fields([ballots[0],ballots[0],ballots[1]])]))
    with pytest.raises(ValueError,match='duplicate'):
        validate_report(decode(duplicate_report,pub),first,expect)


def test_test_only_ed25519_cxx_native_core(prepared,tmp_path):
    gpp=shutil.which('g++')
    if not gpp:pytest.skip('g++ not installed')
    exe=tmp_path/'stage93_core_harness'
    source=SOURCE/'tests/stage93_core_harness.cc'
    compile=subprocess.run([gpp,'-std=c++17','-O2',str(source),'-o',str(exe)],capture_output=True,text=True)
    assert compile.returncode==0,compile.stderr
    base,_=prepared
    completed=subprocess.run([str(exe),str(base/'test_only_keys.csv'),str(base/'states.csv')],capture_output=True,text=True)
    assert completed.returncode==0,completed.stderr
    assert 'STAGE93_CORE_AUTHENTICATED_EVIDENCE_QC_PASS' in completed.stdout


def _fixture_trace(prepared,root):
    """Fabricate an intentionally FICTIONAL fixture to test independent auditor only."""
    rd,states,pub,expect,keys=read_ready(prepared)
    root.mkdir(parents=True,exist_ok=True);(root/'signed_payloads').mkdir()
    TXS=[];RXS=[];LOC=[];TXF=[];RXF=[];nextid=1
    def send(t,kind,r,epoch,sender,target,body,rxlist=(),local=False):
        nonlocal nextid
        data=packet(keys,kind,r,epoch,sender,target,body)
        dig=hashlib.sha256(data).hexdigest();rel=f'signed_payloads/{dig}.bin'
        (root/rel).write_bytes(data)
        fid=nextid;nextid+=1
        common=dict(id=fid,round=r,kind=kind,source=sender,target=target,sha256=dig,bytes=len(data),file=rel)
        if local:
            LOC.append(dict(ready_s=f'{t:.6f}',**common))
        else:
            TXS.append(dict(time_s=f'{t:.6f}',**common))
            total=math.ceil(len(data)/900)
            for part in range(total):
                size=16+len(data[part*900:(part+1)*900]);at=t+part*.001
                TXF.append(dict(time_s=f'{at:.6f}',id=fid,source=sender,target=target,
                                fragment=part,total=total,app_wire_bytes=size))
            for receiver,verified in rxlist:
                complete=verified-.00010
                RXS.append(dict(complete_s=f'{complete:.6f}',verified_s=f'{verified:.6f}',id=fid,
                     round=r,kind=kind,receiver=receiver,source=sender,sha256=dig,bytes=len(data),file=rel))
                for part in range(total):
                    size=16+len(data[part*900:(part+1)*900]);at=complete-(total-part-1)*.00020
                    RXF.append(dict(time_s=f'{at:.6f}',id=fid,receiver=receiver,source=sender,
                                   fragment=part,total=total,app_wire_bytes=size))
        return data
    for r,roundinfo in enumerate(rd):
        t0=float(roundinfo['start_s']);epoch=int(roundinfo['epoch']);leader=roundinfo['leader']
        members=roundinfo['committee'].split(';')
        committee=members;chosen=[x for x in states if x['round']==str(r) and int(x['vehicle'][1:])<=13]
        assert len(chosen)==13
        for uid in committee:
            conf=fields(['P01',str(r),str(epoch),str(round(t0*1000)),leader,';'.join(committee),
                         '13','80','420','50000','200'])
            assert hashlib.sha256(conf).hexdigest()==roundinfo['config_sha256']
            send(t0+.001,1,r,epoch,'RSU',uid,conf,[(uid,t0+.006)])
        for row in [x for x in states if x['round']==str(r)]:
            uid=row['vehicle']
            body=fields([roundinfo['config_sha256'],row['x_cm'],row['y_cm'],row['speed_cms'],row['observed_ms']])
            if uid==leader:send(t0+.009,2,r,epoch,uid,uid,body,local=True)
            else:send(t0+.009,2,r,epoch,uid,leader,body,[(leader,t0+.030 if int(uid[1:])<=13 else t0+.120)])
        state_bytes,ev=mk_evidence(roundinfo,chosen,keys,pub,expect,13)
        # Evidence signatures regenerated deterministically equal to TX/LCL bytes above.
        proposal=send(t0+.081,3,r,epoch,leader,'BCAST',
            fields([roundinfo['config_sha256'],ev['root'],str(ev['bitmap']),str(ev['mean']),ev['digest'],ev['evidence']]),
            [(v,t0+.101) for v in committee if v!=leader])
        signed_votes=[]
        for uid in [leader]+[v for v in committee if v!=leader][:2]:
            body=fields([roundinfo['config_sha256'],ev['digest'],ev['root']])
            if uid==leader:
                sig=send(t0+.08005,4,r,epoch,uid,leader,body,local=True)
            else:
                sig=send(t0+.103,4,r,epoch,uid,leader,body,[(leader,t0+.113)])
            signed_votes.append(sig)
        report=send(t0+.124,5,r,epoch,leader,'RSU',
           fields([roundinfo['config_sha256'],ev['digest'],ev['root'],str(ev['bitmap']),str(ev['mean']),ev['evidence'],fields(signed_votes)]),
           [('RSU',t0+.143)])
        send(t0+.145,6,r,epoch,'RSU',leader,
             fields([roundinfo['config_sha256'],ev['digest']]),[(leader,t0+.155)])
    write_csv(root/'tx_messages.csv',TX,TXS)
    write_csv(root/'rx_messages.csv',RX,RXS)
    write_csv(root/'local_messages.csv',LOCAL,LOC)
    write_csv(root/'tx_fragments.csv',TXFRAG,TXF)
    write_csv(root/'rx_fragments.csv',RXFRAG,RXF)
    (root/'native_run.json').write_text(json.dumps(dict(
        mode='online_runtime_ed25519',online_signatures=True,presigned_qc=False,node_count=21,
        collection_window_ms=80,consensus_deadline_ms=420,rsu_x_cm=50000,rsu_y_cm=200,
        sign_cost_us_assumed=50,verify_cost_us_assumed=90,ack_verified_rounds_native=4,
        per_round_acked=[True]*4,synthetic_fixture=True)),encoding='utf-8')
    return root


def test_strict_offline_trace_only_fixture_and_rejects_missing_vote(prepared,tmp_path):
    base,_=prepared;root=_fixture_trace(prepared,tmp_path/'fixture')
    check=audit(base,MOBILITY,root,require_native=False)
    assert check['verdict']=='FIXTURE_CHECK_ONLY' and check['successful_rounds']==4
    # A signed ballot in the report does not count if it was NEVER received.
    csvpath=root/'rx_messages.csv';rows=read_csv(csvpath,RX)
    rows=[x for x in rows if not (x['kind']=='4' and x['round']=='0' and x['source']=='V007')]
    write_csv(csvpath,RX,rows)
    with pytest.raises(ValueError,match='QC includes a vote never actually received'):
        audit(base,MOBILITY,root,require_native=False)


def test_strict_offline_trace_rejects_bad_time_and_missing_fragment(prepared,tmp_path):
    base,_=prepared;root=_fixture_trace(prepared,tmp_path/'fixture')
    rxpath=root/'rx_messages.csv';rows=read_csv(rxpath,RX)
    row=next(x for x in rows if x['kind']=='6' and x['round']=='0')
    row['verified_s']=f"{float(row['verified_s'])+1.0:.6f}"
    write_csv(rxpath,RX,rows)
    with pytest.raises(ValueError,match='successes inconsistent'):
        audit(base,MOBILITY,root,require_native=False)
    # Rebuild fixture and remove one fragment of the report: never accept
    # complete message when a single on-air fragment has no RX record.
    root=_fixture_trace(prepared,tmp_path/'fixture2')
    rxfragpath=root/'rx_fragments.csv';frags=read_csv(rxfragpath,RXFRAG)
    chosen=next(x for x in frags if x['round']=='0') if frags and 'round' in frags[0] else None
    report_id=next(x['id'] for x in read_csv(root/'tx_messages.csv',TX) if x['kind']=='5')
    frags=[x for x in frags if not (x['id']==report_id and x['fragment']=='0')]
    write_csv(rxfragpath,RXFRAG,frags)
    with pytest.raises(ValueError,match='missing RX fragment'):
        audit(base,MOBILITY,root,require_native=False)


def test_online_trace_rejects_unreceived_state_claim_and_unauthenticated_qc(prepared,tmp_path):
    base,_=prepared;root=_fixture_trace(prepared,tmp_path/'evidence')
    rxpath=root/'rx_messages.csv';rows=read_csv(rxpath,RX)
    # Receipt of V001 was necessary for exactly 13; change verified time to late.
    offender=next(x for x in rows if x['kind']=='2' and x['round']=='0' and x['source']=='V001')
    offender['verified_s']=f"{float(offender['verified_s'])+0.100:.6f}"
    write_csv(rxpath,RX,rows)
    with pytest.raises(ValueError,match='proposal evidence differs'):
        audit(base,MOBILITY,root,require_native=False)


def test_signed_vote_for_different_report_rejected(prepared):
    rd,states,pub,expect,keys=read_ready(prepared)
    first=rd[0];rstate=[x for x in states if x['round']=='0']
    _,ev=mk_evidence(first,rstate,keys,pub,expect,13)
    outsider=packet(keys,4,0,int(first['epoch']),'V020',first['leader'],
                    fields([first['config_sha256'],ev['digest'],ev['root']]))
    with pytest.raises(ValueError,match='committee'):
        check_vote(decode(outsider,pub),first,ev)
    conflict=packet(keys,4,0,int(first['epoch']),first['committee'].split(';')[1],first['leader'],
                    fields([first['config_sha256'],'0'*64,ev['root']]))
    with pytest.raises(ValueError,match='different report'):
        check_vote(decode(conflict,pub),first,ev)


def test_synthetic_logs_cannot_be_upgraded_to_native_experiment(prepared,tmp_path):
    base,_=prepared;root=_fixture_trace(prepared,tmp_path/'fake')
    with pytest.raises(ValueError,match='run_record missing'):
        audit(base,MOBILITY,root,require_native=True)


def test_online_trace_rejects_early_rsu_ack(prepared,tmp_path):
    base,_=prepared;root=_fixture_trace(prepared,tmp_path/'early_ack')
    txpath=root/'tx_messages.csv';rows=read_csv(txpath,TX)
    ack=next(x for x in rows if x['kind']=='6' and x['round']=='0')
    ack['time_s']='23.406000'  # RSU has NOT received a report yet.
    write_csv(txpath,TX,rows)
    with pytest.raises(ValueError,match='RSU sent ACK before'):
        audit(base,MOBILITY,root,require_native=False)
