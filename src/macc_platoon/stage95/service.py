"""Auditable but NON-EQUIVALENT Direct/Aggregation service cost references.

Direct = independent signed vehicle state delivery at RSU.
Aggregation = signed leader-only aggregate, with NO quorum or independent
witness proof at RSU. An intentionally false leader-signed mean can be accepted:
this is a capability demonstration, NOT an estimated attack probability.
"""
from __future__ import annotations
from collections import defaultdict
from pathlib import Path
import json
from macc_platoon.stage93.verify import (decode,unpackstr,unpack,id_of,name_of,
    _read_native_records,_audit_fragments,_pcap_files,read_csv,expected_states,require,EPS)
from .plan import validate_arm, file_hash
from .verify import _native_provenance


# read_csv() in stage93/stage95 verify requires the exact header, and the
# service arms previously called it without any column list, which raised
# TypeError for direct/aggregation on every run. Spell the header out here.
SERVICE_STATE_COLUMNS=['round','vehicle','observed_ms','x_cm','y_cm','speed_cms','send_offset_ms']


def audit_service(inputs:Path,scheme:str,mobility:Path,native:Path,*,save:bool=True)->dict:
    require(scheme in ('direct','aggregation'),'service reference scheme only')
    arm=Path(inputs).resolve()/'arms'/scheme
    grounded=validate_arm(inputs,scheme,mobility)
    native=Path(native).resolve()
    info=json.loads((native/'native_run.json').read_text())
    require(info.get('mode')=='service_reference_signed_only' and info.get('stage95_scheme')==scheme
        and info.get('stage95_security_class')=='SERVICE_REFERENCE_NO_QUORUM',
        'service run attempted to claim quorum certification')
    require(info.get('consensus_deadline_ms')==420 and info.get('collection_window_ms')==80,
        'service comparison has mismatched deadline')
    record=_native_provenance(native,arm,Path(mobility))
    control=record.get('stage95') or {}
    require(control.get('scheme')==scheme and
            control.get('security_class')=='service_reference_not_equivalent' and
            control.get('profile_sha256')==file_hash(arm/'experiment.json') and
            control.get('plan_sha256')==file_hash(Path(inputs)/'stage95_plan.json'),
            'service comparison source/run plan mismatch')
    common=Path(inputs)/'common'
    schedule=control.get('schedule')
    require(schedule in ('spread','burst') and
            control.get('init_mode')==info.get('stage94_initialization_mode') and
            schedule==info.get('stage94_schedule_policy'),
            'service environment treatment mismatch')
    require((native/'schedule_used.csv').read_bytes()==(common/f'schedule_{schedule}.csv').read_bytes() and
            file_hash(native/'schedule_used.csv')==control.get('schedule_sha256'),
            'service output did not use shared sending schedule')
    probe_count=int(info.get('stage94_probe_udp_tx_count',-1))
    require(probe_count>=0 and info.get('stage94_probe_udp_tx_bytes')==probe_count*8 and
            (control.get('init_mode')!='cold' or probe_count==0) and
            (control.get('init_mode')!='preflight' or probe_count>0),
            'service preflight cost missing or mislabeled')
    require(info.get('run_token')==record.get('run_token'), 'run token does not match')
    require(info.get('pcap_enabled') is True, 'missing 802.11p PCAP')
    pcaps=_pcap_files(native)
    pubkeys={r['node']:bytes.fromhex(r['public_key_hex']) for r in
             read_csv(arm/'public_keys.csv',['node','public_key_hex'])}
    tx,local,rx=_read_native_records(native,pubkeys)
    fragment=_audit_fragments(native,tx,rx)
    require(all(m.kind not in (1,3,4,6) for _,m in tx.values()),
            'service references must not silently transmit a consensus QC/proposal/config/ACK')
    rounds=grounded['rounds'];expected=expected_states(read_csv(arm/'states.csv',SERVICE_STATE_COLUMNS))
    times=defaultdict(list);local_times=defaultdict(list);tx_times=defaultdict(list)
    for done,verified,fid,to,m in rx:times[(m.round,to,m.kind)].append((verified,m))
    for fid,(ready,m) in local.items():local_times[(m.round,m.sender,m.kind)].append((ready,m))
    for fid,(submitted,m) in tx.items():tx_times[(m.round,m.kind)].append((submitted,m))
    rows=[];completed=0;wrong=0
    for rd in rounds:
        rid=int(rd['round']);t0=float(rd['start_s']);deadline=t0+.420;cutoff=t0+.080
        leader=id_of(rd['leader']);conf=rd['config_sha256']
        for _,m in tx_times[(rid,2)]:
            target=21 if scheme=='direct' else leader
            require(m.recipient==target and m.epoch==int(rd['epoch']),
                    'service state wrong RSU/leader recipient or epoch')
            val=unpackstr(m.body);ex=expected[(rid,m.sender)]
            require(val==[conf,str(ex['x']),str(ex['y']),str(ex['speed']),str(ex['observed'])],
                    'signed service state inconsistent with prepared SUMO input')
        seen={}
        receiver=21 if scheme=='direct' else leader
        for t,m in times[(rid,receiver,2)]+local_times[(rid,leader,2)]:
            if m.kind!=2 or (scheme=='direct' and m.recipient!=21):continue
            if t<=(deadline if scheme=='direct' else cutoff)+EPS:
                if m.sender not in seen or seen[m.sender][0]>t:seen[m.sender]=(t,m)
        reports=tx_times[(rid,5)]
        if scheme=='direct':
            require(not reports,'Direct reference must not send a fictional aggregate')
            ok=len(seen)>=13;actual=None;false=False;arrived=None
        else:
            require(len(reports)<=1,'duplicate aggregator reports')
            accepted=[(t,m) for t,m in times[(rid,21,5)] if t<=deadline+EPS]
            if reports:
                tm,p=reports[0]
                require(tm+EPS>=cutoff and tm<=deadline+EPS and p.sender==leader and p.recipient==21,
                    'aggregate report timing/role mismatch')
                body=unpackstr(p.body)
                require(len(body)==5 and body[0]=='SERVICE_AGG95' and body[1]==conf,
                    'aggregate report scheme/config mismatch')
                bitmap=int(body[2]);claimed=int(body[3]);count=int(body[4])
                require(count==bitmap.bit_count() and count>=13 and count<=20,
                    'aggregate claims invalid coverage')
                # Compare to signed states recorded as delivered at the aggregator;
                # this is an OFFLINE audit, not a test the service RSU can perform.
                actual_bitmap=sum(1<<(i-1) for i in seen)
                expected_mean=((sum(expected[(rid,i)]['speed'] for i in seen)+len(seen)//2)//len(seen)
                               if seen else None)
                true_claim=(len(seen)>=13 and bitmap==actual_bitmap and claimed==expected_mean)
                false=not true_claim;actual=expected_mean
                if accepted:
                    require(any(m.raw==p.raw for _,m in accepted),
                        'aggregated report acceptance had no actual transmitted signed report')
                ok=bool(accepted)
                arrived=min((t for t,_ in accepted),default=None)
            else:
                require(not accepted,'unsent report claimed received')
                ok=False;false=False;actual=None;arrived=None
        if ok:completed+=1
        if ok and false:wrong+=1
        rows.append(dict(round=rid,service_goal_on_time=ok,
            signed_state_coverage_observed=len(seen),
            certified_quorum=False,quorum_signatures=0,
            report_arrival_s=arrived,
            accepted_unwitnessed_false_mean=bool(ok and false) if scheme=='aggregation' else None,
            offline_true_mean=actual if scheme=='aggregation' else None))
    require(info['service_goal_completed_rounds']==completed,
            'native service result differs from independent signed delivery audit')
    require(info.get('ack_verified_rounds_native')==0 and not any(info.get('per_round_acked',[])),
            'service results must never claim certified quorum ACK')
    report=dict(verdict='NATIVE_STAGE95_SERVICE_REFERENCE_NOT_SECURITY_EQUIVALENT',
        scheme=scheme,security_class='SERVICE_REFERENCE_NO_QUORUM',
        completed_service_rounds=completed,total_rounds=4,
        accepted_false_leader_signed_aggregate_rounds=wrong,round_details=rows,
        application_fragment_tx_bytes=info['app_fragment_tx_bytes'],
        initialization_probe_bytes=info.get('stage94_probe_udp_tx_bytes',0),
        pcap_files=len(pcaps),**fragment,
        limitation=('Direct authenticates each sender but has no collective quorum or fused report. '
          'Aggregation authenticates the leader only; absent witness evidence, a compromised '
          'authorized leader may submit a signed false aggregate. The injected attack is '
          'a capability test, not a quantified failure probability.'))
    if save:(native/'strict_summary.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report
