"""Strict Stage93 audit plus Stage94 latency/ARP cause decomposition.

A delayed or absent UDP fragment alone cannot prove collision or PHY loss.
Failure labels are observation-level and ARP associations are correlations.
"""
from __future__ import annotations
import csv,json,math
from collections import defaultdict,Counter
from pathlib import Path
from macc_platoon.stage93.verify import audit as stage93_audit
from .plan import validate_plan,sha,read_csv
from .pcap_arp import parse_arp_frames,summarize_arp,write_rows


def diagnose(inputs:Path,mobility:Path,run_dir:Path,report_dir:Path,
             *,require_native:bool=True)->dict:
    inputs=Path(inputs).resolve();mobility=Path(mobility).resolve();run_dir=Path(run_dir).resolve()
    report_dir=Path(report_dir).resolve()
    # Reports are outside the immutable native run inventory.
    if report_dir==run_dir or run_dir in report_dir.parents:
        raise ValueError('diagnostic reports must not be nested under immutable native run')
    plan=validate_plan(inputs,mobility)
    native=json.loads((run_dir/'native_run.json').read_text(encoding='utf8'))
    record=json.loads((run_dir/'run_record.json').read_text(encoding='utf8')) if require_native else None
    mode=native.get('stage94_initialization_mode')
    schedule=native.get('stage94_schedule_policy')
    if mode not in ('cold','preflight') or schedule not in ('burst','spread'):
        raise ValueError('not a Stage94 controlled native result')
    if native.get('stage94_preflight_lead_ms')!=plan['preflight_lead_ms']:
        raise ValueError('preflight timing differs from study plan')
    if record is not None:
        variant=record.get('stage94') or {}
        if variant.get('initialization_mode')!=mode or variant.get('schedule_policy')!=schedule:
            raise ValueError('Stage94 arm mismatches provenance')
        if variant.get('schedule_sha256')!=plan['schedules'][schedule]['sha256']:
            raise ValueError('run schedule cannot be traced to signed study plan')
        if variant.get('study_plan_sha256')!=sha(inputs/'stage94_plan.json'):
            raise ValueError('study plan changed since ns-3 execution')
    if sha(run_dir/'schedule_used.csv')!=plan['schedules'][schedule]['sha256']:
        raise ValueError('unverified schedule used by native C++')
    # Stage93 independently recomputes signed evidence, QC, TX/RX/fragment
    # causality and time windows. Fixture runs remain fixture-only.
    checked=stage93_audit(inputs,mobility,run_dir,require_native=require_native)
    initrows=read_csv(run_dir/'initialization_events.csv')
    sends=[r for r in initrows if r.get('direction')=='TX' and r['status']=='SUBMITTED']
    deliveries=[r for r in initrows if r.get('direction')=='RX' and r['status']=='DELIVERED']
    if mode=='cold' and (sends or deliveries or native.get('stage94_probe_udp_tx_count')!=0):
        raise ValueError('cold baseline contains hidden preflight traffic')
    if mode=='preflight' and not sends:
        raise ValueError('preflight mode silently omitted initialization cost')
    if int(native['stage94_probe_udp_tx_count'])!=len(sends) or int(native['stage94_probe_udp_rx_count'])!=len(deliveries):
        raise ValueError('initialization probe counters do not match native raw events')
    init_bytes=sum(int(r['udp_payload_bytes']) for r in sends)
    if init_bytes!=int(native['stage94_probe_udp_tx_bytes']):
        raise ValueError('initialization byte accounting mismatch')
    first=float(plan['start_s'])
    if any(float(r['time_s'])>=first for r in sends):
        raise ValueError('preflight TX leaked into consensus time window')
    frames=parse_arp_frames(run_dir) if require_native else []
    arp=summarize_arp(frames)
    round_rows=read_csv(inputs/'rounds.csv')
    chosen={(int(z['round']),z['vehicle']):int(z['send_offset_ms'])
            for z in read_csv(inputs/plan['schedules'][schedule]['filename'])}
    signed_tx=read_csv(run_dir/'tx_messages.csv')
    local_tx=read_csv(run_dir/'local_messages.csv')
    rx=read_csv(run_dir/'rx_messages.csv')
    tx_frag=read_csv(run_dir/'tx_fragments.csv')
    rx_frag=read_csv(run_dir/'rx_fragments.csv')
    live=defaultdict(list);tmap={}
    for item in signed_tx+local_tx:
        if int(item['kind'])!=2:continue
        key=(int(item['round']),item['source'])
        live[key].append(float(item.get('time_s',item.get('ready_s','0'))))
        tmap[int(item['id'])]=key
    valid=defaultdict(list)
    for item in rx:
        if int(item['id']) in tmap:
            valid[tmap[int(item['id'])]].append(float(item['verified_s']))
    for item in local_tx:
        if int(item['kind'])==2:valid[(int(item['round']),item['source'])].append(float(item['ready_s']))
    fragment_out=Counter(int(f['id']) for f in tx_frag)
    fragment_in=Counter(int(f['id']) for f in rx_frag)
    # ARP correlation only. Do not claim specific physical cause.
    pair_retry={(v['source'],v['target']):v['retries'] for v in arp['pairs']}
    result_rows=[]
    for rd in round_rows:
        r=int(rd['round']);t0=float(rd['start_s']);leader=rd['leader']
        for v in [f'V{i:03d}' for i in range(1,21)]:
            key=(r,v);start=min(live.get(key,[math.inf]));finish=min(valid.get(key,[math.inf]))
            ontime=finish<=t0+0.080+1e-6
            late=(math.isfinite(finish) and not ontime)
            related=[int(z['id']) for z in signed_tx if (int(z['round']),z['source'])==key and int(z['kind'])==2]
            parts_sent=sum(fragment_out[x] for x in related)
            parts_received=sum(fragment_in[x] for x in related)
            if ontime: cause='TIMELY_VERIFIED'
            elif late: cause='LATE_VERIFIED'
            elif not math.isfinite(start):cause='NO_SIGNED_TX'
            elif parts_sent==0:cause='APP_FRAGMENT_SUBMISSION_BLOCKED'
            elif parts_received==0:cause='NO_RECORDED_FRAGMENT_RX'
            else:cause='INCOMPLETE_FRAGMENT_RECEPTION'
            # Only a correlational flag, never an asserted causal diagnosis.
            result_rows.append(dict(round=r,vehicle=v,collector=leader,
                  scheduled_offset_ms=chosen[key],signed_tx_s=(round(start,6) if math.isfinite(start) else ''),
                  verified_s=(round(finish,6) if math.isfinite(finish) else ''),
                  timed_state=ontime,late_complete=late,
                  fragment_submissions=parts_sent,fragment_receptions=parts_received,
                  arp_retries_on_link=pair_retry.get((v,leader),0),observed_status=cause))
    summaries=[]
    by_round=defaultdict(list)
    for row in result_rows:by_round[row['round']].append(row)
    for rd in checked['round_details']:
        r=rd['round'];events=by_round[r];counts=Counter(z['observed_status'] for z in events)
        if rd['ack_verified_before_deadline']:primary='ACK_WITHIN_420MS'
        elif len([z for z in events if z['timed_state']])<13:primary='STATE_COLLECTION_BELOW_13'
        elif not rd['proposal_transmitted']:primary='NO_PROPOSAL_AFTER_COVERAGE'
        elif not rd['online_certificate_transmitted']:primary='PROPOSAL_OR_QUORUM_FAILURE'
        else:primary='RSU_REPORT_OR_ACK_NOT_ON_TIME'
        summaries.append({**rd,'observed_primary_stage':primary,
                          'state_delivery_counts':dict(counts)})
    report=dict(schema='macc_stage94_diagnostic_v1',
        verdict=('NATIVE_STAGE94_DIAGNOSTICS' if require_native else 'FIXTURE_ONLY_NEVER_NATIVE'),
        arm=f'{mode}_{schedule}',seed=plan['seed'],
        rng_run=(record.get('rng_run') if record else None),
        successful_rounds=checked['successful_rounds'],total_rounds=4,
        state_signed_timely=sum(r['timed_state'] for r in result_rows),
        state_signed_late=sum(r['late_complete'] for r in result_rows),
        application_protocol_fragment_tx_bytes=int(native['app_fragment_tx_bytes']),
        application_socket_submissions_including_preflight_bytes=(int(native['app_fragment_tx_bytes'])+init_bytes),
        initialization_udp_probe_tx_bytes=init_bytes,
        initialization_udp_probe_tx_count=len(sends),initialization_udp_probe_rx_count=len(deliveries),
        pcap_arp_summary={key:val for key,val in arp.items() if key!='pairs'},
        round_causes=summaries,stage93_online_audit=checked['verdict'],
        limitations=('ARP attempts/retries are observations from per-interface 802.11 PCAP, not PHY loss proof; '
                     'UDP SendTo accepted is not an air-interface TX event; '
                     'ARP PCAP bytes and application bytes have different accounting boundaries; '
                     'preflight changes radio RNG event consumption; pair by inputs and seed but do not assume common random number streams.'))
    report_dir.mkdir(parents=True,exist_ok=True)
    (report_dir/'stage94_diagnostic.json').write_text(json.dumps(report,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf8')
    write_rows(report_dir/'state_delivery.csv',result_rows,list(result_rows[0]) if result_rows else [])
    if frames:write_rows(report_dir/'arp_frames.csv',frames,list(frames[0]))
    failure_cols=['round','start_s','deadline_s','received_timely_valid_states','coverage_required',
                  'proposal_transmitted','online_certificate_transmitted','ack_verified_before_deadline',
                  'valid_quorum_signers','latency_ms','observed_primary_stage']
    write_rows(report_dir/'round_failure_causes.csv',
               [{col:row.get(col,'') for col in failure_cols} for row in summaries],failure_cols)
    write_rows(report_dir/'arp_pairs.csv',arp['pairs'],['source','target','requests','retries','replied',
            'first_request_s','first_reply_s','resolution_delay_ms'])
    return report
