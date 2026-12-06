"""Independent signed-state, quorum and network-delivery verifier.

Native ns-3 is *not* trusted to declare a quorum cryptographically valid. All
signature, trajectory, causal and byte checks are repeated in Python. The
result is FAIL when the simulator has not produced native artifacts.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

from macc_platoon.stage5.core import IdentityRegistry, digest, merkle_root
from macc_platoon.stage5.evidence_transport import decode
from macc_platoon.quorum_policy import quorum_size, validate_signed_quorum
from .bundle import SCHEMA, VEHICLES, PROFILES, evidence_candidates, _sample, read_mobility


def _assert(condition: bool, message: str):
    if not condition:
        raise ValueError(message)


def _load_signed(path: Path):
    try:
        return json.loads(path.read_bytes())
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f'not a signed JSON message: {path}') from exc


def validate_bundle(manifest: str | Path, mobility: str | Path) -> dict:
    manifest = Path(manifest)
    root = manifest.resolve().parent
    meta_path = root/'bundle.json'
    meta = json.loads(meta_path.read_text(encoding='utf-8'))
    samples = read_mobility(mobility)
    _assert(meta.get('schema') == 'macc_stage9_closed_loop_v2','wrong bundle format; regenerate Stage9 signed inputs')
    _assert(meta.get('vehicles') == 20 and meta.get('rounds') == 4 and meta.get('fault_budget') == 1,
            'unexpected 20-car four-round fault configuration')
    policy=PROFILES.get(meta.get('profile'))
    _assert(policy is not None and
            meta.get('round_period_ms')==policy.period_ms and
            meta.get('collection_window_ms')==policy.collection_window_ms and
            meta.get('consensus_deadline_ms')==policy.consensus_deadline_ms and
            meta.get('coverage_min')==policy.coverage_min and
            abs(meta.get('period_s',-1)*1000-policy.period_ms)<1e-6 and
            meta.get('evidence_policy')=='SUMO_NEAREST_FIXED_CANDIDATE_SUBSET',
            'invalid signed profile/collection/deadline policy')
    rsu_x_cm,rsu_y_cm=meta.get('rsu_x_cm'),meta.get('rsu_y_cm')
    _assert(type(rsu_x_cm) is int and type(rsu_y_cm) is int and
            -10_000_000 <= rsu_x_cm <= 10_000_000 and
            -10_000_000 <= rsu_y_cm <= 10_000_000,
            'invalid signed RSU geometry')
    _assert(len(meta.get('recorded_rounds',[]))==4, 'not four recorded rounds')
    _assert(hashlib.sha256(Path(mobility).read_bytes()).hexdigest() == meta['mobility_sha256'],
            'SUMO mobility trace changed after signing')
    _assert(hashlib.sha256(manifest.read_bytes()).hexdigest() == meta['manifest_sha256'],
            'signed manifest SHA mismatch')
    with manifest.open(newline='',encoding='utf-8') as inp:
        reader = csv.DictReader(inp)
        _assert(reader.fieldnames == SCHEMA,'invalid messages.csv header')
        rows = list(reader)
    _assert(bool(rows),'empty experiment manifest')
    flows: dict[int,dict] = {}
    data: dict[int,dict|bytes] = {}
    recognized_tags = {'state','local_state','config','proposal',
                       'vote','local_vote','report','ack'}
    for row in rows:
        fid = int(row['flow_id'])
        _assert(fid > 0 and fid not in flows,'duplicate flow ID')
        _assert(row['tag'] in recognized_tags and int(row['round']) in range(4),
                'invalid round/tag')
        _assert(row['source'] in VEHICLES+['RSU'],'invalid sender')
        targets = row['targets'].split(';')
        _assert(bool(targets) and all(x in VEHICLES+['RSU'] for x in targets)
                and len(targets)==len(set(targets)),'invalid targets')
        rel = Path(row['payload_file'])
        _assert(not rel.is_absolute() and rel.parts and rel.parts[0]=='payloads' and '..' not in rel.parts,
                'unsafe payload filename')
        file = (root/rel).resolve()
        _assert(file.is_relative_to(root) and file.is_file(), 'payload missing/outside bundle')
        blob = file.read_bytes()
        _assert(len(blob) == int(row['payload_bytes']) and hashlib.sha256(blob).hexdigest()==row['sha256'],
                f'corrupt payload {fid}')
        mask = int(row['vote_mask'])
        _assert(0<=mask<16, 'invalid vote mask')
        at = row['send_s']
        if row['tag'] in ('state','local_state','config'):
            _assert(at != '' and float(at) >= 0 and math.isfinite(float(at)),'missing fixed send time')
        else:
            _assert(at == '', 'conditional flow must not have fixed send time')
        data[fid] = blob if row['tag']=='proposal' else _load_signed(file)
        flows[fid] = row
    auth = IdentityRegistry(int(meta['seed']),VEHICLES)
    per_round = {}
    signatures = 0
    positions = 0
    candidate_certificates = 0
    for r in range(4):
        round_rows = [row for row in rows if int(row['round'])==r]
        cfgs = [row for row in round_rows if row['tag']=='config']
        _assert(len(cfgs)==4,'expected 4 signed config transmissions per round')
        cfg = data[int(cfgs[0]['flow_id'])]
        _assert(all(data[int(row['flow_id'])] == cfg for row in cfgs), 'inconsistent configs')
        _assert(auth.verify('RSU',cfg),'invalid RSU config signature')
        signatures += 1
        conf=cfg['body']
        _assert(conf['members']==VEHICLES and conf['round']==r and conf['fault_budget']==1,
                'wrong signed committee membership/round/fault budget')
        _assert(conf.get('rsu_x_cm')==rsu_x_cm and conf.get('rsu_y_cm')==rsu_y_cm
                and conf.get('round_period_ms')==policy.period_ms
                and conf.get('collection_window_ms')==policy.collection_window_ms
                and conf.get('consensus_deadline_ms')==policy.consensus_deadline_ms,
                'signed RSU position/timing does not match experiment config')
        comm=conf['committee']; collector=conf['collector']; epoch=conf['epoch']
        _assert(len(comm)==4 and len(set(comm))==4 and collector in comm and
                conf['quorum']==quorum_size(4,1) and set(comm).issubset(VEHICLES),
                'invalid signed committee/quorum')
        _assert({row['targets'] for row in cfgs}==set(comm), 'committee not all configured')
        meta_r=meta['recorded_rounds'][r]
        _assert(meta_r['committee']==comm and meta_r['collector']==collector and
                meta_r['config_hash']==digest(conf) and meta_r['epoch']==epoch,
                'manifest committee does not match signed config')
        start=float(meta_r['start_s']);
        _assert(math.isfinite(start) and abs(start-(meta['start_s']+r*meta['period_s']))<1e-6,
                'round start does not follow signed period')
        deadline=start+policy.consensus_deadline_ms/1000
        collection_end=start+policy.collection_window_ms/1000
        _assert(abs(meta_r.get('round_deadline_s',-1)-deadline)<1e-6 and
                abs(meta_r.get('collection_end_s',-1)-collection_end)<1e-6,
                'round collection/deadline metadata mismatch')
        _assert(all(start-1e-8<=float(x['send_s'])<=deadline+1e-8 for x in cfgs),
                'committee config TX outside its deadline')
        _,shot=_sample(samples,start)
        _assert(all(shot[uid][3] for uid in VEHICLES), 'inactive member at round start')
        # Recompute Stage5 adaptive committee with real positions for each round.
        from macc_platoon.stage5.core import Config
        from macc_platoon.stage5.protocol import DynamicPlatoonSimulator
        sim=DynamicPlatoonSimulator(Config(seed=int(meta['seed']),n_vehicles=20,rounds=4,
                                           fault_budget=1,committee_min=4,committee_max=4,
                                           rsu_x_m=rsu_x_cm/100), 'adaptive')
        sim.events.now_ms=start*1000
        for uid in VEHICLES:
            v=sim.vehicles[uid]; v.reference_x_m=shot[uid][0]
            v.reference_time_ms=start*1000; v.speed_mps=shot[uid][2]; v.active=True
        picked_collector, picked_backup, picked_comm=sim._pick_roles(VEHICLES)
        _assert((picked_collector,picked_backup,picked_comm)==
                (collector,conf['backup'],comm),'committee not selected from SUMO/RSU positions')
        evidence_members=evidence_candidates(shot,collector,policy.evidence_count)
        _assert(meta_r.get('evidence_members')==evidence_members and
                conf.get('evidence_members')==evidence_members,
                'signed candidate evidence does not match SUMO selection')
        states={}
        for row in round_rows:
            if row['tag'] not in ('state','local_state'):
                continue
            fid=int(row['flow_id']); uid=row['source']; msg=data[fid]; body=msg['body']
            _assert(uid not in states and auth.verify(uid,msg),'invalid/duplicate signed state')
            signatures += 1
            _assert(body['type']=='state' and body['vehicle']==uid and body['round']==r,
                    'state signer/round mismatch')
            obs_s=body['observed_at_ms']/1000
            send_s=float(row['send_s'])
            _assert(start-1e-8 <= send_s <= deadline+1e-8,
                    'fixed state TX is outside its consensus deadline')
            if uid in evidence_members:
                _assert(send_s <= collection_end+1e-8,
                        'required state TX after collection cutoff')
            _,actual=_sample(samples,obs_s)
            actual_obs,_=_sample(samples,send_s)
            _assert(abs(actual_obs-obs_s)<1e-6 and 0<=send_s-obs_s<.201,
                    'stale or future-dated SUMO observation')
            x,y,speed,active=actual[uid]
            _assert(active and body['position_cm']==round(x*100) and
                    body['position_y_cm']==round(y*100) and
                    body['speed_cms']==round(speed*100),'signed position/speed not from SUMO FCD')
            _assert(row['targets']==collector,'signed state not addressed to leader')
            _assert((row['tag']=='local_state')==(uid==collector),
                    'incorrect local state classification')
            states[uid]=msg
            positions += 1
        _assert(set(states)==set(VEHICLES),'missing signed observations of fleet')
        evidence=[states[uid] for uid in evidence_members]
        _assert(len(evidence)/len(VEHICLES)+1e-8>=policy.coverage_min,
                'signed evidence below coverage policy')
        report=dict(platoon='P01',round=r,epoch=epoch,expected_members=VEHICLES,
                    received_members=evidence_members,
                    missing_members=sorted(set(VEHICLES)-set(evidence_members)),
                    mean_speed_cms=round(sum(v['body']['speed_cms'] for v in evidence)/len(evidence)),
                    emergency_ids=[],evidence_root=merkle_root(evidence))
        proposal_rows=[x for x in round_rows if x['tag']=='proposal']
        _assert(len(proposal_rows)==1,'missing proposal')
        proposal_row=proposal_rows[0]
        _assert(proposal_row['source']==collector and
                set(proposal_row['targets'].split(';'))==set(comm)-{collector},
                'invalid committee proposal destinations')
        proposal=decode(data[int(proposal_row['flow_id'])],'broadcast_zlib')
        _assert(proposal==dict(report=report,evidence=evidence,config_hash=digest(conf)),
                'proposal invalid/does not contain exact signed SUMO evidence')
        vote_map={}
        for row in round_rows:
            if row['tag'] not in ('vote','local_vote'): continue
            fid=int(row['flow_id']); voter=row['source']; signed=data[fid]
            _assert(voter in comm and voter not in vote_map and auth.verify(voter,signed),
                    'invalid/duplicate vote signature')
            signatures += 1
            _assert(signed['body']==dict(platoon='P01',round=r,epoch=epoch,
                                         config_hash=digest(conf),
                                         report_digest=digest(report),voter=voter),
                    'vote is for wrong report/config/epoch')
            _assert(row['targets']==collector and
                    (row['tag']=='local_vote')==(voter==collector),'vote routing mismatch')
            vote_map[voter]=signed
        _assert(set(vote_map)==set(comm),'missing committee signatures')
        report_rows=[x for x in round_rows if x['tag']=='report']
        expected_masks=set(meta_r['report_masks'])
        _assert(len(report_rows)==3 and len(expected_masks)==3,'missing subset certificates')
        _assert({int(x['vote_mask']) for x in report_rows}==expected_masks,
                'report mask mismatch')
        for row in report_rows:
            fid=int(row['flow_id']); packet=data[fid]; body=packet['body']
            _assert(row['source']==collector and row['targets']=='RSU'
                    and auth.verify(collector,packet),'invalid signed report envelope')
            signatures += 1
            cert=body['certificate']; mask=int(row['vote_mask'])
            subset=[uid for i,uid in enumerate(comm) if mask & (1<<i)]
            _assert(len(subset)==conf['quorum'] and collector in subset,'report violates quorum subset')
            _assert(body['type']=='platoon_report' and body['sender']==collector
                    and body['round']==r and body['report']==report,
                    'report signed content mismatch')
            _assert(cert['config']==cfg and cert['digest']==digest(report),
                    'report not bound to signed config and digest')
            vote_list=cert['votes']
            _assert(set(x['body']['voter'] for x in vote_list)==set(subset),
                    'certificate claims votes that are not its receipt mask')
            _assert(validate_signed_quorum(vote_list,comm,conf['quorum'],
                    get_signer=lambda v:v.get('body',{}).get('voter'),
                    validate_vote=lambda v: auth.verify(v['body']['voter'],v) and
                          v==vote_map[v['body']['voter']]),'invalid quorum certificate')
            candidate_certificates+=1
        ack_rows=[x for x in round_rows if x['tag']=='ack']
        _assert(len(ack_rows)==1,'missing RSU ACK')
        ack=data[int(ack_rows[0]['flow_id'])]
        _assert(auth.verify('RSU',ack) and ack['body']==
                dict(type='report_ack',round=r,report_digest=digest(report),recipient=collector),
                'unsigned/invalid RSU acknowledgement')
        signatures+=1
        per_round[r]=dict(collector=collector,committee=comm,quorum=conf['quorum'],
                           start_s=start,deadline_s=deadline,collection_end_s=collection_end,
                           evidence_members=evidence_members,
                           report_digest=digest(report),members=VEHICLES,
                           evidence={uid:int(next(x['flow_id'] for x in round_rows
                                 if x['source']==uid and x['tag'] in ('state','local_state')))
                                        for uid in VEHICLES})
    return dict(verdict='PASS', rounds_checked=4,vehicles=20,
                signed_envelopes_checked=signatures,position_observations_checked=positions,
                candidate_quorum_certificates_checked=candidate_certificates,
                payloads_checked=len(flows),flows=flows,meta=meta,per_round=per_round)


def validate_native(manifest: str | Path, mobility: str | Path,
                    native_dir: str | Path, dest: str | Path) -> dict:
    """Assess only genuine ns-3 completed receptions; NEVER synthesize radio rows."""
    attestation=validate_bundle(manifest,mobility)
    flows=attestation['flows']; meta=attestation['meta']; root=Path(native_dir)
    native_path=root/'native_run.json'
    _assert(native_path.is_file() and (root/'delivered.csv').is_file(),
            'native ns-3 output is absent; cannot evaluate closed loop')
    native=json.loads(native_path.read_text(encoding='utf-8'))
    _assert(native.get('simulator')=='ns-3' and
            native.get('wireless')=='ns3_WiFi_80211p_OCB_10MHz' and
            native.get('mode')=='rx_gated_closed_loop' and
            native.get('bundle_id')==meta['manifest_sha256'],
            'wrong / mismatched / non-native simulation output')
    _assert(native.get('rsu_x_cm')==meta['rsu_x_cm'] and
            native.get('rsu_y_cm')==meta['rsu_y_cm'],
            'native RSU geometry differs from signed committee selection')
    _assert(native.get('round_period_ms')==meta['round_period_ms'] and
            native.get('collection_window_ms')==meta['collection_window_ms'] and
            native.get('consensus_deadline_ms')==meta['consensus_deadline_ms'] and
            native.get('round_starts_s')==[x['start_s'] for x in meta['recorded_rounds']],
            'native runtime deadline/period does not match signed policy')
    delivered={}; reception_times={}
    with (root/'delivered.csv').open(newline='',encoding='utf-8') as inp:
        r=csv.DictReader(inp)
        _assert(r.fieldnames==['flow_id','receiver','complete_s','app_bytes','file'],
                'native reception CSV schema changed')
        for item in r:
            fid=int(item['flow_id']); receiver=item['receiver']; t=float(item['complete_s'])
            _assert(fid in flows and receiver in VEHICLES+['RSU'] and
                    math.isfinite(t) and t>=0,'unknown/invalid native reception')
            row=flows[fid]
            _assert(row['tag'] not in ('local_state','local_vote') and
                    receiver in row['targets'].split(';'),'unexpected reception recipient')
            _assert((fid,receiver) not in delivered,'duplicated completed native message')
            data=(root/'deliveries'/item['file']).resolve()
            _assert(data.is_relative_to((root/'deliveries').resolve()) and data.is_file(),
                    'unsafe/unavailable receiver byte log')
            blob=data.read_bytes()
            _assert(len(blob)==int(item['app_bytes'])==int(row['payload_bytes']) and
                    hashlib.sha256(blob).hexdigest()==row['sha256'],
                    'receiver bytes do not match signed bundle')
            if row['send_s']:
                _assert(t+1e-8>=float(row['send_s']), 'radio receipt precedes send')
            delivered[fid,receiver]=row
            reception_times[fid,receiver]=t
    tx_by_flow=defaultdict(list)
    with (root/'tx.csv').open(newline='',encoding='utf-8') as inp:
        reader=csv.DictReader(inp)
        _assert(reader.fieldnames==['time_s','flow_id','source','target','kind','fragment','app_wire_bytes'],
                'unexpected ns-3 transmitter log')
        for row in reader:
            fid=int(row['flow_id']); t=float(row['time_s'])
            _assert(fid in flows and math.isfinite(t) and t>=0, 'invalid native TX entry')
            _assert(row['source']==flows[fid]['source'],'native TX source mismatch')
            _assert(flows[fid]['tag'] not in ('local_state','local_vote'),'local signatures sent on wireless')
            if flows[fid]['send_s']:
                _assert(t + 1e-8 >= float(flows[fid]['send_s']),'native packet sent early')
            tx_by_flow[fid].append(t)
    # Every complete RX must be backed by at least one logged radio TX from
    # the correct signed sender, not just a plausible payload file.
    for (fid,receiver),t in reception_times.items():
        _assert(fid in tx_by_flow and min(tx_by_flow[fid])<=t+1e-8,
                'RX without prior logged TX (causality violation)')
    summaries=[]
    for r in range(4):
        rows=[x for x in flows.values() if int(x['round'])==r]
        proof=attestation['per_round'][r]
        uid=proof['collector']; comm=proof['committee'];
        deadline=proof['deadline_s'];collection_end=proof['collection_end_s']
        def find(tag, source=None):
            candidates=[x for x in rows if x['tag']==tag and (source is None or x['source']==source)]
            return candidates
        local=find('local_state')[0];
        required=set(proof['evidence_members'])-{uid}
        states_ok=all((int(x['flow_id']),uid) in delivered and
                      reception_times[int(x['flow_id']),uid]<=collection_end+1e-8
                      for x in find('state') if x['source'] in required)
        # Local state never leaves the node; it must exist by proposal emission.
        proposal=find('proposal')[0]; prop_id=int(proposal['flow_id'])
        config_for={x['targets']:x for x in find('config')}
        vote_receipts={x['source'] for x in find('vote') if
                       (int(x['flow_id']),uid) in delivered and
                       reception_times[int(x['flow_id']),uid]<=deadline+1e-8}
        proposal_rx={to for to in comm if to!=uid and (prop_id,to) in delivered and
                     reception_times[prop_id,to]<=deadline+1e-8}
        config_rx={to for to in comm if (int(config_for[to]['flow_id']),to) in delivered and
                   reception_times[int(config_for[to]['flow_id']),to]<=deadline+1e-8}
        eligible_votes=(proposal_rx & config_rx) | ({uid} if uid in config_rx else set())
        # A vote must follow reception of BOTH proposal and RSU config.
        voting_causal=True
        for row in find('vote'):
            fid=int(row['flow_id']); member=row['source']
            if fid in tx_by_flow:
                if member not in eligible_votes or not all([
                    (prop_id,member) in reception_times,
                    (int(config_for[member]['flow_id']),member) in reception_times,
                ]):
                    voting_causal=False
                else:
                    voting_causal &= (min(tx_by_flow[fid])<=deadline+1e-8 and
                                      min(tx_by_flow[fid])+1e-8 >= max(
                        reception_times[prop_id,member],
                        reception_times[int(config_for[member]['flow_id']),member]))
        proposal_causal=bool(tx_by_flow.get(prop_id)) and states_ok and uid in config_rx
        if proposal_causal:
            proposal_causal &= min(tx_by_flow[prop_id])<=deadline+1e-8
        if proposal_causal:
            first_proposal=min(tx_by_flow[prop_id])
            proposal_causal &= (first_proposal+1e-8 >= float(local['send_s']) and
                                first_proposal+1e-8 >= reception_times[
                                    int(config_for[uid]['flow_id']),uid] and
                                all(reception_times[int(x['flow_id']),uid] <= first_proposal+1e-8
                                    for x in find('state') if x['source'] in required))
        # The report is not allowed to precede receipt of any of its QC ballots.
        reports_ok=[]
        for row in find('report'):
            report_fid=int(row['flow_id']); mask=int(row['vote_mask'])
            voters={v for j,v in enumerate(comm) if mask & (1<<j)}
            received_voters=(vote_receipts | {uid})
            report_delivered=(report_fid,'RSU') in delivered
            if not report_delivered:
                continue
            report_time=reception_times[report_fid,'RSU']
            if report_time>deadline+1e-8:
                continue
            remote_vote_rows={x['source']:x for x in find('vote')}
            preconditions=(
                proposal_causal and voting_causal and
                voters <= received_voters and voters <= eligible_votes and
                report_fid in tx_by_flow and
                min(tx_by_flow[report_fid])<=deadline+1e-8 and
                all(int(remote_vote_rows[v]['flow_id']) in tx_by_flow and
                    (int(remote_vote_rows[v]['flow_id']),uid) in reception_times and
                    reception_times[int(remote_vote_rows[v]['flow_id']),uid] <=
                           min(tx_by_flow[report_fid])+1e-8
                    for v in voters-{uid}) and
                min(tx_by_flow[report_fid]) <= report_time + 1e-8
            )
            if preconditions:
                reports_ok.append((report_fid,report_time,sorted(voters)))
        ack_flow=find('ack')[0]
        ack_delivered=(int(ack_flow['flow_id']),uid) in delivered
        accepted=bool(reports_ok)
        quorum_accepted=accepted
        ack_id=int(ack_flow['flow_id'])
        ack_causal=(ack_id in tx_by_flow and accepted and
                    min(tx_by_flow[ack_id]) <= deadline+1e-8 and
                    min(tx_by_flow[ack_id]) >= min(t for _,t,_ in reports_ok) - 1e-8)
        acked=bool(accepted and ack_delivered and ack_causal and
                   reception_times[ack_id,uid]<=deadline+1e-8 and
                   reception_times[ack_id,uid]+1e-8>=min(tx_by_flow[ack_id]) and
                   reception_times[ack_id,uid] > min(t for _,t,_ in reports_ok))
        # A completed round requires both the authenticated report at RSU and
        # the separately received signed acknowledgement at the collector.
        selected = min(reports_ok,key=lambda x:x[1]) if reports_ok else None
        summaries.append(dict(round=r,collector=uid,committee=comm,
                              observed_states_at_collector=1+sum((int(x['flow_id']),uid)
                                               in delivered for x in find('state')),
                              expected_states=20,required_evidence_states=len(proof['evidence_members']),
                              deadline_s=deadline,collection_end_s=collection_end,
                              proposal_received_by=sorted(proposal_rx),
                              config_received_by=sorted(config_rx),
                              received_remote_votes=sorted(vote_receipts),
                              valid_quorum_at_rsu=quorum_accepted,
                              ack_received=ack_delivered,closed_loop_success=acked,
                              accepted_report_flow_id=selected[0] if selected else None,
                              causal_vote_chain=voting_causal,
                              round_end_s=reception_times[int(ack_flow['flow_id']),uid]
                                               if acked else None))
    report=dict(provenance='NATIVE_NS3_80211P_OBSERVED_RX_WITH_PYTHON_SIGNATURE_AUDIT',
                native_run=native,checked_signatures=attestation['signed_envelopes_checked'],
                checked_positions=attestation['position_observations_checked'],
                checked_certificate_candidates=attestation['candidate_quorum_certificates_checked'],
                delivered_assembled_packets=len(delivered),
                success_rounds=sum(x['closed_loop_success'] for x in summaries),
                expected_rounds=4,round_details=summaries,
                verdict='PASS_4_OF_4' if all(x['closed_loop_success'] for x in summaries)
                        else 'INCOMPLETE_NATIVE_ROUNDS')
    dest=Path(dest); dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    return report
