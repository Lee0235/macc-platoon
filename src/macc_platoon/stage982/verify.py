"""Independent Stage98 native radio, configuration and QC causal verifier.

No replayed SUMO ground truth is used for protocol acceptance. SUMO is checked
only by the optional, separate report-quality analysis. This verifier re-parses
actual signed TX/RX and re-evaluates the selector using ONLY delivered feedback.
"""
from __future__ import annotations
from dataclasses import dataclass
from collections import defaultdict
from pathlib import Path
import hashlib
import json
import math
import csv
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from macc_platoon.stage93.prepare import fields
from macc_platoon.stage96.verify import _audit_fragments, TX, RX, LOCAL, EPS
from macc_platoon.stage98.prepare import read_csv,INIT_HEADER,PUB_HEADER,checksum
from .eval_inputs import validate, settings
from .selector import History,select_detailed,policy_score,ALL_MODES,GATED_MODES
from .feedback import accepted_proposal


def require(condition,description):
    if not condition:raise ValueError('Stage98 strict audit: '+description)

def read_rows(path,cols):
    require(path.is_file(),'missing file '+path.name)
    with path.open(newline='',encoding='utf8') as f:
        r=csv.DictReader(f);require(r.fieldnames==cols,'bad header: '+path.name)
        return list(r)
def h(b):return hashlib.sha256(b).hexdigest()
def u(b,p,n):
    require(p+n<=len(b),'truncated integer');return int.from_bytes(b[p:p+n],'big')
def unpack(b):
    number=u(b,0,2);require(number<=64,'too many fields')
    pos=2;out=[]
    for _ in range(number):
        n=u(b,pos,4);pos+=4;require(n<=1000000 and pos+n<=len(b),'field length invalid')
        out.append(b[pos:pos+n]);pos+=n
    require(pos==len(b),'trailing bytes');return out
def strings(b):return [x.decode('utf8') for x in unpack(b)]
def uid(s):return 21 if s=='RSU' else int(s[1:])
def name(i):return 'RSU' if i==21 else f'V{i:03d}'

def candidate_probe_mask(receiver:int,probes:list[tuple[float,int]],feedback_tx_s:float)->int:
    """Only locally received, signed, in-time on-air beacons count."""
    require(1<=receiver<=20,'invalid candidate identity')
    mask=1<<(receiver-1)
    for at,sender in probes:
        require(1<=sender<=20 and sender!=receiver,'invalid probe sender')
        if at<=feedback_tx_s+EPS:
            mask |= 1<<(sender-1)
    return mask

@dataclass(frozen=True)
class Signed:
    kind:int;round:int;epoch:int;sender:int;recipient:int;body:bytes;raw:bytes

def decode(packet:bytes,pubkeys:dict[str,bytes])->Signed:
    require(len(packet)>=79 and packet[:5]==b'M98C\x03','bad Stage98 signed domain')
    kind,round_id=packet[5],packet[6];epoch=u(packet,7,2);sender=packet[9];dest=packet[10]
    n=u(packet,11,4)
    require(1<=kind<=11 and round_id<4 and epoch==1 and 1<=sender<=21 and 0<=dest<=21
            and len(packet)==15+n+64 and n<=1000000,'bad Stage98 signed header')
    key=pubkeys.get(name(sender));require(key is not None,'unknown signing identity')
    try:Ed25519PublicKey.from_public_bytes(key).verify(packet[-64:],packet[:-64])
    except (InvalidSignature,ValueError) as ex:raise ValueError('Stage98 invalid signature') from ex
    return Signed(kind,round_id,epoch,sender,dest,packet[15:-64],packet)

def role_from_prepare(msg:Signed,start_s:float,rsu_x_cm:int,rsu_y_cm:int,first_members:tuple[int,...],state_quorum=13,collection_ms=80,deadline_ms=420,fleet_size=20):
    require(msg.kind==1 and msg.sender==21 and msg.recipient==0,'unsigned/incorrect config prepare')
    p=strings(msg.body)
    require(len(p)==14 and p[0]=='P98' and p[1]==str(msg.round) and p[2]=='1','wrong P98 configuration fields')
    view=int(p[3]);round_start=int(p[4]);leader=uid(p[5]);members=tuple(uid(v) for v in p[6].split(';'))
    require(p[3]==str(view) and 1<=view<=4 and round_start==round(start_s*1000),
            'invalid view/start information')
    require(members==first_members and leader in members and p[7:12]==['3','1',str(state_quorum),str(collection_ms),str(deadline_ms)] and
            p[12]==str(rsu_x_cm) and p[13]==str(rsu_y_cm),'security/geometry/committee mismatch')
    return {'round':msg.round,'epoch':1,'view':view,'leader':leader,'members':members,
            'start':start_s,'hash':h(msg.body),'body':msg.body,'state_quorum':state_quorum,'fleet_size':fleet_size}

def check_state(msg:Signed,role:dict):
    require(msg.kind==2 and msg.round==role['round'] and msg.epoch==1 and
            msg.recipient==role['leader'] and 1<=msg.sender<=role.get('fleet_size',20),'invalid state sender/recipient')
    p=strings(msg.body)
    require(len(p)==5 and p[0]==role['hash'],'state not bound to activated config')
    assert len(p)==5
    for value in p[1:]:
        i=int(value);require(str(i)==value,'noncanonical state field')
    x,y,v,t=map(int,p[1:]);start=round(role['start']*1000)
    require(abs(x)<=100000000 and abs(y)<=100000000 and 0<=v<=100000 and
            0<=t<=start and start-t<=500,'out of range or stale state')
    return v

def evidence(msgs:list[Signed],role:dict):
    states={};speeds={}
    for m in msgs:
        require(m.sender not in states,'duplicate signed state in evidence')
        speeds[m.sender]=check_state(m,role);states[m.sender]=m.raw
    require(role.get('state_quorum',13)<=len(states)<=role.get('fleet_size',20),'insufficient evidence coverage')
    canonical=fields([states[s] for s in sorted(states)])
    mask=sum(1<<(u-1) for u in states)
    mean=(sum(speeds.values())+len(speeds)//2)//len(speeds)
    root=h(canonical)
    digest=h(fields([role['hash'],root,str(mask),str(mean),str(role['round']),'1']))
    return {'bitmap':mask,'mean':mean,'root':root,'digest':digest,'packed':canonical,'count':len(states)}

def audit(inputs:Path,mobility:Path,native:Path,*,save:bool=True,decision_trace=None)->dict:
    inputs=Path(inputs).resolve();native=Path(native).resolve();mobility=Path(mobility).resolve()
    meta=validate(inputs,mobility)
    pubkeys={r['node']:bytes.fromhex(r['public_key_hex'])
             for r in read_csv(inputs/'public_keys.csv',PUB_HEADER)}
    n=int(meta['vehicles']);q=int(meta['min_evidence']);freeze=int(meta['collection_ms']);deadline_ms=int(meta['deadline_ms'])
    settings(n,q,freeze,deadline_ms)
    require(set(pubkeys)=={name(i) for i in range(1,n+1)}|{'RSU'},'public-key population mismatch')
    native_summary=json.loads((native/'native_run.json').read_text())
    # Do not accept unsigned or synthetic JSON summaries as real ns-3 data.
    record=json.loads((native/'stage982_run_record.json').read_text())
    require(record.get('schema')=='macc_stage982_run_v1' and
            record.get('ns3_version','').startswith(('3.38','ns-3.38')) and
            record.get('run_returncode')==0 and
            native_summary.get('simulator')=='ns-3' and
            native_summary.get('pcap_enabled') is True and
            native_summary.get('run_token')==record.get('run_token'),
            'missing native 3.38 provenance or PCAP enablement')
    require(record.get('input_sha256')==meta['files_sha256'],
            'native execution used non-matching signed-input snapshot')
    import struct
    captures=sorted(native.glob('online-80211p*.pcap'))
    require(len(captures)>=n+1 and any(c.stat().st_size>24 for c in captures),'genuine wireless PCAP evidence missing')
    for cap in captures:
        require(cap.stat().st_size>=24,'truncated native 802.11 capture')
        header=cap.read_bytes()[:24]
        require(len(header)==24 and header[:4] in
                (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',
                 b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d'),
                'malformed native packet-capture header')
        # 105=IEEE 802.11; 127=802.11+radiotap, depending on the ns-3 device.
        endian='little' if header[0] in (0xd4,0x4d) else 'big'
        link=int.from_bytes(header[20:24],endian)
        require(link in (105,127),'PCAP is not an IEEE 802.11 interface')
    require(record.get('binary_sha256')==record.get('compile',{}).get('binary_sha256'),
            'native binary does not agree with recorded build hash')
    cfg=record.get('config',{})
    require(cfg.get('channel_model') in ('baseline','nakagami','correlated') and
            native_summary.get('stage98_channel_model')==cfg['channel_model'] and
            int(native_summary.get('stage98_shadow_seed',-1))==cfg.get('shadow_seed'),
            'native channel model/seed differs from experiment attestation')
    for key,native_key in (('nakagami_m','stage98_nakagami_m'),
                           ('shadow_sigma_db','stage98_shadow_sigma_db'),
                           ('shadow_rho','stage98_shadow_rho'),
                           ('shadow_step_ms','stage98_shadow_step_ms')):
        require(abs(float(native_summary.get(native_key,-100))-float(cfg.get(key,-200)))<1e-4,
                'unattested native channel parameter: '+key)
    require(record.get('source_sha256') and all(
            h((native/name).read_bytes())==digest for name,digest in record['source_sha256'].items()),
            'native source snapshot/hash mismatch')
    mode=native_summary.get('stage95_scheme');require(mode in ALL_MODES and cfg.get('mode')==mode,'wrong scheme')
    policy_seed=int(cfg.get('policy_seed',1))
    forced_plan=cfg.get('leader_plan')
    max_switch_requests=cfg.get('max_switch_requests')
    if 'max_switch_requests' in cfg:
        native_limit=native_summary.get('stage982_max_switch_requests')
        require(type(max_switch_requests) is int and max_switch_requests==1 and
                type(native_limit) is int and native_limit==max_switch_requests and forced_plan is None,
                'invalid or mismatched online switch-request cap')
    else:
        require('stage982_max_switch_requests' not in native_summary and
                'stage982_online_switch_requests' not in native_summary,'unattested online switch-request cap')
    if forced_plan is not None:
        require(mode=='fixed' and isinstance(forced_plan,list) and len(forced_plan)==4,'invalid forced plan')
        require(native_summary.get('stage981_forced_leader') is True and
                native_summary.get('stage981_forced_leader_plan')==','.join(forced_plan),'forced plan mismatch')
    else:
        require(not native_summary.get('stage981_forced_leader',False),'unattested forced plan')
    for key,value in [('node_count',n+1),('collection_window_ms',freeze),('consensus_deadline_ms',deadline_ms)]:
        require(native_summary.get(key)==value,'native population/timing mismatch: '+key)
    if 'fleet_size' in cfg:
        for key,value in [('fleet_size',n),('state_quorum',q),('collection_ms',freeze),('deadline_ms',deadline_ms)]:
            require(cfg.get(key)==value,'input/attestation mismatch: '+key)
        require(native_summary.get('state_quorum')==q and native_summary.get('policy_seed')==policy_seed and
                native_summary.get('dynamic_verify_count',False)==cfg.get('dynamic_verify_count',False),
                'native policy or state quorum mismatch')
        require(abs(float(native_summary['path_loss_exponent'])-float(cfg['path_loss_exponent']))<1e-6 and
                abs(float(native_summary['tx_power_dbm'])-float(cfg['tx_power_dbm']))<1e-6,
                'native propagation parameter mismatch')
        require(checksum(native/'schedule_used.csv')==meta['files_sha256']['schedule_'+cfg['schedule']+'.csv'],
                'native schedule differs from bound input')
    require(native_summary.get('stage98_online_control') is True,'no online control claim')
    require(native_summary.get('stage982_leader_feedback_semantics')=='local_authenticated_or_radio_received' and int(native_summary.get('stage982_probe_denominator',-1))==n-1,
            'new feedback/probe semantics are missing from native binary')
    for config_key,native_key in (('selector_switch_bytes','stage982_selector_switch_bytes'),
                                  ('selector_hysteresis_bytes','stage982_selector_hysteresis_bytes'),
                                  ('selector_gain_multiplier_bytes','stage982_selector_gain_multiplier_bytes')):
        require(int(native_summary.get(native_key,-1))==int(cfg[config_key]),
                'selector calibration parameter mismatch: '+config_key)
    tx={};local={};rx=[]
    for filename,cols,dest in [('tx_messages.csv',TX,tx),('local_messages.csv',LOCAL,local)]:
        for row in read_rows(native/filename,cols):
            mid=int(row['id']);require(mid not in tx and mid not in local,'duplicate signed message ID')
            path=Path(row['file']);require(len(path.parts)==2 and path.parts[0]=='signed_payloads' and
                    path.suffix=='.bin' and not path.is_absolute(),'unsafe signed file path')
            buf=(native/path).read_bytes()
            require(h(buf)==row['sha256']==path.stem and len(buf)==int(row['bytes']),
                    'altered signed TX or local payload')
            m=decode(buf,pubkeys)
            require(int(row['kind'])==m.kind and int(row['round'])==m.round and
                    name(m.sender)==row['source'] and (name(m.recipient) if m.recipient else 'BCAST')==row['target'],
                    'signed identity differs from TX log')
            t=float(row.get('time_s',row.get('ready_s')))
            dest[mid]=(t,m)
    for row in read_rows(native/'rx_messages.csv',RX):
        mid=int(row['id']);require(mid in tx,'RX without signed on-air TX')
        sent,m=tx[mid];done=float(row['complete_s']);when=float(row['verified_s'])
        target=uid(row['receiver'])
        require(sent<=done+EPS<=when+EPS and m.recipient in (0,target) and
                name(m.sender)==row['source'] and row['sha256']==h(m.raw) and
                int(row['bytes'])==len(m.raw) and int(row['kind'])==m.kind and
                int(row['round'])==m.round,'invalid signed reception causality')
        rx.append((done,when,mid,target,m))
    require(len({(mid,target) for _,_,mid,target,_ in rx})==len(rx),'duplicate verified RX')
    frag=_audit_fragments(native,tx,rx)  # independent compressed wireless-byte reconstruction
    arrivals=defaultdict(list)
    # Native accept_authenticated discards verified messages after each
    # round's deadline. Keep all RX for the fragment audit, but not for decisions.
    initial_start=float(meta['start_s'])
    for done,when,mid,dst,m in rx:
        if when<=initial_start+.7*m.round+deadline_ms/1000+EPS:
            arrivals[(m.round,dst,m.kind)].append((when,mid,m))
    sent=defaultdict(list)
    for mid,(t,m) in tx.items():sent[(m.round,m.kind)].append((t,mid,m))
    locals_by=defaultdict(list)
    for mid,(t,m) in local.items():locals_by[(m.round,m.sender,m.kind)].append((t,mid,m))
    initial=read_csv(inputs/'initial_roles.csv',INIT_HEADER)[0]
    committee=tuple(uid(s) for s in initial['committee'].split(';'))
    roles={};details=[];verified_feedback={};history={u:History() for u in committee}
    installed_at={} # (round,receiver) -> actual verified signed activation arrival
    decisions=read_rows(native/'online_decisions.csv',
            ['from_round','to_round','decision_s','old_leader','new_leader',
             'old_score','new_score','estimated_gain_bytes','estimated_switch_bytes','switched',
             'best_candidate','best_candidate_score','best_gain_bytes','gate_bytes','blocked_by'])
    role_lines=read_rows(native/'runtime_roles.csv',
            ['round','start_s','membership_epoch','leader_view','leader','config_sha256','activation_tx_s'])
    roles_logged={int(r['round']):r for r in role_lines}
    require(len(decisions)==3 and len({int(d['to_round']) for d in decisions})==3,
            'three actual runtime decisions required')
    done_count=0;online_switch_requests=0
    previous=uid(forced_plan[0] if forced_plan else initial['leader']);last_switch=0
    require(not forced_plan or all(uid(u) in committee for u in forced_plan),'forced action outside committee')
    for r in range(4):
        start=float(initial['start_s'])+0.7*r;cutoff=start+freeze/1000;deadline=start+deadline_ms/1000
        prepares=sent[(r,1)]
        require(len(prepares)==1,'expected exactly one signed role prepare')
        prep_t,prep_id,prep=prepares[0]
        role=role_from_prepare(prep,start,int(meta['rsu_x_cm']),int(meta['rsu_y_cm']),committee,q,freeze,deadline_ms,n)
        require((r==0 and role['leader']==previous and role['view']==1) or
                (r>0 and role['view']==roles[r-1]['view']+(role['leader']!=previous)),
                'spurious membership/view reconfiguration')
        if r==0:
            require(prep_t<start and prep_t>=start-.65,'invalid first configuration preparation')
        else:
            d=next(d for d in decisions if int(d['to_round'])==r)
            dt=float(d['decision_s'])
            require(dt>roles[r-1]['start']+deadline_ms/1000-EPS and dt<start-.1 and prep_t+EPS>=dt,
                    'future role announced before allowed decision interval')
            for member in committee:
                hist=history[member];hist.opportunities+=1
                if member in verified_feedback.get(r-1,{}):
                    sample=verified_feedback[r-1][member]
                    hist.received+=1
                    hist.proposals+=int(sample[4] and not (mode=='cost_bit_legacy' and member==previous))
                    hist.sample=sample
                    # 19 other vehicles send an authenticated observer probe.
                    hist.probe_opportunities+=n-1
                    hist.observed_probe_senders+=int(sample[5]).bit_count()-1
            replay=select_detailed(committee,previous,history,round(dt*1000),
                    int(meta['rsu_x_cm'])/100.,int(meta['rsu_y_cm'])/100.,mode,
                    r-last_switch,int(cfg['selector_switch_bytes']),12000.,
                    float(cfg['selector_hysteresis_bytes']),
                    float(cfg['selector_gain_multiplier_bytes']),n,q,policy_seed,r-1)
            if forced_plan:
                # Action is an offline plan, not an online optimization claim.
                replay.chosen=uid(forced_plan[r])
                replay.chosen_score=policy_score(replay.chosen,history[replay.chosen],round(dt*1000),
                    int(meta['rsu_x_cm'])/100.,int(meta['rsu_y_cm'])/100.,'fixed',n,q,policy_seed,r-1)[0]
                replay.blocked_by='forced_plan'
            elif max_switch_requests is not None and replay.chosen!=previous:
                if online_switch_requests>=max_switch_requests:
                    replay.chosen=previous
                    replay.chosen_score=replay.previous_score
                    replay.blocked_by='request_budget_exhausted'
                else:
                    online_switch_requests+=1
            chosen,old_score,new_score=replay.chosen,replay.previous_score,replay.chosen_score
            require(chosen==role['leader']==uid(d['new_leader']) and
                    previous==uid(d['old_leader']) and bool(int(d['switched']))==(chosen!=previous),
                    'RSU role not derived from actual received signed feedback')
            require(abs(float(d['old_score'])-old_score)<0.00001 and
                    abs(float(d['new_score'])-new_score)<0.00001,
                    'decision scores do not match independently replayed observations')
            # Observability columns must be reproducible too: a fabricated
            # "no better candidate existed" claim must not survive the audit.
            require(uid(d['best_candidate'])==replay.best_uid and
                    abs(float(d['best_candidate_score'])-replay.best_score)<0.00001 and
                    abs(float(d['best_gain_bytes'])-replay.best_gain_bytes)<0.0001 and
                    abs(float(d['gate_bytes'])-replay.gate_bytes)<0.0001,
                    'logged best candidate does not match independently replayed observations')
            require(d['blocked_by']==replay.blocked_by,
                    'logged block reason contradicts the independently replayed gate')
            multiplier=float(cfg['selector_gain_multiplier_bytes']) if mode in ('cost','cost_bit_legacy','cost_no_geo','cost_no_probe','cost_no_residency','opportunity','opportunity_no_residency') else 12000.
            require(abs(float(d['estimated_gain_bytes'])-(new_score-old_score)*multiplier)<.02 and
                    int(d['estimated_switch_bytes'])==int(cfg['selector_switch_bytes']),
                    'logged gain or switch penalty differs from replay')
            require(not (replay.blocked_by=='no_available_alternative' and int(d['switched'])),
                    'claimed switch without any available alternative')
            if decision_trace is not None:
                # Diagnostic data is extracted solely from the state used in
                # independent replay, NOT end-of-run probes or future outcomes.
                candidates=[]
                for member in committee:
                    hist=history[member]
                    value,available=policy_score(member,hist,round(dt*1000),
                        int(meta['rsu_x_cm'])/100.,int(meta['rsu_y_cm'])/100.,
                        mode,n,q,policy_seed,r-1)
                    geometry,geometry_available=policy_score(member,hist,round(dt*1000),
                        int(meta['rsu_x_cm'])/100.,int(meta['rsu_y_cm'])/100.,
                        'distance',n,q,policy_seed,r-1)
                    last=hist.sample
                    candidates.append(dict(candidate=name(member),score=value,
                        available=bool(available),opportunities=hist.opportunities,
                        feedback_received=hist.received,proposal_count=hist.proposals,
                        feedback_this_round=member in verified_feedback.get(r-1,{}),
                        probe_heard_cumulative=hist.observed_probe_senders,
                        probe_opportunities=hist.probe_opportunities,
                        probe_smoothed=(hist.observed_probe_senders+1.)/(hist.probe_opportunities+2.),
                        latest_probe_ratio=((int(last[5]).bit_count()-1)/(n-1) if last else None),
                        sample_age_ms=(round(dt*1000)-last[0] if last else None),
                        geometry_score=geometry if geometry_available else None))
                decision_trace.append(dict(from_round=r-1,to_round=r,decision_s=dt,
                    current=name(previous),chosen=name(chosen),best=name(replay.best_uid),
                    current_score=old_score,best_score=replay.best_score,
                    chosen_score=new_score,best_gain_bytes=replay.best_gain_bytes,
                    gate_bytes=replay.gate_bytes,blocked_by=replay.blocked_by,
                    rounds_since_switch=r-last_switch,
                    gate_pass=(replay.best_gain_bytes>replay.gate_bytes if mode in GATED_MODES else None),
                    residency_pass=(mode in ('cost_no_residency','opportunity_no_residency') or r-last_switch>=2
                                    if mode in GATED_MODES else None),
                    candidates=candidates))
            if chosen!=previous:last_switch=r
        roles[r]=role
        acks=[]
        for t,mid,m in sent[(r,8)]:
            require(m.sender in committee and m.recipient==21 and
                    unpack(m.body)==[b'PREPARE_ACK98',role['hash'].encode(),str(role['view']).encode()],
                    'nonmember or mismatched preparation acknowledgement')
            require(any(v<=t+EPS and q.raw==prep.raw for v,xid,q in arrivals[(r,m.sender,1)]),
                    'member acknowledges a config it never received')
        activation=sent[(r,9)]
        ack_received=[]
        for t,mid,m in arrivals[(r,21,8)]:
            require(m.sender in committee and
                    unpack(m.body)==[b'PREPARE_ACK98',role['hash'].encode(),str(role['view']).encode()],
                    'RSU received a wrong signed configuration acknowledgement')
            ack_received.append((t,m.sender))
        if activation:
            require(len(activation)==1,'multiple or competing configuration activations')
            act_t,act_id,act=activation[0]
            require(act.sender==21 and act.recipient==0 and
                    unpack(act.body)==[b'ACT98',role['hash'].encode(),str(role['view']).encode()],
                    'RSU activation not bound to prepared config')
            require(len({u for t,u in ack_received if t<=act_t+EPS})>=3,
                    'activation without received quorum of committee acknowledgements')
            require(r in roles_logged and roles_logged[r]['config_sha256']==role['hash'] and
                    abs(float(roles_logged[r]['activation_tx_s'])-act_t)<0.001,
                    'activation ledger and signed air record disagree')
        else:
            require(r not in roles_logged,'ledger falsely claims activation')
        # Only receivers of signed PREPARE + ACTIVATE can send states or vote.
        installed=set()
        if activation:
            act=activation[0][2]
            for receiver in range(1,n+1):
                p=[t for t,mid,m in arrivals[(r,receiver,1)] if m.raw==prep.raw]
                a=[t for t,mid,m in arrivals[(r,receiver,9)] if m.raw==act.raw]
                if p and a and min(p)<=min(a)+EPS:
                    installed.add(receiver)
                    installed_at[(r,receiver)]=min(a)
        live={}
        local_states=[(t+float(cfg.get('verify_us_assumed',90))/1e6,mid,m)
                      for t,mid,m in locals_by[(r,role['leader'],2)]]
        for t,mid,m in arrivals[(r,role['leader'],2)]+local_states:
            check_state(m,role)
            require(m.sender in installed,'state received from node without activation')
            if t<=cutoff+EPS:live.setdefault(m.sender,(t,m))
        for t,mid,m in sent[(r,2)]:
            require(m.sender in installed,'node transmitted state without signed activation reception')
        for t,mid,m in sent[(r,4)]:
            require(m.sender in installed,'member voted without signed activation reception')
        for t,mid,m in sent[(r,11)]:
            require(m.sender in installed and m.recipient==0 and 1<=m.sender<=n and
                    strings(m.body)==['BEACON98',role['hash'],str(r)] and
                    start+.215-EPS<=t<=start+.255+EPS,
                    'unauthorized or out-of-window candidate probe')
        # The leader must have installed the config if it is to count state coverage.
        if role['leader'] not in installed:
            require(not live,'unconfigured leader has accepted state evidence')
        candidate=sent[(r,3)];require(len(candidate)<=1,'duplicate proposal')
        current_ev=None
        if candidate:
            proposal_t,proposal_id,proposal=candidate[0]
            require(proposal.sender==role['leader'] and proposal.recipient==0 and
                    cutoff-EPS<=proposal_t<=deadline+EPS and role['leader'] in installed,
                    'unconfigured/early evidence proposal')
            data=unpack(proposal.body);require(len(data)==6,'proposal body invalid')
            signed_states=[decode(b,pubkeys) for b in unpack(data[5])]
            current_ev=evidence(signed_states,role)
            require(data==[role['hash'].encode(),current_ev['root'].encode(),
                     str(current_ev['bitmap']).encode(),str(current_ev['mean']).encode(),
                     current_ev['digest'].encode(),current_ev['packed']],
                    'proposal report/evidence root mismatch')
            require([m.raw for m in signed_states]==[
                live[uid][1].raw for uid in sorted(live)],
                'proposal evidence not all and only the states verified by deadline')
        else:
            require(not sent[(r,4)] and not sent[(r,5)] and not sent[(r,6)],
                    'vote/report/ACK without proposal')
        votes={}
        if candidate:
            for t,mid,m in sent[(r,4)]:
                require(m.sender in committee and m.sender!=role['leader'] and
                        m.recipient==role['leader'] and
                        unpack(m.body)==[role['hash'].encode(),current_ev['digest'].encode(),current_ev['root'].encode()],
                        'vote not bound to the same proof')
                require(any(q.raw==candidate[0][2].raw and vt<=t+EPS for vt,xid,q in arrivals[(r,m.sender,3)]),
                        'vote before actually receiving/validating full evidence')
                require(m.sender not in votes,'duplicate committee voter')
                votes[m.sender]=m
        report_list=sent[(r,5)];require(len(report_list)<=1,'duplicate/conflicting reports')
        proof=None
        if report_list:
            rt,mid,rep=report_list[0]
            require(current_ev is not None and rep.sender==role['leader'] and rep.recipient==21,
                    'report by wrong party without proposal')
            f=unpack(rep.body);require(len(f)==7,'report fields')
            included=[decode(b,pubkeys) for b in unpack(f[5])]
            ev=evidence(included,role)
            require(ev==current_ev and f[:6]==[role['hash'].encode(),ev['digest'].encode(),
                ev['root'].encode(),str(ev['bitmap']).encode(),str(ev['mean']).encode(),ev['packed']],
                'reported evidence differs from proposal')
            ballot_list=[decode(b,pubkeys) for b in unpack(f[6])]
            require(len({v.sender for v in ballot_list})==len(ballot_list) and len(ballot_list)>=3,
                    'QC duplicate signers or below 3 votes')
            for ballot in ballot_list:
                require(ballot.sender in committee and ballot.recipient==role['leader'] and
                        unpack(ballot.body)==[role['hash'].encode(),ev['digest'].encode(),ev['root'].encode()],
                        'QC signer or report digest invalid')
                if ballot.sender==role['leader']:
                    require(any(t<=rt+EPS and v.raw==ballot.raw for t,mid,v in locals_by[(r,role['leader'],4)]),
                            'missing local collector ballot')
                else:
                    require(any(t<=rt+EPS and v.raw==ballot.raw for t,mid,v in arrivals[(r,role['leader'],4)]),
                            'QC contains ballot not physically received at collector')
            proof=ev
        for t,mid,m in sent[(r,6)]:
            require(proof is not None and m.sender==21 and m.recipient==role['leader'] and
                    unpack(m.body)==[role['hash'].encode(),proof['digest'].encode()] and
                    any(q.raw==report_list[0][2].raw and vt<=t+EPS for vt,xid,q in arrivals[(r,21,5)]),
                    'RSU acknowledged report never validated/received')
        good=[t for t,mid,m in arrivals[(r,role['leader'],6)] if t<=deadline+EPS and
              proof is not None and unpack(m.body)==[role['hash'].encode(),proof['digest'].encode()]]
        if good:done_count+=1
        # Feedback is accepted solely when it truly reached the RSU prior to next decision.
        decision_cut=(float(next(d for d in decisions if int(d['from_round'])==r)['decision_s'])
                      if r<3 else deadline+.1)
        feedback={}
        for t,mid,m in arrivals[(r,21,10)]:
            if t>min(deadline,decision_cut)+EPS:continue
            require(m.sender in committee and m.recipient==21,'unauthorized link feedback')
            x=strings(m.body)
            require(len(x)==8 and x[:2]==['OBS98',role['hash']] and x[6] in ('0','1'),
                    'invalid signed feedback binding')
            num=tuple(map(int,x[2:6]))
            bitmask=int(x[7])
            require(str(bitmask)==x[7] and 0<=bitmask<(1<<n) and
                    bitmask & (1<<(m.sender-1)), 'invalid candidate probe bitmap')
            # Reconstruct each signed, verified UDP receive at this particular
            # candidate, before the candidate TRANSMITTED its feedback.
            tx_feedback=[tt for tt,xid,q in sent[(r,10)] if q.raw==m.raw]
            require(len(tx_feedback)==1 and tx_feedback[0]<=t+EPS,
                    'RSU feedback received without matching actual radio TX')
            valid_probes=[]
            for probe_at,pid,probe in arrivals[(r,m.sender,11)]:
                require(probe.sender!=m.sender and probe.recipient==0,
                        'candidate probe not a wireless broadcast')
                require(strings(probe.body)==['BEACON98',role['hash'],str(r)],
                        'candidate probe has wrong config/round')
                if probe_at+EPS>=installed_at.get((r,m.sender),float('inf')):
                    valid_probes.append((probe_at,probe.sender))
            observation_cut=tx_feedback[0]-float(cfg.get('sign_us_assumed',50))/1e6
            expected_mask=candidate_probe_mask(m.sender,valid_probes,observation_cut)
            require(bitmask==expected_mask,
                    'feedback claims probes not actually received, or omits observed probes')
            # Audit the proposal-success flag using the actual event source.
            # A leader signs and freezes its OWN proposal locally; it has
            # no matching self-loop radio RX. Nonleaders require a fully
            # verified proposal delivered before they sign feedback.
            expected_proposal=accepted_proposal(
                reporter=m.sender, leader=role['leader'], feedback_tx_s=observation_cut,
                proposal_tx_s=(candidate[0][0] if candidate else None),
                local_vote_times=tuple(vt for vt,_,q in locals_by[(r,m.sender,4)]),
                verified_radio_proposal_times=tuple(vt for vt,_,q in arrivals[(r,m.sender,3)]
                    if m.sender in installed and candidate and q.raw==candidate[0][2].raw))
            require((x[6]=='1')==expected_proposal,
                    'signed proposal feedback contradicts local authentication / genuine radio RX')
            sample=(num[0],num[1],num[2],num[3],x[6]=='1',bitmask)
            require(m.sender not in feedback,'duplicate feedback from member')
            require(sample[0]<=round(t*1000) and sample[3]>=0,'future or invalid feedback sample')
            feedback[m.sender]=sample
        verified_feedback[r]=feedback
        details.append({'round':r,'leader':name(role['leader']),
          'membership_epoch':1,'leader_view':role['view'],'activation_delivered_vehicles':len(installed),
          'verified_timely_states':len(live),'certificate_sent':bool(proof),
          'timely_certified_ack':bool(good),'latency_ms':(round((min(good)-start)*1000,3) if good else None),
          'actual_radio_feedback_count':len(feedback)})
        previous=role['leader']
    require(int(native_summary.get('stage98_probe_tx',-1))==sum(len(sent[(r,11)]) for r in range(4)),
            'native probe-TX count inconsistent with signed on-air submissions')
    received_probes=0
    for r in range(4):
        for member in committee:
            received_probes += len({m.sender for t,mid,m in arrivals[(r,member,11)]
                                     if m.sender!=member and
                                     t<=roles[r]['start']+deadline_ms/1000+EPS and
                                     t+EPS>=installed_at.get((r,member),float('inf')) and
                                     strings(m.body)==['BEACON98',roles[r]['hash'],str(r)]})
    require(int(native_summary.get('stage98_probe_rx',-1))==received_probes,
            'native probe-RX count differs from receiver-specific signed wireless log')
    # End-of-run observation CSV is observational only and NEVER fed into
    # runtime selector. It must faithfully expose the same 19 eligible
    # scheduled probe opportunities that the online selector uses.
    probe_rows=read_rows(native/'probe_observations.csv',
        ['round','candidate','probes_transmitted','probe_heard','opportunities',
         'probe_ratio','feedback_received','actually_sent_other_probes','diagnostic_ratio_sent'])
    require(len(probe_rows)==4*len(committee),'missing candidate observation rows')
    seen_candidates=set()
    for row in probe_rows:
        r=int(row['round']);member=uid(row['candidate'])
        require(r in range(4) and member in committee and
                (r,member) not in seen_candidates,'invalid candidate probe observation')
        seen_candidates.add((r,member))
        n_sent=len(sent[(r,11)])
        n_self=sum(q.sender==member for _,_,q in sent[(r,11)])
        heard={q.sender for t,_,q in arrivals[(r,member,11)]
               if q.sender!=member and t+EPS>=installed_at.get((r,member),float('inf'))
               and strings(q.body)==['BEACON98',roles[r]['hash'],str(r)]}
        n_heard=len(heard);n_attempted=n_sent-n_self
        require(int(row['probes_transmitted'])==n_sent and
                int(row['probe_heard'])==n_heard and int(row['opportunities'])==n-1 and
                int(row['actually_sent_other_probes'])==n_attempted and
                abs(float(row['probe_ratio'])-n_heard/(n-1.0))<1e-5 and
                abs(float(row['diagnostic_ratio_sent'])-
                    (n_heard/n_attempted if n_attempted else 0.0))<1e-5 and
                int(row['feedback_received'])==int(bool(arrivals[(r,21,10)] and
                    any(q.sender==member for t,_,q in arrivals[(r,21,10)]))),
                'probe ratio/denominator/count is inconsistent with native TX/RX')
    outcome_rows=read_rows(native/'round_outcomes.csv',
        ['round','leader','round_start_s','cutoff_s','deadline_s','states_collected','states_required',
         'votes_received','proposed','report_sent','ack_s','ack_latency_ms','acked','timely','config_hash'])
    require(len(outcome_rows)==4 and {int(x['round']) for x in outcome_rows}==set(range(4)),
            'native outcome rows are missing/duplicated')
    for row in outcome_rows:
        i=int(row['round']);detail=details[i];role=roles[i]
        require(row['leader']==detail['leader'] and row['config_hash']==role['hash'] and
                int(row['states_required'])==q and int(row['states_collected'])==detail['verified_timely_states'] and
                bool(int(row['timely']))==detail['timely_certified_ack'] and
                abs(float(row['cutoff_s'])-(role['start']+freeze/1000))<=EPS and
                abs(float(row['deadline_s'])-(role['start']+deadline_ms/1000))<=EPS,
                'native outcomes do not reconcile with independent audit')
    require(native_summary.get('ack_verified_rounds_native')==done_count,
            'native success count cannot be reconciled with actual signed ACK RX')
    require(int(native_summary.get('stage97_online_decisions',-1))==3 and
            int(native_summary.get('stage97_feedback_rx',-1))>=sum(len(x) for x in verified_feedback.values())-4,
            'native claimed ungrounded runtime decision/feedback counts')
    result=dict(schema='macc_stage982_strict_audit_v1',
        verdict=('NATIVE_STAGE982_FORCED_PATH_AUDITED' if forced_plan else 'NATIVE_STAGE982_INDEPENDENTLY_AUDITED'),
        mode=mode,successful_rounds=done_count,total_rounds=4,
        stage98_scope='FIXED_F1_Q3_MEMBERSHIP_ONLINE_LEADER_ONLY',
        round_details=details,fragment_audit=frag,
        live_future_roles=False,online_control=True,forced_plan=forced_plan,
        runtime_switches=sum(details[i]['leader']!=details[i-1]['leader'] for i in range(1,4)),
        channel_model=cfg['channel_model'],shadow_seed=cfg['shadow_seed'],
        receiver_audited_probe_tx=sum(len(sent[(r,11)]) for r in range(4)),
        restrictions=['simulation test-only deterministic identities',
                      'signed self-reported telemetry is not guaranteed physically truthful',
                      'fixed four-member committee only, NOT cross-epoch reconfiguration BFT',
                      'selector is a heuristic success proxy, not calibrated probability',
                      f'probe ratio online denominator = {n-1} scheduled other-vehicle opportunities; actual TX is diagnostic only',
                      'correlated shadowing is a reproducible stylized channel, not field-calibrated',
                      'host Ed25519 signing with modeled delays, not ECU timing'])
    if max_switch_requests is not None:
        native_requests=native_summary.get('stage982_online_switch_requests')
        require(type(native_requests) is int and
                0<=native_requests==online_switch_requests==result['runtime_switches']<=max_switch_requests and
                native_summary.get('stage97_leader_switches')==native_requests,
                'native online switch-request counts do not reconcile with audited choices')
        result.update(max_switch_requests=max_switch_requests,
                      online_switch_requests=online_switch_requests)
    if save:(native/'stage982_strict_summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result
