"""Independent Stage 9.5 proof and radio-causality audit (cryptography library).

This parser is intentionally separate from the native C++ online protocol core.
It reports success only if signed RECEIVED states -> PROPOSAL -> three distinct
RECEIVED/LOCAL votes -> REPORT received/verified at RSU -> ACK received/verified
at the collector are supported by TX/RX and native fragment observations.
Native provenance is locally auditable, not cryptographic remote attestation.
"""
from __future__ import annotations
import csv
import hashlib
import json
import math
import tempfile
import zlib
import struct
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from macc_platoon.stage93.prepare import fields, digest, STATE_COLUMNS, PUB_COLUMNS
from macc_platoon.stage95.plan import HEADER as ROUND_COLUMNS, validate_arm, committee_quorum, CERTIFIED

TX=['time_s','id','round','kind','source','target','sha256','bytes','file']
RX=['complete_s','verified_s','id','round','kind','receiver','source','sha256','bytes','file']
LOCAL=['ready_s','id','round','kind','source','target','sha256','bytes','file']
TXFRAG=['time_s','id','source','target','fragment','total','app_wire_bytes']
RXFRAG=['time_s','id','receiver','source','fragment','total','app_wire_bytes']
EPS=0.000003
KIND={'CONFIG':1,'STATE':2,'PROPOSAL':3,'VOTE':4,'REPORT':5,'ACK':6,'NACK':7}


def require(ok,msg):
    if not ok: raise ValueError('Stage93 independent audit: '+msg)


def read_csv(path:Path,columns:list[str]):
    require(path.is_file(),f'missing {path}')
    with path.open(newline='',encoding='utf-8') as f:
        reader=csv.DictReader(f)
        require(reader.fieldnames==columns,f'invalid CSV header {path.name}')
        return list(reader)


def get_json(path:Path): return json.loads(path.read_text(encoding='utf-8'))


def uint(b:bytes,p:int,length:int)->int:
    require(p+length<=len(b),'truncated integer');return int.from_bytes(b[p:p+length],'big')


def unpack(b:bytes)->list[bytes]:
    n=uint(b,0,2);require(n<=64,'packed item count invalid')
    p=2;items=[]
    for _ in range(n):
        length=uint(b,p,4);p+=4
        require(length<=1000000 and p+length<=len(b),'truncated packed field')
        items.append(b[p:p+length]);p+=length
    require(p==len(b),'trailing packed data');return items


def unpackstr(b:bytes)->list[str]:
    return [x.decode('utf-8') for x in unpack(b)]


def id_of(name):
    if name=='RSU': return 21
    require(len(name)==4 and name[0]=='V' and name[1:].isdigit() and 1<=int(name[1:])<=20,'invalid identity')
    return int(name[1:])


def name_of(uid): return 'RSU' if uid==21 else f'V{uid:03d}'


@dataclass(frozen=True)
class Signed:
    kind:int;round:int;epoch:int;sender:int;recipient:int;body:bytes;raw:bytes


def decode(raw_bytes:bytes,pubkeys:dict[str,bytes])->Signed:
    b=raw_bytes
    require(len(b)>=79 and b[:5]==b'M93C\x01','invalid Stage93 Ed25519 domain/version')
    kind,round_id=b[5],b[6];epoch=uint(b,7,2)
    src,dst=b[9],b[10];length=uint(b,11,4)
    require(kind in KIND.values() and round_id<4 and epoch>0 and 1<=src<=21 and 0<=dst<=21,
            'invalid signed message fields')
    require(length<=1000000 and len(b)==15+length+64,'signed packet length mismatch')
    key=pubkeys.get(name_of(src));require(key is not None,'unknown public identity')
    try: Ed25519PublicKey.from_public_bytes(key).verify(b[-64:],b[:-64])
    except (InvalidSignature,ValueError): raise ValueError('Stage93 independent audit: invalid online Ed25519 signature')
    return Signed(kind,round_id,epoch,src,dst,b[15:-64],b)


def expected_states(states:list[dict]):
    s={}
    for row in states:
        key=(int(row['round']),id_of(row['vehicle']))
        require(key not in s,'duplicate prepared vehicle state')
        s[key]=dict(x=int(row['x_cm']),y=int(row['y_cm']),speed=int(row['speed_cms']),
                    observed=int(row['observed_ms']))
    require(len(s)==80,'prepared 20 x 4 SUMO states missing')
    return s


def state_auth(packet:Signed,round_data:dict,expected:dict):
    r=packet.round;uid=packet.sender
    require(packet.kind==2 and packet.epoch==int(round_data['epoch'])
            and packet.recipient==id_of(round_data['leader']), 'state epoch/recipient mismatch')
    state=expected.get((r,uid));require(state is not None,'unprepared signer')
    require(unpackstr(packet.body)==[
        round_data['config_sha256'],str(state['x']),str(state['y']),str(state['speed']),str(state['observed'])],
        'state signed location/velocity/time mismatch with SUMO')


def evidence_of(messages:list[Signed],rd:dict,expected:dict)->dict:
    unique={}
    for m in messages:
        state_auth(m,rd,expected)
        require(m.sender not in unique,'duplicate voter evidence')
        unique[m.sender]=m
    require(13<=len(unique)<=20,'insufficient valid signed evidence')
    canonical=[unique[u].raw for u in sorted(unique)]
    packed=fields(canonical)
    mask=sum(1<<(u-1) for u in unique)
    speed=sum(expected[(int(rd['round']),u)]['speed'] for u in unique)
    mean=(speed+len(unique)//2)//len(unique)
    root=digest(packed)
    report_dig=digest(fields([rd['config_sha256'],root,str(mask),str(mean),
                               rd['round'],rd['epoch']]))
    return dict(evidence=packed,bitmap=mask,mean=mean,root=root,digest=report_dig,
                members=sorted(unique))


def validate_proposal(packet:Signed,rd:dict,expected:dict):
    require(packet.kind==3 and packet.sender==id_of(rd['leader']) and
            packet.recipient==0 and packet.epoch==int(rd['epoch']), 'invalid proposer/epoch')
    p=unpack(packet.body);require(len(p)==6,'proposal field count')
    embedded=[decode(x,expected['__pubkeys']) for x in unpack(p[5])]
    ev=evidence_of(embedded,rd,expected)
    require(p==[rd['config_sha256'].encode(),ev['root'].encode(),str(ev['bitmap']).encode(),
                str(ev['mean']).encode(),ev['digest'].encode(),ev['evidence']],
            'proposal not bound to actual evidence and report digest')
    return ev,embedded


def check_vote(packet:Signed,rd:dict,proof:dict):
    require(packet.kind==4 and packet.epoch==int(rd['epoch']) and
            packet.recipient==id_of(rd['leader']) and
            name_of(packet.sender) in rd['committee'].split(';'), 'unsigned/wrong-committee vote')
    require(unpack(packet.body)==[rd['config_sha256'].encode(),proof['digest'].encode(),proof['root'].encode()],
            'vote binds a different report/evidence/configuration')


def validate_report(packet:Signed,rd:dict,expected:dict):
    require(packet.kind==5 and packet.epoch==int(rd['epoch']) and
            packet.sender==id_of(rd['leader']) and packet.recipient==21,'bad report identity')
    p=unpack(packet.body);require(len(p)==7,'report field count')
    ev=evidence_of([decode(x,expected['__pubkeys']) for x in unpack(p[5])],rd,expected)
    voters={};ballots=unpack(p[6])
    for x in ballots:
        vote=decode(x,expected['__pubkeys']);check_vote(vote,rd,ev)
        require(vote.sender not in voters,'duplicate signer in QC')
        voters[vote.sender]=vote
    require(len(voters)>=committee_quorum(len(rd['committee'].split(';'))),'quorum below safe f=1 threshold')
    require(p==[rd['config_sha256'].encode(),ev['digest'].encode(),ev['root'].encode(),
                str(ev['bitmap']).encode(),str(ev['mean']).encode(),ev['evidence'],fields(ballots)],
            'report proof material does not match embedded evidence/QC')
    return ev,voters


def validate_prepared(input_dir:Path,mobility:Path)->dict:
    arm=Path(input_dir).resolve();scheme=arm.name
    require(scheme in CERTIFIED,'service baseline has no certificate security equivalence')
    grounded=validate_arm(arm.parent.parent,scheme,mobility)
    meta=grounded['meta']
    require(meta['schema']=='macc_stage95_online_v1'
            and meta['kind']=='ONLINE_RUNTIME_SIGNATURES_NOT_PRESIGNED',
            'wrong Stage95 scheme/security profile')
    rounds=read_csv(arm/'rounds.csv',ROUND_COLUMNS)
    states=read_csv(arm/'states.csv',STATE_COLUMNS)
    pubs=read_csv(arm/'public_keys.csv',PUB_COLUMNS)
    require(len(rounds)==4 and len(states)==80 and len(pubs)==21,
            'wrong Stage95 input population')
    pubkeys={}
    for row in pubs:
        require(row['node'] not in pubkeys,'duplicate public identity')
        pubkeys[row['node']]=bytes.fromhex(row['public_key_hex'])
    require(set(pubkeys)=={f'V{i:03d}' for i in range(1,21)}|{'RSU'},
            'unexpected test identities')
    return dict(meta=meta,rounds=rounds,states=states,
                pubkeys=pubkeys,expected=expected_states(states))


def _f(v,what):
    x=float(v);require(math.isfinite(x) and x>=0,'invalid '+what);return x


def _read_native_records(root:Path,pubkeys:dict):
    encoded={};tx={};local={};rx=[]
    for fname,header,destination in [('tx_messages.csv',TX,tx),('local_messages.csv',LOCAL,local)]:
        for row in read_csv(root/fname,header):
            fid=int(row['id']);require(fid not in destination and fid not in encoded,'duplicate message ID')
            relative=Path(row['file']);require(not relative.is_absolute() and len(relative.parts)==2
                    and relative.parts[0]=='signed_payloads' and relative.suffix=='.bin', 'unsafe signed payload path')
            b=(root/relative).read_bytes()
            require(digest(b)==row['sha256']==relative.stem and len(b)==int(row['bytes']),
                    'signed message file does not match trace hash/length')
            packet=decode(b,pubkeys)
            require(packet.kind==int(row['kind']) and packet.round==int(row['round']) and
                    name_of(packet.sender)==row['source'] and
                    ('BCAST' if packet.recipient==0 else name_of(packet.recipient))==row['target'],
                    'signed sender/recipient differs from transmission trace')
            t=_f(row.get('time_s',row.get('ready_s')),'TX time')
            destination[fid]=(t,packet)
            encoded[fid]=packet
    for row in read_csv(root/'rx_messages.csv',RX):
        fid=int(row['id']);require(fid in tx,'RX has no actual network transmission')
        start,signed=tx[fid]
        done=_f(row['complete_s'],'RX completion');verify=_f(row['verified_s'],'RX verification')
        require(start<=done+EPS and done<=verify+EPS,'receiver time precedes transmitted data')
        require(row['sha256']==digest(signed.raw) and int(row['bytes'])==len(signed.raw) and
                row['source']==name_of(signed.sender) and int(row['round'])==signed.round and
                int(row['kind'])==signed.kind and row['file']==f'signed_payloads/{digest(signed.raw)}.bin',
                'RX identity/payload does not match signed actual TX')
        recipient=id_of(row['receiver'])
        require(signed.recipient in (0,recipient),'wrong wireless recipient')
        rx.append((done,verify,fid,recipient,signed))
    require(len({(fid,receiver) for _,_,fid,receiver,_ in rx})==len(rx),'duplicate complete RX')
    return tx,local,rx


# The actual source bytes for each compressed/rerouted UDP evidence chunk are
# independently re-read. A signed proposal at RX only counts if its actual
# observed fragments reconstruct the SAME signed Ed25519 proposal bytes.
AIR_TX=['time_s','id','round','source','target','fragment','total','codec','phase','sha256','bytes','file']
AIR_RX=['time_s','id','round','receiver','source','fragment','total','codec','sha256','bytes','file']
RECOVERY=['time_s','round','requester','phase','proposal_id','missing','status']
MODES=('raw_unicast','compressed_broadcast','nack_selective','nack_fallback')

def _air_frame(root:Path,row,*,receiver=False):
    name=row['file'];relative=Path(name)
    require(not relative.is_absolute() and len(relative.parts)==2 and
            relative.parts[0]=='air_frames' and relative.suffix=='.bin',
            'evidence frame file path unsafe')
    file=root/relative
    require(file.is_file(),'missing actual evidence frame bytes')
    b=file.read_bytes()
    require(len(b)>=17 and digest(b)==row['sha256']==relative.stem and
            int(row['bytes'])==len(b),'altered evidence frame file/hash')
    magic,ident,fragment,total,typ,description,length=struct.unpack('!IIHHBBH',b[:16])
    round_id=description>>1;codec=description&1
    require(magic==0x4D393346 and typ==2 and len(b)-16==length and
            0<=fragment<total<=200 and 0<=round_id<4 and codec in (0,1),
            'invalid evidence fragment wire header')
    require(ident==int(row['id']) and fragment==int(row['fragment']) and
            total==int(row['total']) and round_id==int(row['round']) and
            codec==int(row['codec']), 'evidence air header inconsistent with recording')
    return b,fragment,total,codec,round_id

def _verified_transport_from_chunks(chunks:list[bytes],signed:bytes,codec:int):
    body=b''.join(chunks)
    require(len(body)>=36,'transport evidence size/digest trailer absent')
    expected=int.from_bytes(body[:4],'big')
    require(79<=expected<=100000 and body[4:36]==hashlib.sha256(signed).digest(),
            'transport signed digest/size binding invalid')
    if codec:
        stream=zlib.decompressobj()
        plain=stream.decompress(body[36:],expected+1)
        require(not stream.unused_data and not stream.unconsumed_tail and stream.eof,
                'noncanonical/bomb/trailing compressed proposal')
    else:plain=body[36:]
    require(len(plain)==expected and plain==signed,
            'reassembled wireless evidence is not the signed proposal')
    return len(body)

def _audit_fragments(root:Path,tx:dict,rx:list):
    native=get_json(root/'native_run.json')
    mode=native.get('stage96_transport')
    require(mode in MODES,'missing/unknown recovery variant')
    transmitted=defaultdict(list);received=defaultdict(list)
    normal_tx=defaultdict(list);normal_rx=defaultdict(list)
    raw_tx=read_csv(root/'tx_fragments.csv',TXFRAG)
    raw_rx=read_csv(root/'rx_fragments.csv',RXFRAG)
    for row in raw_tx:
        fid=int(row['id']);require(fid in tx,'fragment without signed origin')
        t,signed=tx[fid];kind=signed.kind
        part=int(row['fragment']);total=int(row['total']);size=int(row['app_wire_bytes'])
        require(0<=part<total<=200 and size>=16 and
                _f(row['time_s'],'fragment TX')+EPS>=t and
                row['source']==name_of(signed.sender),'invalid signed fragment TX')
        if kind==3:transmitted[(fid,part)].append((float(row['time_s']),row))
        else:
            require(row['target']==('BCAST' if signed.recipient==0 else name_of(signed.recipient)),
                    'control fragment sent to unauthorized IP')
            normal_tx[(fid,part)].append((float(row['time_s']),total,size))
    for row in raw_rx:
        fid=int(row['id']);require(fid in tx,'received fragment lacking a signed origin')
        signed=tx[fid][1];part=int(row['fragment']);total=int(row['total']);size=int(row['app_wire_bytes'])
        receiver=id_of(row['receiver']);at=_f(row['time_s'],'fragment RX')
        require(row['source']==name_of(signed.sender) and signed.recipient in (0,receiver),
                'wrong RX signer/recipient')
        if signed.kind==3:received[(fid,receiver,part)].append((at,row))
        else:
            require(any(t<=at+EPS and tt==total and sz==size
                        for t,tt,sz in normal_tx.get((fid,part),[])),
                    'normal signed fragment RX missing actual earlier TX')
            normal_rx[(fid,receiver,part)].append(at)
    air_tx=read_csv(root/'evidence_frames_tx.csv',AIR_TX)
    air_rx=read_csv(root/'evidence_frames_rx.csv',AIR_RX)
    require(len(air_tx)==sum(map(len,transmitted.values())) and
            len(air_rx)==sum(map(len,received.values())),
            'evidence air fragment counts differ from generic radio logs')
    by_air_tx=defaultdict(list);by_air_rx=defaultdict(list)
    for row in air_tx:
        frame,part,total,codec,rr=_air_frame(root,row)
        fid=int(row['id']);require(fid in tx and tx[fid][1].kind==3 and rr==tx[fid][1].round,
            'radio evidence chunk lacks signed proposal or correct round')
        require(codec==(0 if mode=='raw_unicast' else 1),'evidence codec mismatch with mode')
        target=row['target'];phase=row['phase']
        require(phase in ('raw_unicast','initial_broadcast','nack_retx','fallback_retx'),
                'unknown evidence transmission phase')
        require((phase=='raw_unicast')==(mode=='raw_unicast') or
                (mode!='raw_unicast' and phase!='raw_unicast'),'raw transport variant mismatch')
        require((phase!='fallback_retx' or mode=='nack_fallback') and
                (phase!='nack_retx' or mode in ('nack_selective','nack_fallback')),
                'retransmission disabled but air frame exists')
        require(target=='BCAST' or (name_of(id_of(target))==target and target!='RSU'),
                'evidence chunk sent to wrong endpoint')
        require(any(abs(t-float(row['time_s']))<=EPS and part==int(g['fragment']) and
                    int(g['app_wire_bytes'])==len(frame) and g['target']==target
                    for t,g in transmitted[(fid,part)]),'radio frame not charged in TX byte logs')
        by_air_tx[(fid,part)].append((float(row['time_s']),target,frame,phase))
    for row in air_rx:
        frame,part,total,codec,rr=_air_frame(root,row,receiver=True)
        fid=int(row['id']);receiver=row['receiver']
        require(fid in tx and tx[fid][1].kind==3 and rr==tx[fid][1].round,
                'RX fragment does not belong to proposal')
        arrival=float(row['time_s'])
        require(any(a<=arrival+EPS and f==frame and dst in ('BCAST',receiver)
                    for a,dst,f,_ in by_air_tx[(fid,part)]),
                'RX evidence fragment is not linked to actual TX')
        require(any(abs(t-arrival)<=EPS and rr2['receiver']==receiver and
                    int(rr2['app_wire_bytes'])==len(frame) for t,rr2 in
                    received[(fid,id_of(receiver),part)]),
                'received on-air fragment not in receive byte log')
        by_air_rx[(fid,receiver)].append((arrival,part,total,codec,frame[16:]))
    for done,verified,fid,receiver,msg in rx:
        if msg.kind!=3:
            n=(len(msg.raw)+899)//900
            for part in range(n):
                require(any(t<=done+EPS for t in normal_rx.get((fid,receiver,part),[])),
                        'claimed signed receipt missing native radio fragment')
            continue
        observations=[r for r in by_air_rx.get((fid,name_of(receiver)),[]) if r[0]<=done+EPS]
        require(observations,'claimed proposal RX with zero evidence fragments')
        total=observations[0][2];codec=observations[0][3]
        require(all(tot==total and co==codec for _,_,tot,co,_ in observations),
                'mixed evidence RX codec or number of chunks')
        assembled={}
        for t,part,tot,co,payload in observations:
            if part in assembled:require(payload==assembled[part],'conflicting duplicate evidence data')
            else:assembled[part]=payload
        require(set(assembled)==set(range(total)),
                'proposal RX claimed without all wireless evidence fragments')
        _verified_transport_from_chunks([assembled[k] for k in range(total)],msg.raw,codec)
    # Parse actually radio-delivered signed NACK controls and tie retransmission
    # to a valid request, not simulated sender/receiver global state.
    nacks=[]
    for sent_at,fid,member in []:pass
    for fid,(sent_at,msg) in tx.items():
        if msg.kind!=7:continue
        data=unpackstr(msg.body)
        require(len(data)==5 and data[0]=='NACK96' and data[2] in ('1','2','F'),
                'malformed signed NACK')
        require(msg.recipient!=0 and msg.sender!=msg.recipient and
                ((data[2]=='F' and mode=='nack_fallback') or
                 (data[2]!='F' and mode in ('nack_selective','nack_fallback'))),
                'unauthorized recovery mode/recipient')
        rd=msg.round;expected_id=next((i for i,(_,q) in tx.items() if q.kind==3 and q.round==rd),None)
        require(expected_id is not None or data[3]=='0','request refers to nonexistent evidence')
        if expected_id is not None:
            require(data[3] in ('0',str(expected_id)),'wrong proposal in signed NACK')
            # Recover total from any on-air transmission of the same proposal.
            sample=next((entry[2] for (i,k),lst in by_air_tx.items() if i==expected_id for entry in lst),None)
            if sample is not None:
                total=int.from_bytes(sample[10:12],'big')
                request=range(total) if data[4]=='ALL' else [int(x) for x in data[4].split(';')]
                require(request and len(set(request))==len(request) and all(0<=j<total for j in request),
                        'invalid/repeated NACK indices')
        delivered=[t for done,t,i,recv,rxmsg in rx if recv==msg.recipient and i==fid and rxmsg.raw==msg.raw]
        # Include only actual RX verification when authorizing subsequent recovery.
        for verify in delivered:nacks.append((verify,msg,data))
    for row in air_tx:
        if row['phase'] not in ('nack_retx','fallback_retx'):continue
        t=float(row['time_s']);fragment=int(row['fragment']);target=row['target'];rr=int(row['round'])
        expected_phase='F' if row['phase']=='fallback_retx' else None
        requesters=set()
        for verify,nack,data in nacks:
            if verify>t+EPS or nack.round!=rr:continue
            if expected_phase and data[2]!='F':continue
            if not expected_phase and data[2]=='F':continue
            if target!='BCAST' and target!=name_of(nack.sender):continue
            request=data[4]
            if request=='ALL' or str(fragment) in request.split(';'):
                requesters.add(name_of(nack.sender))
        require(len(requesters)>=(2 if target=='BCAST' else 1),
                'recovery TX preceded valid, physically delivered signed NACK')
    require(int(native.get('stage96_nack_tx',-1))==sum(m.kind==7 for t,m in tx.values()),
            'NACK counters do not match signed TX records')
    require(int(native.get('stage96_nack_rx',-1))<=len(nacks),
            'leader processed more NACKs than delivered')
    require(int(native.get('stage96_evidence_air_tx_bytes',-1))==sum(int(r['bytes']) for r in air_tx),
            'native on-channel evidence bytes unaccounted')
    return dict(fragment_tx=len(raw_tx),fragment_rx=len(raw_rx),
                evidence_fragment_tx=len(air_tx),evidence_fragment_rx=len(air_rx),
                evidence_air_bytes=sum(int(r['bytes']) for r in air_tx),
                signed_nack_sent=sum(m.kind==7 for _,m in tx.values()),
                signed_nack_delivered=len(nacks))

def _pcap_files(root:Path)->list[str]:
    known={b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x0a\x0d\x0d\x0a',
           b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d'}
    pcap=sorted(root.glob('*.pcap'))
    require(len(pcap)>=21,'expected PCAP for all 20 vehicles and RSU')
    require(all(p.stat().st_size>=24 and p.open('rb').read(4) in known for p in pcap),
            'missing or invalid native 802.11 PCAP')
    require(any(p.stat().st_size>24 for p in pcap),'empty PCAP traces')
    return [p.name for p in pcap]


def _native_provenance(root:Path,inputs:Path,mobility:Path)->dict:
    record_path=root/'run_record.json'
    require(record_path.is_file(),'run_record missing; cannot label fixture as native')
    record=get_json(record_path)
    require(record.get('schema')=='macc_stage96_native_run_v1' and
            record.get('configure_returncode')==0 and record.get('build_returncode')==0
            and record.get('run_returncode')==0,'native build/run provenance missing')
    require(record.get('ns3_version','').lstrip('ns-') .startswith('3.38'),
            'Stage95 only validated against ns-3.38 model API')
    require(record.get('mobility_sha256')==digest(mobility.read_bytes()),'recorded mobility changed')
    for key,file in [('rounds_sha256','rounds.csv'),('states_sha256','states.csv'),('public_keys_sha256','public_keys.csv')]:
        require(record.get(key)==digest((inputs/file).read_bytes()),'recorded input mismatch: '+file)
    require(record.get('run_token') and len(record['run_token'])==32 and
            set(record['run_token'])<=set('0123456789abcdef'),'invalid runner token')
    require(record.get('native_source_sha256') and record.get('core_header_sha256') and
            record.get('executable_sha256') and record.get('ns3_launcher_sha256'),
            'incomplete executable/source provenance')
    artifacts=record.get('artifacts')
    require(isinstance(artifacts,dict),'missing raw artifact inventory')
    required={'tx_messages.csv','rx_messages.csv','local_messages.csv','tx_fragments.csv',
              'rx_fragments.csv','online_events.csv','native_run.json','native_source.cc',
              'online_core96.hpp','transport96.hpp','evidence_frames_tx.csv','evidence_frames_rx.csv','recovery_events.csv','configure.log','build.log','ns3_stdout.txt','ns3_stderr.txt'}
    require(required<=set(artifacts),'native required artifacts missing')
    actual={p.relative_to(root).as_posix():digest(p.read_bytes()) for p in sorted(root.rglob('*'))
            if p.is_file() and p.name not in ('run_record.json','strict_summary.json','failure.json')}
    require(actual==artifacts,'native artifact hashes differ from run record')
    require(digest((root/'native_source.cc').read_bytes())==record['native_source_sha256'] and
            digest((root/'online_core96.hpp').read_bytes())==record['core_header_sha256'],
            'native source/header snapshot differs')
    require('Stage9.6 ns-3 complete:' in (root/'ns3_stdout.txt').read_text(encoding='utf-8'),
            'native process did not report normal completion')
    return record


def audit(inputs:str|Path,mobility:str|Path,native_dir:str|Path,
          *,require_native:bool=True,save:bool=True)->dict:
    """Strict offline verifier. No fabricated events can become a native result.

    `require_native=False` is *only* for negative/fixture tests: the resulting
    verdict is never NATIVE_*, and must not be used as wireless evidence.
    """
    inputs,mobility,root=Path(inputs).resolve(),Path(mobility).resolve(),Path(native_dir).resolve()
    bundle=validate_prepared(inputs,mobility)
    pubkeys=bundle['pubkeys'];expected=bundle['expected'];expected['__pubkeys']=pubkeys
    native=get_json(root/'native_run.json')
    require(native.get('stage96_transport') in MODES and native.get('online_signatures') is True
            and native.get('mode')=='online_runtime_ed25519' 
            and native.get('presigned_qc') is False and native.get('node_count')==21,
            'C++ was not in Stage95 quorum-certified mode')
    require(native.get('stage95_scheme')==inputs.name
            and native.get('stage95_security_class')=='QUORUM_CERTIFIED'
            and native.get('stage95_committee_size')==bundle['meta']['committee_size']
            and native.get('stage95_quorum_threshold')==bundle['meta']['quorum'],
            'native strategy/security/quorum differs from prepared arm')
    require(native.get('collection_window_ms')==80 and native.get('consensus_deadline_ms')==420,
            'native deadline/collection profile mismatch')
    require(native.get('rsu_x_cm')==bundle['meta']['rsu_x_cm'] and
            native.get('rsu_y_cm')==bundle['meta']['rsu_y_cm'],'native RSU geometry mismatch')
    require(native.get('sign_cost_us_assumed') is not None and native.get('verify_cost_us_assumed') is not None,
            'unreported computational-cost assumptions')
    if require_native:
        record=_native_provenance(root,inputs,mobility)
        control=record.get('stage95') or {}
        rec96=record.get('stage96') or {}
        require(rec96.get('transport')==native.get('stage96_transport') and
                rec96.get('codec')==native.get('stage96_codec') and
                record.get('transport_header_sha256')==digest((root/'transport96.hpp').read_bytes()),
                'radio recovery mode/source not bound to run provenance')
        require(control.get('scheme')==inputs.name
                and control.get('security_class')=='quorum_certified'
                and control.get('profile_sha256')==digest((inputs/'experiment.json').read_bytes())
                and control.get('plan_sha256')==digest((inputs.parent.parent/'stage95_plan.json').read_bytes())
                and control.get('quorum')==bundle['meta']['quorum']
                and control.get('committee_size')==bundle['meta']['committee_size'],
                'native source experiment profile is not matching this certified scheme')
        schedule=control.get('schedule')
        base=inputs.parent.parent/'common'
        require(schedule in ('spread','burst') and
                record['stage95'].get('init_mode')==native.get('stage94_initialization_mode') and
                record['stage95'].get('schedule')==native.get('stage94_schedule_policy'),
                'native initialization/scheduling treatment label mismatch')
        require((root/'schedule_used.csv').read_bytes()==(base/f'schedule_{schedule}.csv').read_bytes() and
                digest((root/'schedule_used.csv').read_bytes())==control.get('schedule_sha256'),
                'run did not use the authenticated, common sending schedule')
        probe_count=int(native.get('stage94_probe_udp_tx_count',-1))
        probe_bytes=int(native.get('stage94_probe_udp_tx_bytes',-1))
        require(probe_count>=0 and probe_bytes==probe_count*8 and
                (control['init_mode']!='cold' or probe_count==0) and
                (control['init_mode']!='preflight' or probe_count>0),
                'unaccounted network initialization')
        require(native.get('run_token')==record['run_token'] and
                native.get('seed')==record['radio_seed'] and native.get('rng_run')==record['rng_run'],
                'run token/RNG provenance mismatch')
        require(native.get('pcap_enabled') is True, 'native PCAP recording disabled')
        pcaps=_pcap_files(root)
    else:
        record=None;pcaps=[]
    tx,local,rx=_read_native_records(root,pubkeys)
    # Signed recovery controls are part of the certified protocol state, not
    # untrusted radio telemetry. Validate role, configuration and local timer.
    nacks_by_round=defaultdict(set)
    for fid,(sent_at,m) in tx.items():
        if m.kind!=7:continue
        rd=bundle['rounds'][m.round];r=m.round
        members=set(rd['committee'].split(';'))
        cutoff=float(rd['start_s'])+.080
        deadline=float(rd['start_s'])+.420
        require(name_of(m.sender) in members and m.sender!=id_of(rd['leader']) and
                m.recipient==id_of(rd['leader']) and m.epoch==int(rd['epoch']) and
                cutoff+EPS<=sent_at<=deadline+EPS,
                'NACK is not from a current committee member in the recovery period')
        data=unpackstr(m.body)
        require(len(data)==5 and data[0]=='NACK96' and data[1]==rd['config_sha256'] and
                data[2] in ('1','2','F') and
                (native['stage96_transport']=='nack_fallback' or data[2]!='F'),
                'NACK signature not bound to current config or enabled recovery')
        require((m.sender,data[2]) not in nacks_by_round[r],
                'duplicate NACK phase from the same committee member')
        nacks_by_round[r].add((m.sender,data[2]))
        require(any(verified<=sent_at+EPS and packet.kind==1 and
                    receiver==m.sender and packet.sender==21 and
                    hashlib.sha256(packet.body).hexdigest()==rd['config_sha256']
                    for complete,verified,xid,receiver,packet in rx),
                'NACK submitted by member without received authenticated configuration')
    frag=_audit_fragments(root,tx,rx)
    # Index actual verified delivery events, never merely planned transmissions.
    by_receiver=defaultdict(list)
    for complete,verified,fid,recipient,msg in rx:
        by_receiver[(msg.round,recipient,msg.kind)].append((verified,fid,msg))
    by_local=defaultdict(list)
    for fid,(ready,msg) in local.items():by_local[(msg.round,msg.sender,msg.kind)].append((ready,fid,msg))
    by_tx=defaultdict(list)
    for fid,(at,msg) in tx.items():by_tx[(msg.round,msg.kind)].append((at,fid,msg))
    details=[];success=0
    for rd in bundle['rounds']:
        r=int(rd['round']);t0=float(rd['start_s']);cutoff=t0+.080;deadline=t0+.420
        leader=id_of(rd['leader']);committee={id_of(v) for v in rd['committee'].split(';')}
        require(len(committee)==int(bundle['meta']['committee_size'])
                and leader in committee
                and committee_quorum(len(committee))==int(rd['quorum']),
                'prepared quorum is not safe for f=1')
        # Verify complete on-wire configuration content and source, not just a status log.
        configs={}
        for member in committee:
            for t,fid,m in by_receiver[(r,member,1)]:
                require(m.sender==21 and m.recipient==member and m.epoch==int(rd['epoch']) and
                        digest(m.body)==rd['config_sha256'],'invalid signed RSU configuration')
                if t<=deadline+EPS:configs[member]=min(t,configs.get(member,float('inf')))
        live={}
        for t,fid,m in by_receiver[(r,leader,2)]+by_local[(r,leader,2)]:
            state_auth(m,rd,expected)
            if t<=cutoff+EPS:live.setdefault(m.sender,(t,m))
        ontime=[msg for _,msg in sorted(live.values(),key=lambda z:z[1].sender)]
        prlist=sorted(by_tx[(r,3)])
        require(len(prlist)<=1,'duplicate signed proposals in one round')
        proof=None;proposal_tx=None
        if prlist:
            proposal_tx,proposal_id,proposal=prlist[0]
            require(proposal_tx+EPS>=cutoff and proposal_tx<=deadline+EPS,
                    'proposal prematurely released or after deadline')
            require(leader in configs and configs[leader]<=proposal_tx+EPS,
                    'leader signed proposal without receiving valid configuration')
            proof,embedded=validate_proposal(proposal,rd,expected)
            require([m.raw for m in embedded]==[m.raw for m in ontime],
                    'proposal evidence differs from ALL and ONLY timely verified states')
        else:
            require(not by_tx[(r,4)] and not by_tx[(r,5)] and not by_tx[(r,6)],
                    'votes/report/ACK present without proposal')
        local_votes={}
        for t,fid,m in by_local[(r,leader,4)]:
            require(proof is not None,'local vote without proposal')
            check_vote(m,rd,proof)
            require(t+EPS>=cutoff and t<=deadline+EPS,'local vote outside evidence window')
            local_votes[m.sender]=(t,m)
        require(len(local_votes)<=1,'duplicate local signature vote')
        vote_transmissions={}
        if proof:
            for t,fid,m in by_tx[(r,4)]:
                require(m.sender!=leader,'collector vote sent over radio instead of local')
                check_vote(m,rd,proof)
                require(m.sender not in vote_transmissions,'same committee member signed twice')
                valid_prop=[x for x,_,p in by_receiver[(r,m.sender,3)]
                            if p.raw==prlist[0][2].raw and x<=t+EPS]
                require(valid_prop and m.sender in configs and configs[m.sender]<=t+EPS,
                        'committee voted before receiving/verifying full proposal and config')
                vote_transmissions[m.sender]=(t,m)
        report_tx=sorted(by_tx[(r,5)])
        require(len(report_tx)<=1,'conflicting or duplicated reports')
        report_info=None
        if report_tx:
            report_time,report_id,report=report_tx[0]
            require(proof is not None and cutoff<=report_time<=deadline+EPS,
                    'report without frozen evidence or after deadline')
            ev,certificate=validate_report(report,rd,expected)
            require(ev['digest']==proof['digest'] and ev['evidence']==proof['evidence'],
                    'report altered frozen evidence after committee authorization')
            for signer,vote in certificate.items():
                if signer==leader:
                    require(signer in local_votes and local_votes[signer][0]<=report_time+EPS and
                            local_votes[signer][1].raw==vote.raw,'QC included nonexistent local vote')
                else:
                    require(any(t<=report_time+EPS and m.raw==vote.raw for t,_,m in
                                by_receiver[(r,leader,4)]),
                            'QC includes a vote never actually received at collector')
            report_info=(report,ev,report_time)
        for t,fid,m in by_tx[(r,6)]:
            require(report_info is not None,'ACK sent without on-wire report')
            require(m.kind==6 and m.sender==21 and m.recipient==leader
                    and m.epoch==int(rd['epoch']), 'ACK signer/epoch invalid')
            require(unpack(m.body)==[rd['config_sha256'].encode(),report_info[1]['digest'].encode()],
                    'ACK not bound to report/evidence certificate')
            require(any(v<=t+EPS and pkt.raw==report_info[0].raw for v,_,pkt
                        in by_receiver[(r,21,5)]), 'RSU sent ACK before receiving and verifying actual report')
        ack_arrivals=[(t,fid,m) for t,fid,m in by_receiver[(r,leader,6)]
                      if t<=deadline+EPS and report_info is not None and
                      m.sender==21 and unpack(m.body)==[
                          rd['config_sha256'].encode(),report_info[1]['digest'].encode()]]
        ok=bool(ack_arrivals)
        if ok:success+=1
        detail=dict(round=r,start_s=t0,deadline_s=deadline,collection_end_s=cutoff,
            received_timely_valid_states=len(live),coverage_required=13,committee_size=len(committee),quorum=int(rd['quorum']),
            proposal_transmitted=proof is not None,online_certificate_transmitted=report_info is not None,
            valid_quorum_signers=(len(validate_report(report_info[0],rd,expected)[1]) if report_info else 0),
            ack_verified_before_deadline=ok,
            latency_ms=round((min(a[0] for a in ack_arrivals)-t0)*1000,3) if ok else None)
        details.append(detail)
    require(native.get('ack_verified_rounds_native')==success and
            native.get('per_round_acked')==[d['ack_verified_before_deadline'] for d in details],
            'C++ reported successes inconsistent with independent signature/receipt audit')
    result=dict(verdict=('NATIVE_STAGE96_CERTIFIED_AUDITED' if require_native else 'FIXTURE_CHECK_ONLY'),
        successful_rounds=success,total_rounds=4,round_details=details,
        scheme=inputs.name,transport=native['stage96_transport'],security_class='QUORUM_CERTIFIED',committee_size=bundle['meta']['committee_size'],quorum=bundle['meta']['quorum'],
        validated_online_signature_transmissions=len(tx)+len(local),
        signed_deliveries=len(rx),**frag,
        pcaps=pcaps,
        restrictions=('single-process honest nodes; test-only deterministic Ed25519 keys; '
                      'no dynamic Byzantine reconfiguration proof; host crypto executed '
                      'with configured modeled simulated delays'),
        provenance=('local hashes/logs, not cryptographic remote attestation' if require_native
                    else 'NO_NATIVE_CLAIM: fixture mode'))
    if save:
        (root/'strict_summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    return result
