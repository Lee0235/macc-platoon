"""Stage95 fairness-controlled native 802.11p comparison.

Builds/runs real ns-3.38 and independently audits all successful and failed
rounds; missing ns-3 yields a failure record, never synthetic performance.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import math
import os
import platform
import random
import secrets
import shutil
import subprocess
import sys
from datetime import datetime,timezone
from importlib.resources import files
from pathlib import Path
from macc_platoon.stage93.cli import command,doctor
from macc_platoon.stage94.pcap_arp import parse_arp_frames,summarize_arp
from macc_platoon.stage95.plan import SCHEMES,CERTIFIED,prepare,validate_arm,file_hash
from .verify import audit as certified_audit
from macc_platoon.stage95.service import audit_service


def dump(path:Path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2,sort_keys=True,ensure_ascii=False)+'\n',encoding='utf8')


TRANSPORTS=('raw_unicast','compressed_broadcast','nack_selective','nack_fallback')

def sources()->tuple[Path,Path,Path]:
    base=Path(str(files('macc_platoon.stage96')))
    return base/'native_cpp.cc',base/'online_core96.hpp',base/'transport96.hpp'


def build(ns3:Path,native:Path,*,replace:bool)->dict:
    status=doctor(ns3)
    if not status['launcher'] or not status['scratch'] or not status['confirmed_release_338']:
        raise RuntimeError('Stage96 requires genuine ns-3.38 source tree / launcher')
    if not status['openssl_development_headers']:
        raise RuntimeError('install libssl-dev for online Ed25519 C++ cryptography')
    if not Path('/usr/include/zlib.h').is_file():
        raise RuntimeError('Stage96 requires zlib1g-dev and libz.so.1 for lossless transport')
    src,hdr,transport=sources()
    dests=(ns3/'scratch'/'macc-stage96.cc',ns3/'scratch'/'online_core96.hpp',ns3/'scratch'/'transport96.hpp')
    for old,new in zip((src,hdr,transport),dests):
        if new.is_file() and file_hash(new)!=file_hash(old):
            if not replace:raise RuntimeError(f'scratch source conflict at {new}; opt in with --replace')
            backup=new.with_name(new.name+'.before-stage96-'+file_hash(new)[:12])
            if not backup.exists():shutil.copy2(new,backup)
        shutil.copy2(old,new)
    cfg=command([str(ns3/'ns3'),'configure'],ns3,native/'configure.log')
    # Build by scratch program name, not CMake target name: ns-3.38 names the
    # target 'macc-stage96' and rejects 'scratch_macc-stage96' with "Target to
    # build does not exist"; ns-3.47 renamed it the other way round. Fifth
    # occurrence of this exact line (stage9/93/94/95 all needed the same fix);
    # the 9.6.1 hotfix lists it as its rule 5.
    bld=command([str(ns3/'ns3'),'build','macc-stage96'],ns3,native/'build.log')
    bins=sorted((p for p in (ns3/'build'/'scratch').rglob('*macc-stage96*')
                 if p.is_file() and os.access(p,os.X_OK) and not p.name.endswith('.so')),
                 key=lambda p:p.stat().st_mtime_ns,reverse=True)
    if not bins:raise RuntimeError('Stage96 scratch executable missing after build')
    return dict(version=status['ns3_version'],ns3_launcher_sha256=file_hash(ns3/'ns3'),
                executable_sha256=file_hash(bins[0]),configure_command=cfg['argv'],
                build_command=bld['argv'])


def run(ns3:Path,inputs:Path,mobility:Path,out:Path,*,scheme:str='adaptive4',
        transport:str='nack_selective',compress_us:int=100,decompress_us:int=30,
        init_mode:str='preflight',schedule:str='spread',radio_seed:int=1,rng_run:int=1,
        power:float=27.,exponent:float=2.,sign_us:int=50,verify_us:int=90,
        attack:str='none',replace:bool=False)->dict:
    if scheme not in CERTIFIED:raise ValueError('Stage96 only compares same-security QC-certified arms')
    if transport not in TRANSPORTS:raise ValueError('unknown evidence transport')
    if not (0<=compress_us<=10000 and 0<=decompress_us<=10000):
        raise ValueError('invalid compression CPU accounting assumptions')
    if init_mode not in ('cold','preflight') or schedule not in ('burst','spread'):
        raise ValueError('unsupported environment control')
    if attack!='none' and not (scheme=='aggregation' and attack=='signed_false_aggregate'):
        raise ValueError('attack injection only applies to Aggregation service reference')
    if not (radio_seed>=1 and rng_run>=1 and 1.5<=exponent<=5 and
            0<=sign_us<=10000 and 0<=verify_us<=10000 and math.isfinite(power)):
        raise ValueError('invalid propagation/RNG/CPU assumptions')
    ns3=Path(ns3).resolve();inputs=Path(inputs).resolve();mobility=Path(mobility).resolve()
    out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):raise RuntimeError('output must be an empty directory')
    native=out/'native';native.mkdir(parents=True,exist_ok=True)
    try:
        grounded=validate_arm(inputs,scheme,mobility);arm=grounded['arm_dir'];common=grounded['common']
        build_info=build(ns3,native,replace=replace)
        chosen=common/f'schedule_{schedule}.csv'
        shutil.copy2(chosen,native/'schedule_used.csv')
        src,hdr,transport_header=sources()
        shutil.copy2(src,native/'native_source.cc')
        shutil.copy2(hdr,native/'online_core96.hpp')
        shutil.copy2(transport_header,native/'transport96.hpp')
        info=grounded['meta'];preflight_plan=json.loads((common/'stage94_plan.json').read_text())
        token=secrets.token_hex(16)
        flags=dict(rounds=arm/'rounds.csv',states=arm/'states.csv',keys=arm/'test_only_keys.csv',
             mobility=mobility,out=native,rsuX=info['rsu_x_cm']/100,rsuY=info['rsu_y_cm']/100,
             seed=radio_seed,run=rng_run,txPowerDbm=power,pathLossExponent=exponent,
             chunkBytes=900,chunkGapMs=2.0,signCostUs=sign_us,verifyCostUs=verify_us,
             schedule=native/'schedule_used.csv',initMode=init_mode,schedulePolicy=schedule,
             preflightLeadMs=preflight_plan['preflight_lead_ms'],pcap='true',runToken=token,
             studyScheme=scheme,attack=attack,evidenceTransport=transport,
             compressCostUs=compress_us,decompressCostUs=decompress_us)
        # Hand the flags to ns-3 as separate argv items after '--'. The obvious
        # form -- one pre-joined string with shlex.quote -- silently breaks on
        # any path containing a space or a non-ASCII character: `ns3 run` does
        # not shell-split that string, so the quotes shlex.quote inserted arrive
        # at the program verbatim and every open() fails. Stage 9.6 was the
        # first stage to hit it because the repository lives under a Chinese
        # directory name; see PATCH_DEVIATIONS_STAGE96.md.
        argv=[str(ns3/'ns3'),'run','scratch/macc-stage96','--no-build','--',
              *(f'--{k}={v}' for k,v in flags.items())]
        result=subprocess.run(argv,cwd=ns3,capture_output=True,text=True,timeout=1200,errors='replace')
        (native/'ns3_stdout.txt').write_text(result.stdout,encoding='utf8')
        (native/'ns3_stderr.txt').write_text(result.stderr,encoding='utf8')
        if result.returncode:raise RuntimeError(f'native ns-3 process failed: {result.returncode}')
        artifacts={p.relative_to(native).as_posix():file_hash(p)
                   for p in sorted(native.rglob('*')) if p.is_file()}
        record=dict(schema='macc_stage96_native_run_v1',
            created_utc=datetime.now(timezone.utc).isoformat(),run_token=token,
            host=platform.platform(),python=sys.version,ns3_version=build_info['version'],
            radio_seed=radio_seed,rng_run=rng_run,configure_returncode=0,build_returncode=0,
            run_returncode=result.returncode,
            ns3_launcher_sha256=build_info['ns3_launcher_sha256'],
            executable_sha256=build_info['executable_sha256'],
            native_source_sha256=file_hash(src),core_header_sha256=file_hash(hdr),
            transport_header_sha256=file_hash(transport_header),
            mobility_sha256=file_hash(mobility),rounds_sha256=file_hash(arm/'rounds.csv'),
            states_sha256=file_hash(arm/'states.csv'),public_keys_sha256=file_hash(arm/'public_keys.csv'),
            configure_command=build_info['configure_command'],build_command=build_info['build_command'],
            run_command=argv,
            radio_config=dict(tx_power_dbm=power,path_loss_exponent=exponent,
                 sign_cost_us_assumed=sign_us,verify_cost_us_assumed=verify_us),
            stage95=dict(scheme=scheme,security_class=info['security_class'],
                 plan_sha256=file_hash(inputs/'stage95_plan.json'),
                 profile_sha256=file_hash(arm/'experiment.json'),
                 schedule_sha256=file_hash(chosen),init_mode=init_mode,schedule=schedule,
                 attack=attack,quorum=info['quorum'],committee_size=info['committee_size']),
            stage96=dict(transport=transport,
                codec='RAW' if transport=='raw_unicast' else 'ZLIB_LEVEL6',
                compress_cost_us_assumed=compress_us,
                decompress_cost_us_assumed=decompress_us,
                retry_limit=2,fallback_on=(transport=='nack_fallback')),
            artifacts=artifacts)
        dump(native/'run_record.json',record)
        audited=certified_audit(arm,mobility,native,require_native=True)
        completed=audited['successful_rounds']
        run_native=json.loads((native/'native_run.json').read_text())
        # Same socket payload accounting layer, not over-the-air frame bytes.
        app_bytes=int(run_native['app_fragment_tx_bytes'])
        preflight_bytes=int(run_native['stage94_probe_udp_tx_bytes'])
        # Measured separately from packet capture; never double count these
        # link-layer ARP bytes as UDP application payload.
        arp=summarize_arp(parse_arp_frames(native))
        output=dict(status='NATIVE_INDEPENDENTLY_AUDITED',scheme=scheme,rng_run=rng_run,
            security_class=info['security_class'],online_quorum_certified=True,
            transport=transport,completed_rounds=completed,total_rounds=4,
            evidence_fragment_tx=audited['evidence_fragment_tx'],
            evidence_fragment_rx=audited['evidence_fragment_rx'],
            nack_signed_sent=audited['signed_nack_sent'],
            nack_signed_delivered=audited['signed_nack_delivered'],
            selective_retx_fragments=int(run_native['stage96_selective_retx_fragments']),
            fallback_retx_fragments=int(run_native['stage96_fallback_retx_fragments']),
            original_evidence_bytes=int(run_native['stage96_evidence_original_bytes']),
            encoded_evidence_bytes=int(run_native['stage96_evidence_encoded_bytes']),
            evidence_air_socket_bytes=int(run_native['stage96_evidence_air_tx_bytes']),
            application_protocol_fragment_bytes=app_bytes,preflight_udp_bytes=preflight_bytes,
            socket_submission_bytes=app_bytes+preflight_bytes,
            arp_local_capture_bytes=arp['local_arp_captured_bytes'],
            arp_retry_requests=arp['retry_request_count'],
            latency_ms=[x['latency_ms'] for x in audited['round_details'] if x.get('latency_ms') is not None]
                      if scheme in CERTIFIED else [],
            caveat=('QC-certified reports and ACK at 420ms; native 802.11p UDP payload bytes; '
                    'test-only identities and modeled CPU cost'),
            native_dir=str(native))
        dump(out/'study_result.json',output)
        return output
    except (Exception,KeyboardInterrupt) as err:
        dump(native/'failure.json',dict(native_result_claimed=False,error=str(err)))
        raise


def summarize(rows:list[dict],*,out:Path|None=None)->dict:
    """Paired contrasts only when BOTH actual native radio runs were audited."""
    used={}; contrasts=[]
    for row in rows:
        if row.get('status')!='NATIVE_INDEPENDENTLY_AUDITED':continue
        key=(row['scheme'],int(row['rng_run']),row['transport'])
        if key in used:raise ValueError('duplicate transport-mode x RNG observation')
        used[key]=row
    for (scheme,rng,transport),row in sorted(used.items()):
        if transport=='raw_unicast':continue
        control=used.get((scheme,rng,'raw_unicast'))
        if control is None:continue
        contrasts.append(dict(scheme=scheme,rng_run=rng,
            treatment=transport,control='raw_unicast',
            delta_certified_success_rounds=row['completed_rounds']-control['completed_rounds'],
            delta_socket_submission_bytes=row['socket_submission_bytes']-control['socket_submission_bytes'],
            delta_evidence_air_bytes=row['evidence_air_socket_bytes']-control['evidence_air_socket_bytes']))
    result=dict(schema='macc_stage96_transport_summary_v1',
        data_source='NATIVE_INDEPENDENTLY_AUDITED_ONLY',native_run_count=len(used),
        native_contrasts=contrasts,notes=[
        'Only match exact signed scheme, RNG, SUMO, deadline, committee, initialization and sending schedule.',
        'Reports count QC and signed RSU ACK, not mere evidence fragment eventual delivery.',
        'Stage96 has no original-signer signed evidence omitted for voters; all recovered bytes reproduce original proposal.',
        'Total socket bytes include all unsuccessful attempts/NACK/recovery and preflight; no MAC/PHY bytes claim.',
        'No native measurement is shipped; run genuine ns-3.38 locally.',
        'Compression CPU costs are configured simulated microsecond delays, not onboard hardware measurements.',
        'Independent SUMO traces and >=30 wireless RNG trials required for statistical claims.'])
    if out:
        out=Path(out);out.mkdir(parents=True,exist_ok=True)
        dump(out/'stage96_summary.json',result)
        with (out/'stage96_paired_contrasts.csv').open('w',newline='') as f:
            headers=['scheme','rng_run','treatment','control','delta_certified_success_rounds',
                     'delta_socket_submission_bytes','delta_evidence_air_bytes']
            w=csv.DictWriter(f,fieldnames=headers,lineterminator='\n');w.writeheader();w.writerows(contrasts)
    return result


def matrix(ns3:Path,inputs:Path,mobility:Path,out:Path,*,rng_runs:list[int],
           schemes:tuple[str,...]=('fixed4','adaptive4'),transports:tuple[str,...]=TRANSPORTS,
           init_mode:str='preflight',schedule:str='spread',radio_seed:int=1,
           power:float=27.,exponent:float=2.,compress_us:int=100,decompress_us:int=30,
           replace:bool=False)->dict:
    if any(s not in CERTIFIED for s in schemes):raise ValueError('non-certified scheme unsupported')
    if any(t not in TRANSPORTS for t in transports):raise ValueError('unsupported transport')
    out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):raise ValueError('output directory must be empty')
    out.mkdir(parents=True,exist_ok=True)
    rows=[]
    for rng in rng_runs:
        for scheme in schemes:
            for transport in transports:
                row=dict(rng_run=rng,scheme=scheme,transport=transport)
                try:
                    outcome=run(ns3,inputs,mobility,out/f'{scheme}_{transport}_rng{rng}',
                        scheme=scheme,transport=transport,init_mode=init_mode,schedule=schedule,
                        radio_seed=radio_seed,rng_run=rng,replace=replace,
                        power=power,exponent=exponent,compress_us=compress_us,
                        decompress_us=decompress_us)
                    row.update(outcome)
                except Exception as exc:row.update(status='FAILED',error=str(exc),native_result_claimed=False)
                rows.append(row);dump(out/'matrix_progress.json',rows)
    report=summarize(rows,out=out)
    columns=['rng_run','scheme','transport','status','completed_rounds',
        'socket_submission_bytes','application_protocol_fragment_bytes','preflight_udp_bytes',
        'evidence_air_socket_bytes','original_evidence_bytes','encoded_evidence_bytes',
        'nack_signed_sent','nack_signed_delivered','selective_retx_fragments',
        'fallback_retx_fragments','native_dir','error']
    with (out/'stage96_matrix.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=columns,extrasaction='ignore',lineterminator='\n')
        w.writeheader();w.writerows(rows)
    return dict(requested=len(rng_runs)*len(schemes)*len(transports),
        native_audited=report['native_run_count'],failed=sum(r['status']=='FAILED' for r in rows),
        output=str(out/'stage96_matrix.csv'))


def main(argv=None)->int:
    parser=argparse.ArgumentParser(description='MACC Stage96 native online recovered evidence / QC')
    sub=parser.add_subparsers(dest='command',required=True)
    q=sub.add_parser('prepare');q.add_argument('--mobility',type=Path,required=True)
    q.add_argument('--out-dir',type=Path,required=True);q.add_argument('--seed',type=int,default=1)
    q=sub.add_parser('doctor');q.add_argument('--ns3-dir',type=Path,required=True)
    q=sub.add_parser('audit');q.add_argument('--input-dir',type=Path,required=True)
    q.add_argument('--scheme',choices=CERTIFIED,required=True)
    q.add_argument('--mobility',type=Path,required=True);q.add_argument('--native-dir',type=Path,required=True)
    for kind in ('run','matrix'):
        q=sub.add_parser(kind);q.add_argument('--ns3-dir',type=Path,required=True)
        q.add_argument('--input-dir',type=Path,required=True);q.add_argument('--mobility',type=Path,required=True)
        q.add_argument('--out-dir',type=Path,required=True)
        q.add_argument('--init-mode',choices=('cold','preflight'),default='preflight')
        q.add_argument('--schedule',choices=('burst','spread'),default='spread')
        q.add_argument('--radio-seed',type=int,default=1)
        q.add_argument('--tx-power-dbm',type=float,default=27.)
        q.add_argument('--path-loss-exponent',type=float,default=2.)
        q.add_argument('--replace',action='store_true')
        q.add_argument('--compress-us',type=int,default=100)
        q.add_argument('--decompress-us',type=int,default=30)
        if kind=='run':
            q.add_argument('--scheme',choices=CERTIFIED,default='adaptive4')
            q.add_argument('--transport',choices=TRANSPORTS,default='nack_selective')
            q.add_argument('--rng-run',type=int,default=1)
        else:
            q.add_argument('--rng-runs',nargs='+',type=int,default=[1,2,3,4,5])
            q.add_argument('--schemes',nargs='+',choices=CERTIFIED,default=['fixed4','adaptive4'])
            q.add_argument('--transports',nargs='+',choices=TRANSPORTS,default=list(TRANSPORTS))
    args=parser.parse_args(argv)
    try:
        if args.command=='prepare':result=prepare(args.mobility,args.out_dir,seed=args.seed)
        elif args.command=='doctor':
            result=doctor(args.ns3_dir)
            result['zlib_dev_header']=Path('/usr/include/zlib.h').is_file()
        elif args.command=='audit':
            root=Path(args.input_dir).resolve()
            result=certified_audit(root/'arms'/args.scheme,args.mobility,args.native_dir,require_native=True)
        elif args.command=='run':result=run(args.ns3_dir,args.input_dir,args.mobility,args.out_dir,
            scheme=args.scheme,transport=args.transport,radio_seed=args.radio_seed,
            rng_run=args.rng_run,init_mode=args.init_mode,schedule=args.schedule,
            compress_us=args.compress_us,decompress_us=args.decompress_us,
            power=args.tx_power_dbm,exponent=args.path_loss_exponent,replace=args.replace)
        else:result=matrix(args.ns3_dir,args.input_dir,args.mobility,args.out_dir,
            schemes=tuple(args.schemes),transports=tuple(args.transports),
            rng_runs=args.rng_runs,radio_seed=args.radio_seed,
            init_mode=args.init_mode,schedule=args.schedule,power=args.tx_power_dbm,
            exponent=args.path_loss_exponent,compress_us=args.compress_us,
            decompress_us=args.decompress_us,replace=args.replace)
        print(json.dumps(result,indent=2,ensure_ascii=False))
        return 1 if args.command=='matrix' and result['failed'] else 0
    except Exception as err:
        print('Stage96 ERROR:',err,file=sys.stderr);return 1
