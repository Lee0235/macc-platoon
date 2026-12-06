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
import shlex
import shutil
import subprocess
import sys
from datetime import datetime,timezone
from importlib.resources import files
from pathlib import Path
from macc_platoon.stage93.cli import command,doctor
from macc_platoon.stage94.pcap_arp import parse_arp_frames,summarize_arp
from .plan import SCHEMES,CERTIFIED,prepare,validate_arm,file_hash
from .verify import audit as certified_audit
from .service import audit_service


def dump(path:Path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2,sort_keys=True,ensure_ascii=False)+'\n',encoding='utf8')


def source_pair()->tuple[Path,Path]:
    base=Path(str(files('macc_platoon.stage95')))
    return base/'native_cpp.cc',base/'online_core95.hpp'


def build(ns3:Path,native:Path,*,replace:bool)->dict:
    status=doctor(ns3)
    if not status['launcher'] or not status['scratch'] or not status['confirmed_release_338']:
        raise RuntimeError('Stage95 requires genuine ns-3.38 source tree / launcher')
    if not status['openssl_development_headers']:
        raise RuntimeError('install libssl-dev for online Ed25519 C++ cryptography')
    src,hdr=source_pair()
    dests=(ns3/'scratch'/'macc-stage95.cc',ns3/'scratch'/'online_core95.hpp')
    for old,new in zip((src,hdr),dests):
        if new.is_file() and file_hash(new)!=file_hash(old):
            if not replace:raise RuntimeError(f'scratch source conflict at {new}; opt in with --replace')
            backup=new.with_name(new.name+'.before-stage95-'+file_hash(new)[:12])
            if not backup.exists():shutil.copy2(new,backup)
        shutil.copy2(old,new)
    cfg=command([str(ns3/'ns3'),'configure'],ns3,native/'configure.log')
    # Build by scratch program name, not CMake target name: ns-3.38 names the
    # target 'macc-stage95' and rejects 'scratch_macc-stage95' with "Target to
    # build does not exist"; ns-3.47 renamed it the other way round. Fourth
    # occurrence of this exact line (stage92/93/94 all needed the same fix).
    bld=command([str(ns3/'ns3'),'build','macc-stage95'],ns3,native/'build.log')
    bins=sorted((p for p in (ns3/'build'/'scratch').rglob('*macc-stage95*')
                 if p.is_file() and os.access(p,os.X_OK) and not p.name.endswith('.so')),
                 key=lambda p:p.stat().st_mtime_ns,reverse=True)
    if not bins:raise RuntimeError('Stage95 scratch executable missing after build')
    return dict(version=status['ns3_version'],ns3_launcher_sha256=file_hash(ns3/'ns3'),
                executable_sha256=file_hash(bins[0]),configure_command=cfg['argv'],
                build_command=bld['argv'])


def run(ns3:Path,inputs:Path,mobility:Path,out:Path,*,scheme:str='adaptive4',
        init_mode:str='preflight',schedule:str='spread',radio_seed:int=1,rng_run:int=1,
        power:float=27.,exponent:float=2.,sign_us:int=50,verify_us:int=90,
        attack:str='none',replace:bool=False)->dict:
    if scheme not in SCHEMES:raise ValueError('unknown scheme')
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
        src,hdr=source_pair()
        shutil.copy2(src,native/'native_source.cc');shutil.copy2(hdr,native/'online_core95.hpp')
        info=grounded['meta'];preflight_plan=json.loads((common/'stage94_plan.json').read_text())
        token=secrets.token_hex(16)
        flags=dict(rounds=arm/'rounds.csv',states=arm/'states.csv',keys=arm/'test_only_keys.csv',
             mobility=mobility,out=native,rsuX=info['rsu_x_cm']/100,rsuY=info['rsu_y_cm']/100,
             seed=radio_seed,run=rng_run,txPowerDbm=power,pathLossExponent=exponent,
             chunkBytes=900,chunkGapMs=2.0,signCostUs=sign_us,verifyCostUs=verify_us,
             schedule=native/'schedule_used.csv',initMode=init_mode,schedulePolicy=schedule,
             preflightLeadMs=preflight_plan['preflight_lead_ms'],pcap='true',runToken=token,
             studyScheme=scheme,attack=attack)
        args='scratch/macc-stage95 '+' '.join('--'+k+'='+shlex.quote(str(v)) for k,v in flags.items())
        argv=[str(ns3/'ns3'),'run',args,'--no-build']
        result=subprocess.run(argv,cwd=ns3,capture_output=True,text=True,timeout=1200,errors='replace')
        (native/'ns3_stdout.txt').write_text(result.stdout,encoding='utf8')
        (native/'ns3_stderr.txt').write_text(result.stderr,encoding='utf8')
        if result.returncode:raise RuntimeError(f'native ns-3 process failed: {result.returncode}')
        artifacts={p.relative_to(native).as_posix():file_hash(p)
                   for p in sorted(native.rglob('*')) if p.is_file()}
        record=dict(schema='macc_stage95_native_run_v1',
            created_utc=datetime.now(timezone.utc).isoformat(),run_token=token,
            host=platform.platform(),python=sys.version,ns3_version=build_info['version'],
            radio_seed=radio_seed,rng_run=rng_run,configure_returncode=0,build_returncode=0,
            run_returncode=result.returncode,
            ns3_launcher_sha256=build_info['ns3_launcher_sha256'],
            executable_sha256=build_info['executable_sha256'],
            native_source_sha256=file_hash(src),core_header_sha256=file_hash(hdr),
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
            artifacts=artifacts)
        dump(native/'run_record.json',record)
        if scheme in CERTIFIED:
            audited=certified_audit(arm,mobility,native,require_native=True)
            completed=audited['successful_rounds']
        else:
            audited=audit_service(inputs,scheme,mobility,native)
            completed=audited['completed_service_rounds']
        run_native=json.loads((native/'native_run.json').read_text())
        # Same socket payload accounting layer, not over-the-air frame bytes.
        app_bytes=int(run_native['app_fragment_tx_bytes'])
        preflight_bytes=int(run_native['stage94_probe_udp_tx_bytes'])
        # Measured separately from packet capture; never double count these
        # link-layer ARP bytes as UDP application payload.
        arp=summarize_arp(parse_arp_frames(native))
        output=dict(status='NATIVE_INDEPENDENTLY_AUDITED',scheme=scheme,rng_run=rng_run,
            security_class=info['security_class'],online_quorum_certified=scheme in CERTIFIED,
            completed_rounds=completed,total_rounds=4,
            application_protocol_fragment_bytes=app_bytes,preflight_udp_bytes=preflight_bytes,
            socket_submission_bytes=app_bytes+preflight_bytes,
            arp_local_capture_bytes=arp['local_arp_captured_bytes'],
            arp_retry_requests=arp['retry_request_count'],
            latency_ms=[x['latency_ms'] for x in audited['round_details'] if x.get('latency_ms') is not None]
                      if scheme in CERTIFIED else [],
            accepted_false_leader_signed_aggregate_rounds=(
                audited.get('accepted_false_leader_signed_aggregate_rounds') if scheme=='aggregation' else None),
            caveat=('service goals are NOT QC-certified' if scheme not in CERTIFIED
                else 'authenticated quorum report verified by RSU and ACKed before deadline'),
            native_dir=str(native))
        dump(out/'study_result.json',output)
        return output
    except (Exception,KeyboardInterrupt) as err:
        dump(native/'failure.json',dict(native_result_claimed=False,error=str(err)))
        raise


def summarize(rows:list[dict],*,out:Path|None=None)->dict:
    # Require complete paired blocks before inferring any policy effect.
    by_rng={}
    for row in rows:
        if row.get('status')!='NATIVE_INDEPENDENTLY_AUDITED':continue
        key=(int(row['rng_run']),row['scheme'])
        if key in by_rng:raise ValueError('duplicate RNG x scheme observation')
        by_rng[key]=row
    rngs=sorted({r for r,_ in by_rng})
    contrasts=[]
    labels=[('selection_at_4','adaptive4','fixed4'),
            ('selection_at_7','adaptive7','fixed7'),
            ('size_at_fixed','fixed7','fixed4'),
            ('size_at_adaptive','adaptive7','adaptive4')]
    for rng in rngs:
        for title,treatment,control in labels:
            a=by_rng.get((rng,treatment));b=by_rng.get((rng,control))
            if a is None or b is None:continue
            contrasts.append(dict(rng_run=rng,contrast=title,
                treatment=treatment,control=control,
                delta_success_rounds=a['completed_rounds']-b['completed_rounds'],
                delta_socket_submission_bytes=a['socket_submission_bytes']-b['socket_submission_bytes'],
                delta_protocol_bytes=a['application_protocol_fragment_bytes']-b['application_protocol_fragment_bytes']))
    for rng in rngs:
        arms=[by_rng.get((rng,s)) for s in ('adaptive7','fixed7','adaptive4','fixed4')]
        if all(arms):
            a7,f7,a4,f4=arms
            contrasts.append(dict(rng_run=rng,contrast='selection_x_size_interaction',
                treatment='(adaptive7-fixed7)',control='(adaptive4-fixed4)',
                delta_success_rounds=(a7['completed_rounds']-f7['completed_rounds'])-
                                     (a4['completed_rounds']-f4['completed_rounds']),
                delta_socket_submission_bytes=(a7['socket_submission_bytes']-f7['socket_submission_bytes'])-
                                               (a4['socket_submission_bytes']-f4['socket_submission_bytes']),
                delta_protocol_bytes=(a7['application_protocol_fragment_bytes']-f7['application_protocol_fragment_bytes'])-
                                     (a4['application_protocol_fragment_bytes']-f4['application_protocol_fragment_bytes'])))
    class_map={r['scheme']:r['security_class'] for r in rows if r.get('status')=='NATIVE_INDEPENDENTLY_AUDITED'}
    report=dict(schema='macc_stage95_summary_v1',data_source='NATIVE_AUDITED_ONLY',
        native_run_count=len(by_rng),distinct_rng_runs=len(rngs),security_classes=class_map,
        contrasts=contrasts,notes=[
          'Only compare Fixed vs Adaptive within the same committee size for selection effects.',
          'A 7-member f=1 configuration uses quorum 5; its cost difference includes quorum and size.',
          'Direct/Aggregation results are non-equivalent service references, never certified security claims.',
          'Costs combine application fragment socket submissions and preflight UDP probes only, not 802.11 MAC/PHY overhead.',
          'All failed rounds remain included in communication cost; no success-only byte filtering.',
          'Paired RNG identifiers do not guarantee identical radio random sequences with topology-dependent event consumption.',
          'Confidence intervals require multiple independent RNG and mobility seeds.'])
    if out is not None:
        out=Path(out);out.mkdir(parents=True,exist_ok=True)
        dump(out/'stage95_summary.json',report)
        headers=['rng_run','contrast','treatment','control','delta_success_rounds',
                 'delta_socket_submission_bytes','delta_protocol_bytes']
        with (out/'paired_contrasts.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=headers,lineterminator='\n');w.writeheader();w.writerows(contrasts)
    return report


def matrix(ns3:Path,inputs:Path,mobility:Path,out:Path,*,rng_runs:list[int],
           schemes:tuple[str,...]=SCHEMES,init_mode:str='preflight',schedule:str='spread',
           radio_seed:int=1,replace:bool=False)->dict:
    out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):raise ValueError('output directory must be empty')
    out.mkdir(parents=True,exist_ok=True)
    rows=[]
    for rng in rng_runs:
        for scheme in schemes:
            label=f'{scheme}_rng{rng}';r=dict(rng_run=rng,scheme=scheme)
            try:
                result=run(ns3,inputs,mobility,out/label,scheme=scheme,
                    init_mode=init_mode,schedule=schedule,radio_seed=radio_seed,rng_run=rng,replace=replace)
                r.update(result)
            except Exception as err:
                r.update(status='FAILED',error=str(err),native_result_claimed=False)
            rows.append(r)
            dump(out/'matrix_progress.json',rows)
    summary=summarize(rows,out=out)
    all_keys=['rng_run','scheme','status','security_class','completed_rounds',
              'application_protocol_fragment_bytes','preflight_udp_bytes',
              'socket_submission_bytes','arp_local_capture_bytes','arp_retry_requests',
              'native_dir','error']
    with (out/'stage95_matrix.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=all_keys,extrasaction='ignore',lineterminator='\n')
        w.writeheader();w.writerows(rows)
    return dict(requested=len(rng_runs)*len(schemes),completed=len(rows),
        native_audited=summary['native_run_count'],failed=sum(r['status']=='FAILED' for r in rows),
        matrix_file=str(out/'stage95_matrix.csv'))


def main(argv=None)->int:
    parser=argparse.ArgumentParser(description='MACC Stage95 f=1 matched native baselines')
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('prepare');p.add_argument('--mobility',type=Path,required=True)
    p.add_argument('--out-dir',type=Path,required=True);p.add_argument('--seed',type=int,default=1)
    p=sub.add_parser('doctor');p.add_argument('--ns3-dir',type=Path,required=True)
    p=sub.add_parser('audit');p.add_argument('--input-dir',type=Path,required=True)
    p.add_argument('--scheme',choices=SCHEMES,required=True)
    p.add_argument('--mobility',type=Path,required=True);p.add_argument('--native-dir',type=Path,required=True)
    for cmd in ('run','matrix'):
        p=sub.add_parser(cmd);p.add_argument('--ns3-dir',type=Path,required=True)
        p.add_argument('--input-dir',type=Path,required=True);p.add_argument('--mobility',type=Path,required=True)
        p.add_argument('--out-dir',type=Path,required=True)
        p.add_argument('--init-mode',choices=['cold','preflight'],default='preflight')
        p.add_argument('--schedule',choices=['burst','spread'],default='spread')
        p.add_argument('--radio-seed',type=int,default=1);p.add_argument('--replace',action='store_true')
        if cmd=='run':
            p.add_argument('--scheme',choices=SCHEMES,default='adaptive4')
            p.add_argument('--rng-run',type=int,default=1)
            p.add_argument('--attack',choices=['none','signed_false_aggregate'],default='none')
        else:
            p.add_argument('--rng-runs',type=int,nargs='+',default=[1,2,3,4,5])
            p.add_argument('--schemes',choices=SCHEMES,nargs='+',default=list(SCHEMES))
    args=parser.parse_args(argv)
    try:
        if args.command=='prepare':
            outcome=prepare(args.mobility,args.out_dir,seed=args.seed)
        elif args.command=='doctor':outcome=doctor(args.ns3_dir)
        elif args.command=='audit':
            source=Path(args.input_dir).resolve()
            if args.scheme in CERTIFIED:
                outcome=certified_audit(source/'arms'/args.scheme,args.mobility,args.native_dir,require_native=True)
            else:
                outcome=audit_service(source,args.scheme,args.mobility,args.native_dir)
        elif args.command=='run':
            outcome=run(args.ns3_dir,args.input_dir,args.mobility,args.out_dir,
                scheme=args.scheme,init_mode=args.init_mode,schedule=args.schedule,
                radio_seed=args.radio_seed,rng_run=args.rng_run,attack=args.attack,replace=args.replace)
        else:
            outcome=matrix(args.ns3_dir,args.input_dir,args.mobility,args.out_dir,
               rng_runs=args.rng_runs,schemes=tuple(args.schemes),
               init_mode=args.init_mode,schedule=args.schedule,radio_seed=args.radio_seed,replace=args.replace)
        print(json.dumps(outcome,indent=2,ensure_ascii=False))
        if args.command=='matrix' and outcome['failed']:return 1
        return 0
    except Exception as err:
        print('Stage95 ERROR:',err,file=sys.stderr);return 1
