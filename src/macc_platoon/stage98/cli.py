"""Stage98 P0/P1: research-grade online role adaptation, native ns-3.38 only.

No synthetic radio outcomes are ever generated. Native results count only
when independent cryptographic and fragment/causality audits pass.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import math
import os
import platform
import secrets
import shutil
import subprocess
import sys
from datetime import datetime,timezone
from importlib.resources import files
from pathlib import Path
from macc_platoon.stage93.cli import doctor,command
from .prepare import prepare,validate,checksum
from .verify import audit
from .quality import offline_quality

MODES=('fixed','score','cost')
ABLATION_MODES=('fixed','score','cost_legacy','cost')
CHANNELS=('baseline','nakagami','correlated')
ARP_FANOUTS=('leader','committee')
TRANSPORTS=('raw_unicast','compressed_broadcast','nack_selective','nack_fallback')

def sources():
    d=Path(str(files('macc_platoon.stage98')))
    return tuple(d/x for x in ('native_cpp.cc','online_core98.hpp','transport96.hpp','selector98.hpp','shadow_process98.hpp','ns3_shadow98.hpp'))

def dump(path:Path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data,indent=2,sort_keys=True,ensure_ascii=False)+'\n',encoding='utf8')

def build(ns3:Path,logdir:Path,*,replace=False):
    ns3=Path(ns3).resolve();status=doctor(ns3)
    if not (status['launcher'] and status['scratch'] and status['confirmed_release_338']):
        raise RuntimeError('Requires real ns-3.38 (no fake native results)')
    if not status['openssl_development_headers'] or not Path('/usr/include/zlib.h').is_file():
        raise RuntimeError('Install native packages libssl-dev and zlib1g-dev')
    srcs=sources();dest=tuple(ns3/'scratch'/x for x in
      ('macc-stage98.cc','online_core98.hpp','transport96.hpp','selector98.hpp',
       'shadow_process98.hpp','ns3_shadow98.hpp'))
    if len(srcs)!=len(dest):raise RuntimeError('Stage98 source/header mapping incomplete')
    for source,target in zip(srcs,dest):
        if not source.is_file():raise RuntimeError('Missing Stage98 packaged C++ source '+str(source))
        changed=not target.exists() or checksum(target)!=checksum(source)
        if target.exists() and changed:
            if not replace:raise RuntimeError('ns-3 scratch conflict; pass --replace to opt in: '+str(target))
            backup=target.with_name(target.name+'.before-stage98-'+checksum(target)[:12])
            if not backup.exists():shutil.copy2(target,backup)
        if changed:
            shutil.copy2(source,target)
            # Use fresh modification times to avoid silent stale binaries if
            # archived source timestamps precede an existing ns-3 build.
            os.utime(target,None)
        if checksum(target)!=checksum(source):raise RuntimeError('staged scratch source altered: '+str(target))
    cfg=command([str(ns3/'ns3'),'configure'],ns3,logdir/'configure.log')
    bld=command([str(ns3/'ns3'),'build','macc-stage98'],ns3,logdir/'build.log')
    binaries=sorted((p for p in (ns3/'build'/'scratch').rglob('*macc-stage98*')
                     if p.is_file() and os.access(p,os.X_OK) and not p.name.endswith('.so')),
                    key=lambda p:p.stat().st_mtime_ns,reverse=True)
    if not binaries:raise RuntimeError('genuine ns-3.38 binary missing after build')
    if binaries[0].stat().st_mtime_ns+1000000000 < max(p.stat().st_mtime_ns for p in dest):
        raise RuntimeError('ns-3 compiled binary is older than Stage98 source; stale-build warning')
    return dict(version=status['ns3_version'],binary_sha256=checksum(binaries[0]),
         configure_command=cfg['argv'],build_command=bld['argv'])

def run(ns3:Path,inputs:Path,mobility:Path,out:Path,*,mode:str='cost',
        transport:str='compressed_broadcast',init_mode:str='preflight',
        schedule:str='spread',radio_seed:int=1,rng_run:int=1,
        tx_power_dbm:float=27.0,path_loss_exponent:float=2.0,
        channel_model:str='baseline',nakagami_m:float=1.5,shadow_seed:int=1,
        shadow_sigma_db:float=5.0,shadow_rho:float=0.88,shadow_step_ms:float=200.0,
        sign_us:int=50,verify_us:int=90,replace:bool=False,
        preflight_arp_fanout:str='leader'):
    if mode not in ABLATION_MODES or channel_model not in CHANNELS or shadow_seed<1 or \
       not (0.5<=nakagami_m<=20.0 and 0.0<=shadow_sigma_db<=20.0 and
            0.0<=shadow_rho<=0.999 and 20.0<=shadow_step_ms<=1000.0) or transport not in TRANSPORTS or init_mode not in ('cold','preflight') \
       or preflight_arp_fanout not in ARP_FANOUTS \
       or schedule not in ('burst','spread') or radio_seed<1 or rng_run<1 or \
       not (math.isfinite(tx_power_dbm) and 1.5<=path_loss_exponent<=5 and
            0<=sign_us<=10000 and 0<=verify_us<=10000):
        raise ValueError('invalid Stage98 native experiment parameters')
    ns3=Path(ns3).resolve();inputs=Path(inputs).resolve();mobility=Path(mobility).resolve();out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):raise RuntimeError('output directory must be empty')
    native=out/'native';native.mkdir(parents=True,exist_ok=True)
    try:
        meta=validate(inputs,mobility)
        info=build(ns3,native,replace=replace)
        shutil.copy2(inputs/f'schedule_{schedule}.csv',native/'schedule_used.csv')
        for src in sources():shutil.copy2(src,native/src.name)
        token=secrets.token_hex(16)
        flags=dict(rounds=inputs/'initial_roles.csv',states=inputs/'states.csv',
            keys=inputs/'test_only_keys.csv',mobility=mobility,out=native,
            rsuX=int(meta['rsu_x_cm'])/100,rsuY=int(meta['rsu_y_cm'])/100,
            seed=radio_seed,run=rng_run,txPowerDbm=tx_power_dbm,
            channelModel=channel_model,nakagamiM=nakagami_m,shadowSeed=shadow_seed,
            shadowSigmaDb=shadow_sigma_db,shadowRho=shadow_rho,shadowStepMs=shadow_step_ms,
            pathLossExponent=path_loss_exponent,chunkBytes=900,chunkGapMs=2,
            signCostUs=sign_us,verifyCostUs=verify_us,pcap='true',
            runToken=token,schedule=native/'schedule_used.csv',initMode=init_mode,
            schedulePolicy=schedule,preflightLeadMs=meta['preflight_lead_ms'],
            preflightArpFanout=preflight_arp_fanout,
            studyScheme=mode,attack='none',evidenceTransport=transport,
            compressCostUs=100,decompressCostUs=30,nackMergeMs=6)
        argv=[str(ns3/'ns3'),'run','scratch/macc-stage98','--no-build','--',
              *(f'--{k}={v}' for k,v in flags.items())]
        result=subprocess.run(argv,cwd=ns3,text=True,capture_output=True,
                              errors='replace',timeout=1200)
        (native/'ns3_stdout.txt').write_text(result.stdout,encoding='utf8')
        (native/'ns3_stderr.txt').write_text(result.stderr,encoding='utf8')
        if result.returncode:raise RuntimeError(f'ns-3.38 native execution failed: {result.returncode}')
        attest=dict(schema='macc_stage98_run_v1',host=platform.platform(),
            python=sys.version,created_utc=datetime.now(timezone.utc).isoformat(),
            run_token=token,ns3_version=info['version'],radio_seed=radio_seed,
            rng_run=rng_run,run_returncode=0,binary_sha256=info['binary_sha256'],
            source_sha256={s.name:checksum(s) for s in sources()},
            input_sha256={name:checksum(inputs/name) for name in meta['files_sha256']},
            config=dict(mode=mode,transport=transport,init_mode=init_mode,schedule=schedule,
                        preflight_arp_fanout=preflight_arp_fanout,
                        tx_power_dbm=tx_power_dbm,path_loss_exponent=path_loss_exponent,
                        channel_model=channel_model,nakagami_m=nakagami_m,
                        shadow_seed=shadow_seed,shadow_sigma_db=shadow_sigma_db,
                        shadow_rho=shadow_rho,shadow_step_ms=shadow_step_ms,
                        sign_us_assumed=sign_us,verify_us_assumed=verify_us),
            command=argv,compile=info)
        dump(native/'stage98_run_record.json',attest)
        audited=audit(inputs,mobility,native)
        dump(native/'offline_truth_quality.json',offline_quality(inputs,native))
        raw=json.loads((native/'native_run.json').read_text())
        result_summary=dict(status='NATIVE_STAGE98_INDEPENDENTLY_AUDITED',
            mode=mode,transport=transport,successful_rounds=audited['successful_rounds'],
            total_rounds=4,radio_seed=radio_seed,rng_run=rng_run,
            socket_submission_bytes=raw['app_fragment_tx_bytes']+raw['stage94_probe_udp_tx_bytes'],
            app_fragment_tx_bytes=raw['app_fragment_tx_bytes'],
            preflight_probe_bytes=raw['stage94_probe_udp_tx_bytes'],
            runtime_leader_switches=audited['runtime_switches'],
            preflight_arp_fanout=preflight_arp_fanout,
            preflight_pair_count=raw.get('stage98_preflight_pair_count'),
            channel_model=channel_model,shadow_seed=shadow_seed,
            audited_candidate_probe_transmissions=audited['receiver_audited_probe_tx'],
            p95_success_latency_ms=p95([x['latency_ms'] for x in audited['round_details'] if x['latency_ms'] is not None]),
            cost_per_timely_certified_report=(raw['app_fragment_tx_bytes']+raw['stage94_probe_udp_tx_bytes'])/audited['successful_rounds'] if audited['successful_rounds'] else None,
            nacks_sent=raw['stage96_nack_tx'],
            scope='FIXED_COMMITTEE_ONLY_NO_CROSS_EPOCH_BFT',
            native_dir=str(native))
        dump(out/'study_result.json',result_summary)
        return result_summary
    except BaseException as ex:
        dump(native/'failure.json',dict(native_result_claimed=False,error=str(ex)))
        raise

def p95(values):
    if not values:return None
    v=sorted(values)
    return v[min(len(v)-1,max(0,math.ceil(.95*len(v))-1))]

def matrix(ns3,inputs,mobility,out,*,rng_runs=(1,2,3,4,5),
           modes=MODES,channels=CHANNELS,shadow_seeds=(1,),
           transport='compressed_broadcast',init_mode='preflight',
           preflight_arp_fanout='leader',
           schedule='spread',replace=False,tx_power_dbm=27.0,path_loss_exponent=2.0,
           nakagami_m=1.5,shadow_sigma_db=5.0,shadow_rho=0.88,shadow_step_ms=200.0):
    root=Path(out).resolve()
    if root.exists() and any(root.iterdir()):raise ValueError('matrix output must be empty')
    if not rng_runs or not modes or not channels or not shadow_seeds:
        raise ValueError('empty paired design is forbidden')
    if any(x not in ABLATION_MODES for x in modes) or any(x not in CHANNELS for x in channels):
        raise ValueError('unknown policy/channel design')
    root.mkdir(parents=True,exist_ok=True)
    rows=[]
    for channel in channels:
        seeds=shadow_seeds if channel=='correlated' else (1,)
        for shadow_seed in seeds:
            for number in rng_runs:
                for mode in modes:
                    case=dict(channel_model=channel,shadow_seed=shadow_seed,
                              rng_run=number,mode=mode)
                    dest=root/(f'{channel}_s{shadow_seed:03d}_r{number:03d}_{mode}')
                    try:
                        item=run(ns3,inputs,mobility,dest,mode=mode,transport=transport,
                                 init_mode=init_mode,schedule=schedule,rng_run=number,
                                 channel_model=channel,shadow_seed=shadow_seed,
                                 tx_power_dbm=tx_power_dbm,path_loss_exponent=path_loss_exponent,
                                 nakagami_m=nakagami_m,shadow_sigma_db=shadow_sigma_db,
                                 shadow_rho=shadow_rho,shadow_step_ms=shadow_step_ms,
                                 preflight_arp_fanout=preflight_arp_fanout,
                                 replace=replace)
                        case.update(status=item['status'],successful_rounds=item['successful_rounds'],
                                    total_rounds=item['total_rounds'],
                                    socket_submission_bytes=item['socket_submission_bytes'],
                                    cost_per_timely_certified_report=item['cost_per_timely_certified_report'],
                                    p95_success_latency_ms=item['p95_success_latency_ms'],
                                    runtime_leader_switches=item['runtime_leader_switches'],
                                    audited_candidate_probe_transmissions=item['audited_candidate_probe_transmissions'])
                    except Exception as error:
                        case.update(status='NO_NATIVE_RESULT',error=str(error))
                    rows.append(case)
                    save_csv(root/'stage98_matrix.csv',rows)
    pairs=paired_effects(rows)
    save_csv(root/'stage98_paired_effects.csv',pairs)
    return {'native_attempts':len(rows),
            'independently_audited':sum(r['status']!='NO_NATIVE_RESULT' for r in rows),
            'complete_paired_comparisons':len(pairs),
            'matrix':str(root/'stage98_matrix.csv'),
            'paired':str(root/'stage98_paired_effects.csv'),
            'note':'Pairs are conditional on ONE input trajectory. Multiple RNGs do not imply independent mobility scenarios.'}

def save_csv(filename,records):
    filename=Path(filename);filename.parent.mkdir(parents=True,exist_ok=True)
    fields=list(dict.fromkeys(k for r in records for k in r)) if records else ['no_complete_pairs']
    with filename.open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=fields,lineterminator='\n')
        w.writeheader();w.writerows(records)

def paired_effects(rows):
    grouped={}
    for r in rows:
        if r.get('status')=='NATIVE_STAGE98_INDEPENDENTLY_AUDITED':
            key=(r['channel_model'],r['shadow_seed'],r['rng_run'])
            grouped.setdefault(key,{})[r['mode']]=r
    out=[]
    for (channel,shadow,run_id),members in sorted(grouped.items()):
        if 'fixed' not in members:continue
        for candidate in ('score','cost_legacy','cost'):
            if candidate not in members:continue
            base,other=members['fixed'],members[candidate]
            out.append(dict(channel_model=channel,shadow_seed=shadow,rng_run=run_id,
                            candidate=candidate,reference='fixed',
                            delta_timely_certified_rounds=other['successful_rounds']-base['successful_rounds'],
                            delta_socket_submission_bytes=other['socket_submission_bytes']-base['socket_submission_bytes'],
                            delta_runtime_switches=other['runtime_leader_switches']-base['runtime_leader_switches'],
                            reference_success=base['successful_rounds'],
                            candidate_success=other['successful_rounds'],
                            candidate_cost_per_certified=other['cost_per_timely_certified_report'],
                            reference_cost_per_certified=base['cost_per_timely_certified_report']))
    return out

def main(argv=None):
    cli=argparse.ArgumentParser(prog='macc-stage98',description=__doc__)
    sub=cli.add_subparsers(dest='experiment',required=True)
    p=sub.add_parser('prepare');p.add_argument('--mobility',type=Path,required=True)
    p.add_argument('--out-dir',type=Path,required=True);p.add_argument('--seed',type=int,default=1)
    r=sub.add_parser('run');m=sub.add_parser('matrix')
    for q in (r,m):
        q.add_argument('--ns3-dir',type=Path,required=True)
        q.add_argument('--input-dir',type=Path,required=True)
        q.add_argument('--mobility',type=Path,required=True)
        q.add_argument('--out-dir',type=Path,required=True)
        q.add_argument('--transport',choices=TRANSPORTS,default='compressed_broadcast')
        q.add_argument('--init-mode',choices=['cold','preflight'],default='preflight')
        q.add_argument('--preflight-arp-fanout',choices=list(ARP_FANOUTS),default='leader')
        q.add_argument('--schedule',choices=['burst','spread'],default='spread')
        q.add_argument('--tx-power-dbm',type=float,default=27.0)
        q.add_argument('--path-loss-exponent',type=float,default=2.0)
        q.add_argument('--nakagami-m',type=float,default=1.5)
        q.add_argument('--shadow-sigma-db',type=float,default=5.0)
        q.add_argument('--shadow-rho',type=float,default=0.88)
        q.add_argument('--shadow-step-ms',type=float,default=200.0)
        q.add_argument('--replace',action='store_true')
    r.add_argument('--mode',choices=ABLATION_MODES,default='cost')
    r.add_argument('--channel-model',choices=CHANNELS,default='correlated')
    r.add_argument('--shadow-seed',type=int,default=1)
    r.add_argument('--radio-seed',type=int,default=1)
    r.add_argument('--rng-run',type=int,default=1)
    m.add_argument('--rng-runs',nargs='+',type=int,default=[1,2,3,4,5])
    m.add_argument('--channels',nargs='+',choices=CHANNELS,default=list(CHANNELS))
    m.add_argument('--modes',nargs='+',choices=ABLATION_MODES,default=list(MODES))
    m.add_argument('--shadow-seeds',nargs='+',type=int,default=[1])
    a=cli.parse_args(argv)
    if a.experiment=='prepare':res=prepare(a.mobility,a.out_dir,seed=a.seed)
    else:
        common=dict(transport=a.transport,init_mode=a.init_mode,schedule=a.schedule,
                replace=a.replace,tx_power_dbm=a.tx_power_dbm,
                path_loss_exponent=a.path_loss_exponent,nakagami_m=a.nakagami_m,
                shadow_sigma_db=a.shadow_sigma_db,shadow_rho=a.shadow_rho,
                shadow_step_ms=a.shadow_step_ms,
                preflight_arp_fanout=a.preflight_arp_fanout)
        if a.experiment=='run':res=run(a.ns3_dir,a.input_dir,a.mobility,a.out_dir,
                mode=a.mode,channel_model=a.channel_model,shadow_seed=a.shadow_seed,
                radio_seed=a.radio_seed,rng_run=a.rng_run,**common)
        else:res=matrix(a.ns3_dir,a.input_dir,a.mobility,a.out_dir,
                rng_runs=a.rng_runs,channels=a.channels,modes=a.modes,
                shadow_seeds=a.shadow_seeds,**common)
    print(json.dumps(res,indent=2,ensure_ascii=False,default=str))
if __name__=='__main__':main()
