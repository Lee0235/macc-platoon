"""Stage94 ns-3.38 reproducible 2x2 cold/preflight and burst/spread runner."""
from __future__ import annotations
import argparse,csv,hashlib,json,os,platform,secrets,shlex,shutil,subprocess,sys
from datetime import datetime,timezone
from importlib.resources import files
from pathlib import Path
from macc_platoon.stage93.cli import doctor,command
from .plan import prepare,validate_plan,sha
from .diagnose import diagnose


def dump(path:Path,data)->None:
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data,indent=2,ensure_ascii=False,sort_keys=True)+'\n',encoding='utf8')

def sources():
    root=Path(str(files('macc_platoon.stage94')))
    return root/'native_cpp.cc',root/'online_core94.hpp'

def _build(ns3:Path,log:Path,replace:bool)->dict:
    ns3=ns3.resolve();log.mkdir(parents=True,exist_ok=True)
    details=doctor(ns3)
    if not details['launcher'] or not details['scratch'] or not details['confirmed_release_338']:
        raise RuntimeError('Stage94 requires a genuine ns-3.38 checkout and ./ns3 executable')
    if not details['openssl_development_headers']:
        raise RuntimeError('missing OpenSSL development headers: install libssl-dev')
    cpp,hpp=sources()
    dests=[ns3/'scratch'/'macc-stage94.cc',ns3/'scratch'/'online_core.hpp']
    for src,dst in zip((cpp,hpp),dests):
        if dst.is_file() and sha(dst)!=sha(src):
            if not replace:raise RuntimeError(f'ns-3 scratch conflict at {dst}; explicitly use --replace')
            backup=dst.with_name(dst.name+'.before-stage94-'+sha(dst)[:12])
            if not backup.exists():shutil.copy2(dst,backup)
        shutil.copy2(src,dst)
    launcher=str(ns3/'ns3')
    configured=command([launcher,'configure'],ns3,log/'configure.log')
    # Build by scratch program name, not by CMake target name: ns-3.38 names the
    # target 'macc-stage94' and rejects 'scratch_macc-stage94' with
    # "Target to build does not exist"; ns-3.47 renamed it the other way round.
    # Third time this exact line breaks on 3.38 (stage92, stage93, here).
    compiled=command([launcher,'build','macc-stage94'],ns3,log/'build.log')
    options=sorted([p for p in (ns3/'build'/'scratch').rglob('*macc-stage94*')
              if p.is_file() and os.access(p,os.X_OK) and not p.name.endswith('.so')],
              key=lambda p:p.stat().st_mtime_ns,reverse=True)
    if not options:raise RuntimeError('ns-3 build completed but Stage94 executable is absent')
    return dict(version=details['ns3_version'],launcher_sha256=sha(ns3/'ns3'),
       executable_sha256=sha(options[0]),configure_command=configured['argv'],
       build_command=compiled['argv'])

def run(ns3:Path,inputs:Path,mobility:Path,out:Path,*,mode:str='cold',
        schedule:str='burst',radio_seed:int=1,rng_run:int=1,
        tx_power:float=27.,exponent:float=2.,sign_us:int=50,verify_us:int=90,
        replace:bool=False)->dict:
    if mode not in ('cold','preflight') or schedule not in ('burst','spread'):
        raise ValueError('Stage94 arm must be cold/preflight x burst/spread')
    if not (radio_seed>0 and rng_run>0 and 1.5<=exponent<=5.0 and
            0<=sign_us<=10000 and 0<=verify_us<=10000):
        raise ValueError('invalid radio seed/propagation/CPU sensitivity parameters')
    inputs=Path(inputs).resolve();mobility=Path(mobility).resolve()
    out=Path(out).resolve();ns3=Path(ns3).resolve()
    if out.exists() and any(out.iterdir()):raise RuntimeError('output directory must be empty')
    out.mkdir(parents=True,exist_ok=True)
    native=out/'native';native.mkdir()
    try:
        plan=validate_plan(inputs,mobility)
        built=_build(ns3,native,replace)
        token=secrets.token_hex(16)
        chosen=inputs/plan['schedules'][schedule]['filename']
        shutil.copy2(chosen,native/'schedule_used.csv')
        cpp,hpp=sources()
        shutil.copy2(cpp,native/'native_source.cc')
        shutil.copy2(hpp,native/'online_core.hpp')
        meta=json.loads((inputs/'experiment.json').read_text())
        flags=dict(rounds=inputs/'rounds.csv',states=inputs/'states.csv',keys=inputs/'test_only_keys.csv',
                   mobility=mobility,out=native,rsuX=meta['rsu_x_cm']/100,rsuY=meta['rsu_y_cm']/100,
                   seed=radio_seed,run=rng_run,txPowerDbm=tx_power,pathLossExponent=exponent,
                   chunkBytes=900,chunkGapMs=2.0,signCostUs=sign_us,verifyCostUs=verify_us,
                   schedule=native/'schedule_used.csv',initMode=mode,schedulePolicy=schedule,
                   preflightLeadMs=plan['preflight_lead_ms'],pcap='true',runToken=token)
        arguments='scratch/macc-stage94 '+' '.join('--'+k+'='+shlex.quote(str(v)) for k,v in flags.items())
        cmd=[str(ns3/'ns3'),'run',arguments,'--no-build']
        proc=subprocess.run(cmd,cwd=ns3,capture_output=True,text=True,timeout=1200,errors='replace')
        (native/'ns3_stdout.txt').write_text(proc.stdout,encoding='utf8')
        (native/'ns3_stderr.txt').write_text(proc.stderr,encoding='utf8')
        if proc.returncode:raise RuntimeError(f'native ns-3.38 returned {proc.returncode}; read ns3_stderr.txt')
        artifacts={p.relative_to(native).as_posix():sha(p) for p in sorted(native.rglob('*')) if p.is_file()}
        record=dict(schema='macc_stage93_native_run_v1',created_utc=datetime.now(timezone.utc).isoformat(),
             run_token=token,host=platform.platform(),python=sys.version,
             ns3_version=built['version'],radio_seed=radio_seed,rng_run=rng_run,
             configure_returncode=0,build_returncode=0,run_returncode=proc.returncode,
             ns3_launcher_sha256=built['launcher_sha256'],executable_sha256=built['executable_sha256'],
             native_source_sha256=sha(cpp),core_header_sha256=sha(hpp),
             mobility_sha256=sha(mobility),rounds_sha256=sha(inputs/'rounds.csv'),
             states_sha256=sha(inputs/'states.csv'),public_keys_sha256=sha(inputs/'public_keys.csv'),
             configure_command=built['configure_command'],build_command=built['build_command'],run_command=cmd,
             radio_config={'tx_power_dbm':tx_power,'path_loss_exponent':exponent,
                  'sign_cost_us_assumed':sign_us,'verify_cost_us_assumed':verify_us},
             stage94=dict(initialization_mode=mode,schedule_policy=schedule,
                  study_plan_sha256=sha(inputs/'stage94_plan.json'),
                  schedule_sha256=sha(chosen),preflight_lead_ms=plan['preflight_lead_ms']),
             artifacts=artifacts)
        dump(native/'run_record.json',record)
        return diagnose(inputs,mobility,native,out/'reports',require_native=True)
    except (Exception,KeyboardInterrupt) as exc:
        dump(native/'failure.json',{'native_result_claimed':False,'message':str(exc),
               'diagnostic':'If build fails see configure.log/build.log; if run fails see ns3_stderr.txt'})
        raise

def matrix(ns3:Path,inputs:Path,mobility:Path,out:Path,*,rng_runs:list[int],
           radio_seed:int=1,replace:bool=False)->dict:
    out=Path(out).resolve()
    if out.exists() and any(out.iterdir()):raise RuntimeError('matrix output must be empty')
    out.mkdir(parents=True,exist_ok=True)
    items=[]
    for rng in rng_runs:
        for mode in ('cold','preflight'):
            for policy in ('burst','spread'):
                name=f'{mode}_{policy}_rng{rng}'
                entry=dict(arm=f'{mode}_{policy}',rng_run=rng,directory=name)
                try:
                    result=run(ns3,inputs,mobility,out/name,mode=mode,schedule=policy,
                               radio_seed=radio_seed,rng_run=rng,replace=replace)
                    entry.update(status='NATIVE_AUDITED',successful_rounds=result['successful_rounds'],
                                 protocol_fragment_bytes=result['application_protocol_fragment_tx_bytes'],
                                 preflight_probe_bytes=result['initialization_udp_probe_tx_bytes'],
                                 arp_emitted_pcap_bytes=result['pcap_arp_summary']['local_arp_captured_bytes'])
                except Exception as exc:
                    entry.update(status='FAILED',error=str(exc),successful_rounds='')
                items.append(entry)
                dump(out/'matrix_progress.json',items)
    with (out/'stage94_matrix.csv').open('w',newline='',encoding='utf8') as f:
        cols=['arm','rng_run','directory','status','successful_rounds','protocol_fragment_bytes',
              'preflight_probe_bytes','arp_emitted_pcap_bytes','error']
        w=csv.DictWriter(f,fieldnames=cols,lineterminator='\n',extrasaction='ignore')
        w.writeheader();w.writerows(items)
    return dict(runs=len(items),native_accepted=sum(x['status']=='NATIVE_AUDITED' for x in items),
                failures=sum(x['status']=='FAILED' for x in items),matrix_path=str(out/'stage94_matrix.csv'))

def main(args=None):
    p=argparse.ArgumentParser(description='Stage94 reproducible 802.11p cold/preflight x burst/spread ablation')
    sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('prepare');q.add_argument('--mobility',type=Path,required=True)
    q.add_argument('--out-dir',type=Path,required=True);q.add_argument('--seed',type=int,default=1)
    q.add_argument('--preflight-lead-ms',type=int,default=2000);q.add_argument('--start-s',type=float)
    q=sub.add_parser('doctor');q.add_argument('--ns3-dir',type=Path,required=True)
    q=sub.add_parser('audit');q.add_argument('--input-dir',type=Path,required=True)
    q.add_argument('--mobility',type=Path,required=True);q.add_argument('--native-dir',type=Path,required=True)
    q.add_argument('--report-dir',type=Path,required=True)
    for action in ('run','matrix'):
        q=sub.add_parser(action)
        q.add_argument('--ns3-dir',type=Path,required=True)
        q.add_argument('--input-dir',type=Path,required=True)
        q.add_argument('--mobility',type=Path,required=True)
        q.add_argument('--out-dir',type=Path,required=True)
        q.add_argument('--radio-seed',type=int,default=1)
        q.add_argument('--replace',action='store_true')
        if action=='run':
            q.add_argument('--init-mode',choices=['cold','preflight'],default='cold')
            q.add_argument('--schedule',choices=['burst','spread'],default='burst')
            q.add_argument('--rng-run',type=int,default=1)
            q.add_argument('--tx-power',type=float,default=27.)
            q.add_argument('--path-loss-exponent',type=float,default=2.)
            q.add_argument('--sign-cost-us',type=int,default=50)
            q.add_argument('--verify-cost-us',type=int,default=90)
        else:q.add_argument('--rng-runs',type=int,nargs='+',default=[1,2,3,4,5])
    x=p.parse_args(args)
    try:
        if x.command=='prepare':
            result=prepare(x.mobility,x.out_dir,seed=x.seed,lead_ms=x.preflight_lead_ms,start_s=x.start_s)
        elif x.command=='doctor':result=doctor(x.ns3_dir)
        elif x.command=='run':result=run(x.ns3_dir,x.input_dir,x.mobility,x.out_dir,
              mode=x.init_mode,schedule=x.schedule,radio_seed=x.radio_seed,rng_run=x.rng_run,
              tx_power=x.tx_power,exponent=x.path_loss_exponent,sign_us=x.sign_cost_us,
              verify_us=x.verify_cost_us,replace=x.replace)
        elif x.command=='matrix':
            result=matrix(x.ns3_dir,x.input_dir,x.mobility,x.out_dir,
                          rng_runs=x.rng_runs,radio_seed=x.radio_seed,replace=x.replace)
        else:result=diagnose(x.input_dir,x.mobility,x.native_dir,x.report_dir,require_native=True)
        print(json.dumps(result,indent=2,ensure_ascii=False))
        if x.command=='matrix' and result['failures']:return 1
        return 0
    except Exception as exc:
        print('Stage94 ERROR:',exc,file=sys.stderr)
        return 1
