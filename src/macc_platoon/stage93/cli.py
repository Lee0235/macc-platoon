"""Stage93 online ns-3.38 execution and fail-closed source/trace audit.

Stages 9.1/9.2 remain untouched; never mixes presigned replay with online
signatures. This launcher requires a real ns-3.38 checkout and retains failure
logs rather than fabricating a native result when build/run is unavailable.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import secrets
import shlex
import shutil
import subprocess
import sys
from datetime import datetime,timezone
from importlib.resources import files
from pathlib import Path
from .prepare import prepare
from .verify import audit,validate_prepared


def sha(p:Path)->str:
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''):h.update(chunk)
    return h.hexdigest()


def dump(path:Path,obj)->None:
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,indent=2,sort_keys=True,ensure_ascii=False)+'\n',encoding='utf-8')


def source()->tuple[Path,Path]:
    base=Path(str(files('macc_platoon.stage93')))
    return base/'native_cpp.cc',base/'online_core.hpp'


def doctor(ns3_dir:Path):
    root=ns3_dir.resolve()
    version=(root/'VERSION').read_text().strip() if (root/'VERSION').is_file() else 'unavailable'
    return dict(launcher=(root/'ns3').is_file(),scratch=(root/'scratch').is_dir(),
                ns3_version=version,confirmed_release_338=(version.startswith(('3.38','ns-3.38'))),
                openssl_development_headers=Path('/usr/include/openssl/evp.h').is_file(),
                advice='Run from Ubuntu Linux with ns-3.38, libssl-dev, python cryptography; no sudo needed for source patch')


def command(argv:list[str],cwd:Path,log:Path,*,timeout:int=1800)->dict:
    try:
        p=subprocess.run(argv,cwd=cwd,text=True,capture_output=True,errors='replace',timeout=timeout)
    except subprocess.TimeoutExpired as e:
        log.write_text('TIMEOUT\nCOMMAND '+shlex.join(argv)+'\n'+str(e),encoding='utf-8')
        raise RuntimeError(f'native command timeout; see {log}') from e
    log.write_text('COMMAND '+shlex.join(argv)+'\nRETURN CODE '+str(p.returncode)+
                   '\n--- STDOUT ---\n'+p.stdout+'\n--- STDERR ---\n'+p.stderr,encoding='utf-8')
    if p.returncode: raise RuntimeError(f'ns-3 command failed with {p.returncode}, see {log}')
    return dict(argv=argv,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr)


def _native_executable(ns3_dir:Path)->Path:
    scratch=ns3_dir/'build'/'scratch'
    choices=sorted((p for p in scratch.rglob('*macc-stage93*')
                    if p.is_file() and os.access(p,os.X_OK) and '.so' not in p.name),
                   key=lambda x:x.stat().st_mtime_ns,reverse=True)
    if not choices:raise RuntimeError('native macc-stage93 executable not found after CMake build')
    return choices[0]


def build(ns3_dir:Path,logs:Path,*,replace:bool=False)->dict:
    ns3_dir=ns3_dir.resolve();logs.mkdir(parents=True,exist_ok=True)
    status=doctor(ns3_dir)
    if not status['launcher'] or not status['scratch'] or not status['confirmed_release_338']:
        raise RuntimeError('Stage93 requires real ns-3.38 checkout with ./ns3 and scratch/')
    if not status['openssl_development_headers']:
        raise RuntimeError('OpenSSL C++ header unavailable; install libssl-dev on Ubuntu')
    src,hdr=source()
    for old,dest in [(src,ns3_dir/'scratch'/'macc-stage93.cc'),
                     (hdr,ns3_dir/'scratch'/'online_core.hpp')]:
        if dest.is_file() and sha(dest)!=sha(old):
            if not replace:raise RuntimeError(f'conflicting local ns-3 scratch file {dest}; use --replace')
            backup=dest.with_name(dest.name+'.backup-'+sha(dest)[:12])
            if not backup.exists():shutil.copy2(dest,backup)
        shutil.copy2(old,dest)
    launcher=ns3_dir/'ns3'
    cfg=command([str(launcher),'configure'],ns3_dir,logs/'configure.log')
    # Build by scratch program name, not by CMake target name: ns-3.38 names the
    # target 'macc-stage93' and rejects 'scratch_macc-stage93' with
    # "Target to build does not exist"; ns-3.47 renamed it the other way round.
    # The program name resolves on both.
    bld=command([str(launcher),'build','macc-stage93'],ns3_dir,logs/'build.log')
    exe=_native_executable(ns3_dir)
    return dict(ns3_dir=str(ns3_dir),ns3_version=status['ns3_version'],
        launcher_sha256=sha(launcher),executable_sha256=sha(exe),executable=str(exe),
        native_source_sha256=sha(src),core_header_sha256=sha(hdr),
        configure_returncode=cfg['returncode'],build_returncode=bld['returncode'],
        configure_command=cfg['argv'],build_command=bld['argv'],logs=str(logs))


def run(ns3_dir:Path,inputs:Path,mobility:Path,out:Path,*,rng_run:int=1,
        radio_seed:int=1,tx_power:float=27.,exponent:float=2.,replace:bool=False,
        sign_cost_us:int=50,verify_cost_us:int=90)->dict:
    if not (rng_run>=1 and radio_seed>=1 and 1.5<=exponent<=5 and 0<=sign_cost_us<=10000
            and 0<=verify_cost_us<=10000):raise ValueError('invalid radio/cpu sensitivity parameters')
    out=out.resolve();inputs=inputs.resolve();mobility=mobility.resolve();ns3_dir=ns3_dir.resolve()
    if out.exists() and any(out.iterdir()):raise RuntimeError('output directory not empty; never merge runs')
    out.mkdir(parents=True,exist_ok=True)
    try:
        prepared=validate_prepared(inputs,mobility)
        built=build(ns3_dir,out,replace=replace)
        token=secrets.token_hex(16)
        flags=dict(rounds=inputs/'rounds.csv',states=inputs/'states.csv',
                   keys=inputs/'test_only_keys.csv',mobility=mobility,out=out,
                   rsuX=prepared['meta']['rsu_x_cm']/100,rsuY=prepared['meta']['rsu_y_cm']/100,
                   seed=radio_seed,run=rng_run,txPowerDbm=tx_power,pathLossExponent=exponent,
                   chunkBytes=900,chunkGapMs=2.0,signCostUs=sign_cost_us,
                   verifyCostUs=verify_cost_us,pcap='true',runToken=token)
        argument='scratch/macc-stage93 '+' '.join('--'+k+'='+shlex.quote(str(v)) for k,v in flags.items())
        argv=[str(ns3_dir/'ns3'),'run',argument,'--no-build']
        shutil.copy2(source()[0],out/'native_source.cc')
        shutil.copy2(source()[1],out/'online_core.hpp')
        # Always write process output, even if ns-3 process returns a failure.
        p=subprocess.run(argv,cwd=ns3_dir,capture_output=True,text=True,timeout=1200,errors='replace')
        (out/'ns3_stdout.txt').write_text(p.stdout,encoding='utf-8')
        (out/'ns3_stderr.txt').write_text(p.stderr,encoding='utf-8')
        if p.returncode:raise RuntimeError(f'ns-3.38 returned {p.returncode}; inspect ns3_stderr.txt')
        artifact_hashes={p.relative_to(out).as_posix():sha(p) for p in sorted(out.rglob('*')) if p.is_file()}
        dump(out/'run_record.json',dict(schema='macc_stage93_native_run_v1',created_utc=datetime.now(timezone.utc).isoformat(),
            run_token=token,host=platform.platform(),python=sys.version,
            ns3_version=built['ns3_version'],radio_seed=radio_seed,rng_run=rng_run,
            configure_returncode=built['configure_returncode'],build_returncode=built['build_returncode'],run_returncode=p.returncode,
            ns3_launcher_sha256=built['launcher_sha256'],executable_sha256=built['executable_sha256'],
            native_source_sha256=built['native_source_sha256'],core_header_sha256=built['core_header_sha256'],
            mobility_sha256=sha(mobility),rounds_sha256=sha(inputs/'rounds.csv'),
            states_sha256=sha(inputs/'states.csv'),public_keys_sha256=sha(inputs/'public_keys.csv'),
            configure_command=built['configure_command'],build_command=built['build_command'],run_command=argv,
            radio_config=dict(tx_power_dbm=tx_power,path_loss_exponent=exponent,
                   sign_cost_us_assumed=sign_cost_us,verify_cost_us_assumed=verify_cost_us),
            artifacts=artifact_hashes))
        return audit(inputs,mobility,out,require_native=True)
    except (Exception,KeyboardInterrupt) as e:
        dump(out/'failure.json',dict(error=str(e),native_result_claimed=False))
        raise


def main(argv:list[str]|None=None):
    parser=argparse.ArgumentParser(description='Stage93 online evidence-driven Ed25519 QC / ns-3.38')
    sub=parser.add_subparsers(dest='task',required=True)
    p=sub.add_parser('prepare');p.add_argument('--mobility',type=Path,required=True);p.add_argument('--out-dir',type=Path,required=True);p.add_argument('--seed',type=int,default=1)
    p=sub.add_parser('doctor');p.add_argument('--ns3-dir',type=Path,required=True)
    p=sub.add_parser('run');p.add_argument('--ns3-dir',type=Path,required=True);p.add_argument('--input-dir',type=Path,required=True);p.add_argument('--mobility',type=Path,required=True);p.add_argument('--out-dir',type=Path,required=True)
    p.add_argument('--rng-run',type=int,default=1);p.add_argument('--radio-seed',type=int,default=1)
    p.add_argument('--tx-power',type=float,default=27.);p.add_argument('--path-loss-exponent',type=float,default=2.)
    p.add_argument('--sign-cost-us',type=int,default=50);p.add_argument('--verify-cost-us',type=int,default=90);p.add_argument('--replace',action='store_true')
    p=sub.add_parser('audit');p.add_argument('--input-dir',type=Path,required=True);p.add_argument('--mobility',type=Path,required=True);p.add_argument('--native-dir',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        if args.task=='prepare':answer=prepare(args.mobility,args.out_dir,seed=args.seed)
        elif args.task=='doctor':answer=doctor(args.ns3_dir)
        elif args.task=='run':answer=run(args.ns3_dir,args.input_dir,args.mobility,args.out_dir,rng_run=args.rng_run,
                                      radio_seed=args.radio_seed,tx_power=args.tx_power,exponent=args.path_loss_exponent,
                                      replace=args.replace,sign_cost_us=args.sign_cost_us,verify_cost_us=args.verify_cost_us)
        else:answer=audit(args.input_dir,args.mobility,args.native_dir)
        print(json.dumps(answer,indent=2,ensure_ascii=False))
    except Exception as e:
        print('Stage93 ERROR: '+str(e),file=sys.stderr)
        return 1
    return 0

if __name__=='__main__':raise SystemExit(main())
