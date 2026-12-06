"""Reproduce the 20-car, four-round SUMO -> native ns-3 -> signature audit case."""
from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import shutil
import subprocess
from pathlib import Path
from importlib.resources import files

from .bundle import create_bundle, PROFILES
from .verify import validate_bundle, validate_native


def _native_source() -> Path:
    # Installed Python wheels include a self-contained native scratch program.
    return Path(str(files('macc_platoon.stage9').joinpath('native_cpp.cc')))


def _need(ns3_dir: Path):
    launcher=ns3_dir/'ns3'
    if not launcher.is_file():
        raise RuntimeError('native ns-3 checkout missing ./ns3; ns-3 was NOT executed')
    return launcher


def _install(ns3_dir:Path, replace:bool=False):
    _need(ns3_dir)
    folder=ns3_dir/'scratch'
    if not folder.is_dir():
        raise RuntimeError('ns-3 scratch directory missing')
    src=_native_source()
    target=folder/'macc-stage9.cc'
    if target.exists() and target.read_bytes()!=src.read_bytes() and not replace:
        raise RuntimeError('nonmatching macc-stage9.cc already exists; use --replace only if intended')
    shutil.copyfile(src,target)
    return dict(copied=str(target),sha256=hashlib.sha256(target.read_bytes()).hexdigest())


def _run_ns3(ns3_dir:Path,manifest:Path,mobility:Path,out:Path,
             *,seed:int=1,rng_run:int=1,rsu_x:float|None=None,rsu_y:float|None=None,
             power:float=27.,exponent:float=2.,pcap:bool=True):
    _need(ns3_dir)
    valid=validate_bundle(manifest,mobility)
    meta=valid['meta']
    signed_x=meta['rsu_x_cm']/100
    signed_y=meta['rsu_y_cm']/100
    if ((rsu_x is not None and abs(rsu_x-signed_x)>1e-8) or
        (rsu_y is not None and abs(rsu_y-signed_y)>1e-8)):
        raise ValueError('requested native RSU position differs from signed committee geometry')
    starts=','.join(f"{r['start_s']:.6f}" for r in meta['recorded_rounds'])
    masks=','.join(str(sum(1<<(int(uid[1:])-1) for uid in r['evidence_members']))
                   for r in meta['recorded_rounds'])
    out.mkdir(parents=True,exist_ok=True)
    # No Python random-loss shortcut: the only accepted output is from ns-3.
    flags={'workload':str(manifest.resolve()),'mobility':str(mobility.resolve()),
           'bundleId':valid['meta']['manifest_sha256'], 'out':str(out.resolve()),
           'seed':seed,'run':rng_run,'rsuX':signed_x,'rsuY':signed_y,
           'roundStarts':starts,'requiredMasks':masks,
           'periodMs':meta['round_period_ms'],
           'collectionWindowMs':meta['collection_window_ms'],
           'consensusDeadlineMs':meta['consensus_deadline_ms'],
           'txPowerDbm':power,
           'pathLossExponent':exponent,'pcap':str(pcap).lower()}
    argument='scratch/macc-stage9 '+' '.join('--'+key+'='+shlex.quote(str(value))
                                              for key,value in flags.items())
    proc=subprocess.run([str(ns3_dir.resolve()/'ns3'),'run',argument],
                        cwd=ns3_dir,text=True,capture_output=True)
    (out/'ns3_stdout.txt').write_text(proc.stdout,encoding='utf-8')
    (out/'ns3_stderr.txt').write_text(proc.stderr,encoding='utf-8')
    if proc.returncode:
        raise RuntimeError(f'native ns-3 failed, return code {proc.returncode}; see {out}/ns3_stderr.txt')
    return validate_native(manifest,mobility,out,out/'closed_loop_summary.json')


def _run_sumo(directory:Path, *,vehicles=20,duration=75.):
    from macc_platoon.stage8.fcd import make_sumo_inputs, convert_fcd
    if not shutil.which('sumo') or not shutil.which('netconvert'):
        raise RuntimeError('real SUMO/netconvert not installed: no synthetic FCD is generated')
    recipes=make_sumo_inputs(directory,vehicles,sim_length_s=duration)
    subprocess.run(recipes['netconvert'],check=True)
    subprocess.run(recipes['sumo'],check=True)
    output=directory/'mobility.csv'
    report=convert_fcd(directory/'platoon.fcd.xml',output,
                       [f'V{i:03d}' for i in range(1,vehicles+1)])
    (directory/'sumo_provenance.json').write_text(json.dumps(report,indent=2)+'\n')
    return output


def main(args=None) -> int:
    p=argparse.ArgumentParser(description='20-vehicle 4-round real SUMO -> ns-3 -> Ed25519/QC closed-loop demo')
    commands=p.add_subparsers(dest='action',required=True)
    status=commands.add_parser('check')
    status.add_argument('--ns3-dir',type=Path)
    gen=commands.add_parser('generate',help='sign SUMO-derived snapshots and assemble quorum candidates')
    gen.add_argument('--mobility',required=True,type=Path)
    gen.add_argument('--out-dir',required=True,type=Path)
    gen.add_argument('--seed',type=int,default=1)
    gen.add_argument('--start-s',type=float)
    gen.add_argument('--profile',choices=sorted(PROFILES),default='demo_4s')
    gen.add_argument('--rsu-x-m',type=float,default=500.)
    gen.add_argument('--rsu-y-m',type=float,default=2.)
    validate=commands.add_parser('verify-input',help='independently verify all messages and SUMO states')
    validate.add_argument('--manifest',required=True,type=Path)
    validate.add_argument('--mobility',required=True,type=Path)
    install=commands.add_parser('install-ns3')
    install.add_argument('--ns3-dir',required=True,type=Path)
    install.add_argument('--replace',action='store_true')
    sim=commands.add_parser('run-ns3',help='actually run native ns-3 and verify received QC/ACK')
    verify=commands.add_parser('verify-native',help='audit actual ns-3 output again')
    all_cmd=commands.add_parser('run-all',help='run real SUMO + real ns-3 + cryptographic closure')
    for x in (sim,verify):
        x.add_argument('--manifest',required=True,type=Path)
        x.add_argument('--mobility',required=True,type=Path)
        x.add_argument('--out-dir',required=True,type=Path)
    sim.add_argument('--ns3-dir',required=True,type=Path)
    sim.add_argument('--seed',type=int,default=1)
    sim.add_argument('--rng-run',type=int,default=1)
    sim.add_argument('--rsu-x-m',type=float,help='optional assertion; must equal signed bundle RSU X')
    sim.add_argument('--rsu-y-m',type=float,help='optional assertion; must equal signed bundle RSU Y')
    sim.add_argument('--tx-power',type=float,default=27.)
    sim.add_argument('--path-loss-exponent',type=float,default=2.0)
    all_cmd.add_argument('--ns3-dir',required=True,type=Path)
    all_cmd.add_argument('--out-dir',required=True,type=Path)
    all_cmd.add_argument('--seed',type=int,default=1)
    all_cmd.add_argument('--rng-run',type=int,default=1)
    all_cmd.add_argument('--profile',choices=sorted(PROFILES),default='paper_420ms')
    all_cmd.add_argument('--rsu-x-m',type=float,default=500.)
    all_cmd.add_argument('--rsu-y-m',type=float,default=2.)
    all_cmd.add_argument('--replace',action='store_true')
    ar=p.parse_args(args)
    if ar.action=='check':
        result=dict(sumo=shutil.which('sumo'),netconvert=shutil.which('netconvert'),
                    ns3_launcher=bool(ar.ns3_dir and (ar.ns3_dir/'ns3').is_file()),
                    note='check only; presence does not prove compilation or radio run')
    elif ar.action=='generate':
        result=create_bundle(ar.mobility,ar.out_dir,seed=ar.seed,start_s=ar.start_s,
                             profile=ar.profile,rsu_x_m=ar.rsu_x_m,rsu_y_m=ar.rsu_y_m)
        result['audit']={k:v for k,v in validate_bundle(result['manifest'],ar.mobility).items()
                         if k not in ('flows','meta','per_round')}
    elif ar.action=='verify-input':
        result={k:v for k,v in validate_bundle(ar.manifest,ar.mobility).items()
                if k not in ('flows','meta','per_round')}
    elif ar.action=='install-ns3':
        result=_install(ar.ns3_dir,replace=ar.replace)
    elif ar.action=='run-ns3':
        result=_run_ns3(ar.ns3_dir,ar.manifest,ar.mobility,ar.out_dir,
                         seed=ar.seed,rng_run=ar.rng_run,power=ar.tx_power,
                         exponent=ar.path_loss_exponent,rsu_x=ar.rsu_x_m,rsu_y=ar.rsu_y_m)
    elif ar.action=='verify-native':
        result=validate_native(ar.manifest,ar.mobility,ar.out_dir,
                               ar.out_dir/'closed_loop_summary.json')
    elif ar.action=='run-all':
        mobility=_run_sumo(ar.out_dir/'sumo')
        plan=create_bundle(mobility,ar.out_dir/'signed_bundle',seed=ar.seed,
                           profile=ar.profile,rsu_x_m=ar.rsu_x_m,rsu_y_m=ar.rsu_y_m)
        _install(ar.ns3_dir,replace=ar.replace)
        result=_run_ns3(ar.ns3_dir,Path(plan['manifest']),mobility,
                        ar.out_dir/'native',seed=ar.seed,rng_run=ar.rng_run,
                        rsu_x=ar.rsu_x_m,rsu_y=ar.rsu_y_m)
    print(json.dumps(result,indent=2,ensure_ascii=False))
    return 0
