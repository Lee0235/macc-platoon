"""Stage 8 reproducible SUMO FCD + ns-3 native radio experiment driver."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from .audit import audit_signed_workload
from .fcd import convert_fcd, make_sumo_inputs
from .results import summarize_native
from .workload import collect_reference_traffic, verify_workload


def print_json(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def run_checked(argv: list[str], *, cwd: Path | None = None):
    try:
        subprocess.run(argv, cwd=cwd, check=True)
    except FileNotFoundError as exc:
        raise RuntimeError(f'missing required executable: {argv[0]}') from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f'external simulator returned nonzero exit code: {exc.returncode}') from exc


def main(args=None) -> int:
    p = argparse.ArgumentParser(description='Stage8 physical radio adapter; no synthetic ns-3 data')
    sub = p.add_subparsers(dest='action', required=True)
    ck = sub.add_parser('check', help='check local SUMO/ns-3 executables')
    ck.add_argument('--ns3-dir', type=Path)
    mk = sub.add_parser('sumo-inputs', help='generate deterministic real-SUMO input files')
    mk.add_argument('--out-dir', required=True, type=Path)
    mk.add_argument('--vehicles', type=int, default=20)
    mk.add_argument('--duration', type=float, default=75.)
    su = sub.add_parser('run-sumo', help='execute netconvert+SUMO, then convert actual FCD')
    su.add_argument('--dir', required=True, type=Path)
    su.add_argument('--vehicles', type=int, default=20)
    su.add_argument('--duration', type=float, default=75.)
    f = sub.add_parser('convert-fcd', help='convert SUMO FCD XML to native mobility.csv')
    f.add_argument('--fcd', type=Path, required=True)
    f.add_argument('--out', type=Path, required=True)
    f.add_argument('--vehicles', type=int, default=20)
    wl = sub.add_parser('workload', help='export REAL Stage6 signed serialized application traffic')
    wl.add_argument('--out-dir', type=Path, required=True)
    wl.add_argument('--vehicles', type=int, default=20)
    wl.add_argument('--rounds', type=int, default=4)
    wl.add_argument('--seed', type=int, default=1)
    wl.add_argument('--strategy', choices=['direct','aggregation','fixed','adaptive'], default='adaptive')
    wl.add_argument('--evidence-mode', choices=['raw','unicast_zlib','unicast_zlib_self',
                  'broadcast_raw','broadcast_zlib'], default='broadcast_zlib')
    wl.add_argument('--start-s', type=float, default=20.)
    wl.add_argument('--fault-budget', type=int, default=1)
    vf = sub.add_parser('verify-workload')
    vf.add_argument('--manifest', required=True, type=Path)
    il = sub.add_parser('install-ns3', help='copy C++ source into installed ns-3 scratch/')
    il.add_argument('--ns3-dir', required=True, type=Path)
    il.add_argument('--replace', action='store_true')
    ns = sub.add_parser('run-ns3', help='run actual compiled ns-3 (not Python approximation)')
    ns.add_argument('--ns3-dir', required=True, type=Path)
    ns.add_argument('--manifest', required=True, type=Path)
    ns.add_argument('--mobility', required=True, type=Path)
    ns.add_argument('--out-dir', required=True, type=Path)
    ns.add_argument('--mode', choices=['replay','none','nack','fallback'], default='replay')
    ns.add_argument('--seed', type=int, default=1)
    ns.add_argument('--rng-run', type=int, default=1)
    ns.add_argument('--tx-power', type=float, default=20.)
    ns.add_argument('--path-loss-exponent', type=float, default=2.7)
    ns.add_argument('--rsu-x', type=float, default=500.)
    ns.add_argument('--deadline-ms', type=float, default=420.)
    sn = sub.add_parser('summarize', help='independently verify native receiver byte streams')
    sn.add_argument('--manifest', required=True, type=Path)
    sn.add_argument('--native-out', required=True, type=Path)
    sn.add_argument('--out', required=True, type=Path)
    ar = p.parse_args(args)
    if ar.action == 'check':
        print_json({'sumo': shutil.which('sumo'), 'netconvert': shutil.which('netconvert'),
                    'ns3_launcher': str(ar.ns3_dir/'ns3') if ar.ns3_dir and (ar.ns3_dir/'ns3').exists() else None,
                    'native_experiment_ready': bool(shutil.which('sumo') and shutil.which('netconvert')
                        and ar.ns3_dir and (ar.ns3_dir/'ns3').exists())})
    elif ar.action == 'sumo-inputs':
        print_json(make_sumo_inputs(ar.out_dir, ar.vehicles, sim_length_s=ar.duration))
    elif ar.action == 'run-sumo':
        recipe = make_sumo_inputs(ar.dir, ar.vehicles, sim_length_s=ar.duration)
        run_checked(recipe['netconvert'])
        run_checked(recipe['sumo'])
        print_json(convert_fcd(ar.dir/'platoon.fcd.xml', ar.dir/'mobility.csv',
                               [f'V{i+1:03d}' for i in range(ar.vehicles)]))
    elif ar.action == 'convert-fcd':
        print_json(convert_fcd(ar.fcd, ar.out,
                               [f'V{i+1:03d}' for i in range(ar.vehicles)]))
    elif ar.action == 'workload':
        report = collect_reference_traffic(
            ar.out_dir, n_vehicles=ar.vehicles, rounds=ar.rounds, seed=ar.seed,
            strategy=ar.strategy, evidence_mode=ar.evidence_mode,
            offset_s=ar.start_s, fault_budget=ar.fault_budget)
        report['signed_content_audit'] = audit_signed_workload(report['manifest'])
        (ar.out_dir/'signed_content_audit.json').write_text(
            json.dumps(report['signed_content_audit'], indent=2)+'\n')
        print_json(report)
    elif ar.action == 'verify-workload':
        print_json({'payloads': verify_workload(ar.manifest),
                    'signatures': audit_signed_workload(ar.manifest)})
    elif ar.action == 'install-ns3':
        source = Path(__file__).resolve().parents[3]/'native_ns3'/'scratch'/'macc-stage8.cc'
        if not source.is_file():
            from importlib.resources import files
            source = Path(str(files('macc_platoon.stage8').joinpath('native_cpp.cc')))
        if not source.is_file():
            raise RuntimeError('native C++ source missing in installed distribution')
        if not (ar.ns3_dir/'ns3').is_file() or not (ar.ns3_dir/'scratch').is_dir():
            raise RuntimeError('not a recognized ns-3 source checkout with scratch/')
        target = ar.ns3_dir/'scratch'/'macc-stage8.cc'
        if target.exists() and target.read_bytes() != source.read_bytes() and not ar.replace:
            raise RuntimeError('target differs; use --replace after reviewing local changes')
        shutil.copyfile(source, target)
        print_json({'installed_source': str(target), 'sha256': hashlib.sha256(target.read_bytes()).hexdigest()})
    elif ar.action == 'run-ns3':
        verify_workload(ar.manifest)
        crypto = audit_signed_workload(ar.manifest)
        if crypto['reduced_proposals_not_fully_checked']:
            raise RuntimeError('self-reuse mode lacks local signed witness: not safe for Stage8 run')
        if ar.mode != 'replay':
            with ar.manifest.open(encoding='utf-8') as fh:
                import csv
                rows = list(csv.DictReader(fh))
            if not any(r['kind'] == 'broadcast' and r['tag'] == 'proposal' for r in rows):
                raise RuntimeError('recovery modes require broadcast proposal flows')
        if not (ar.ns3_dir/'ns3').is_file():
            raise RuntimeError('ns-3 launcher not found')
        ar.out_dir.mkdir(parents=True, exist_ok=True)
        def flag(key,value):
            import shlex
            return f'--{key}={shlex.quote(str(value))}'
        command = 'scratch/macc-stage8 ' + ' '.join([
            flag('workload', ar.manifest.resolve()), flag('mobility', ar.mobility.resolve()),
            flag('out', ar.out_dir.resolve()), flag('mode', ar.mode),
            flag('seed', ar.seed), flag('run', ar.rng_run),
            flag('txPowerDbm', ar.tx_power), flag('pathLossExponent', ar.path_loss_exponent),
            flag('rsuX', ar.rsu_x), flag('deadlineMs', ar.deadline_ms)])
        run_checked([str(ar.ns3_dir.resolve()/'ns3'), 'run', command], cwd=ar.ns3_dir)
        report = summarize_native(ar.manifest, ar.out_dir/'delivered.csv',
                                  ar.out_dir/'deliveries', ar.out_dir/'summary.json')
        print_json({'result': report, 'signed_content': crypto})
    elif ar.action == 'summarize':
        print_json(summarize_native(ar.manifest, ar.native_out/'delivered.csv',
                                    ar.native_out/'deliveries', ar.out))
    return 0
