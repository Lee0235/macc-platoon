"""Stage 9.2: native ns-3 execution, fragment evidence and strict paper audit.

This module NEVER simulates wireless receptions. In particular, unit-test
fixtures and Stage 9's pre-signed honest-case inputs are not native measurements.
Use the REAL ns-3 scratch binary for every publishable run.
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
import shlex
import shutil
import statistics
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path

from .bundle import create_bundle
from .verify import validate_bundle, validate_native

SCHEMA = 'macc_stage92_native_evidence_v1'
RX_COLUMNS = ['time_s', 'flow_id', 'receiver', 'source', 'fragment', 'total', 'app_wire_bytes']
TX_COLUMNS = ['time_s', 'flow_id', 'source', 'target', 'kind', 'fragment', 'app_wire_bytes']
DELIVERY_COLUMNS = ['flow_id', 'receiver', 'complete_s', 'app_bytes', 'file']
EVENT_COLUMNS = ['time_s', 'round', 'event', 'node', 'detail']
PCAP_MAGICS = {b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
               b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a'}
EPS = 0.000003  # Native TX/RX CSV timestamps are rounded to six decimals.


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError('Stage92 strict audit: ' + message)


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for piece in iter(lambda: f.read(1024 * 1024), b''):
            h.update(piece)
    return h.hexdigest()


def _json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'))


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + '\n',
                    encoding='utf-8')


def _csv(path: Path, columns: list[str]) -> list[dict]:
    require(path.is_file(), f'missing {path.name}')
    with path.open(newline='', encoding='utf-8') as inp:
        rd = csv.DictReader(inp)
        require(rd.fieldnames == columns, f'{path.name} header differs from Stage92 schema')
        rows = list(rd)
    return rows


def _number(value, what: str) -> float:
    n = float(value)
    require(math.isfinite(n) and n >= 0, f'invalid {what}')
    return n


def _native_source() -> Path:
    return Path(str(files('macc_platoon.stage9').joinpath('native_cpp.cc')))


def _version(ns3: Path) -> str:
    p = ns3 / 'VERSION'
    return p.read_text(encoding='utf-8').strip() if p.is_file() else 'unavailable'


# ns-3.47 predates nothing here -- it *lacks* a module this program needs. The
# WAVE module was removed in ns-3.39 ("removed from the codebase due to lack of
# maintenance", CHANGES.md, Changes from ns-3.38 to ns-3.39), and native_cpp.cc
# builds its 802.11p OCB devices with Wifi80211pHelper and NqosWaveMacHelper,
# both of which live in that module. ns-3.47 therefore cannot compile this
# program at all: 'ns3/wave-module.h: No such file or directory'.
#
# 3.38 is the last release that still ships WAVE and it compiles the very same
# native_cpp.cc unmodified. Accept both, but never blur them: every run record
# stores ns3_version, and audit re-checks it against this same list, so a run
# made on 3.38 can never be presented as a 3.47 run.
VALIDATED_NS3_RELEASES = ('3.47', '3.38')


def _is_validated_release(v: str) -> bool:
    if v == 'unavailable':
        return True
    return any(v == p or v.startswith(p + s)
               for p in VALIDATED_NS3_RELEASES
               for s in ('.', '-', '+')) or any(
        v == 'ns-' + p or v.startswith('ns-' + p + s)
        for p in VALIDATED_NS3_RELEASES
        for s in ('.', '-', '+'))


def doctor(ns3: Path) -> dict:
    ns3 = ns3.expanduser().resolve()
    launcher = ns3 / 'ns3'
    src = _native_source()
    return dict(ns3_directory=str(ns3), launcher_exists=launcher.is_file(),
                scratch_exists=(ns3 / 'scratch').is_dir(),
                cmake_configured=(ns3 / 'cmake-cache' / 'CMakeCache.txt').is_file(),
                ns3_version=_version(ns3), native_source_sha256=sha(src),
                sumo_executable=shutil.which('sumo'), netconvert=shutil.which('netconvert'),
                advice='Only build/run/audit produces native 802.11p results; doctor is a check only')


def _command(argv: list[str], cwd: Path, log: Path, timeout: int = 1800) -> dict:
    log.parent.mkdir(parents=True, exist_ok=True)
    try:
        p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                           timeout=timeout, errors='replace')
        output = (f'COMMAND: {shlex.join(argv)}\nCWD: {cwd}\nRETURN CODE: {p.returncode}\n'
                  f'\n--- STDOUT ---\n{p.stdout}\n--- STDERR ---\n{p.stderr}\n')
        log.write_text(output, encoding='utf-8')
        result = dict(command=argv, returncode=p.returncode, stdout=p.stdout,
                      stderr=p.stderr, log=str(log))
        if p.returncode:
            raise RuntimeError(f'ns-3 command failed ({p.returncode}); inspect {log}')
        return result
    except subprocess.TimeoutExpired as e:
        log.write_text(f'COMMAND: {shlex.join(argv)}\nTIMEOUT: {timeout}s\n{e}\n',
                       encoding='utf-8')
        raise RuntimeError(f'ns-3 command timed out; inspect {log}') from e


def _find_executable(ns3: Path) -> Path:
    build = ns3 / 'build' / 'scratch'
    require(build.is_dir(), 'ns-3 build/scratch directory missing after compilation')
    candidates = sorted((p for p in build.glob('*macc-stage9*')
                         if p.is_file() and os.access(p, os.X_OK)),
                        key=lambda p: p.stat().st_mtime_ns, reverse=True)
    require(bool(candidates), 'no executable macc-stage9 binary after build')
    return candidates[0]


def compile_native(ns3_dir: Path, output: Path, *, replace: bool = False) -> dict:
    ns3_dir = ns3_dir.expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    launcher = ns3_dir / 'ns3'
    require(launcher.is_file() and (ns3_dir / 'scratch').is_dir(),
            'real ns-3 source checkout with ./ns3 and scratch/ is required')
    version = _version(ns3_dir)
    require(_is_validated_release(version),
            f'expected a validated ns-3 checkout ({" or ".join(VALIDATED_NS3_RELEASES)}), '
            f'found {version}')
    src = _native_source()
    target = ns3_dir / 'scratch' / 'macc-stage9.cc'
    if target.is_file() and sha(target) != sha(src):
        require(replace, 'existing ns-3 scratch/macc-stage9.cc differs; pass --replace to back it up')
        backup = target.with_suffix('.cc.stage92-backup.' + sha(target)[:10])
        if not backup.exists():
            shutil.copy2(target, backup)
    shutil.copy2(src, target)
    # Force CMake to discover new or changed scratch sources. Capture build log.
    cfg = _command([str(launcher), 'configure'], ns3_dir, output / 'configure.log')
    # Build by scratch program name, not by CMake target name. ns-3.38 names the
    # target 'macc-stage9' while ns-3.47 names it 'scratch_macc-stage9'; the
    # program name resolves correctly on both, the raw target name does not.
    build = _command([str(launcher), 'build', 'macc-stage9'],
                     ns3_dir, output / 'build.log')
    exe = _find_executable(ns3_dir)
    return dict(launcher=str(launcher), ns3_dir=str(ns3_dir), ns3_version=version,
                ns3_launcher_sha256=sha(launcher), source_sha256=sha(src),
                executable=str(exe), executable_sha256=sha(exe),
                configure_command=cfg['command'], configure_returncode=cfg['returncode'],
                build_command=build['command'], build_returncode=build['returncode'],
                build_log_folder=str(output))


def _native_flags(manifest: Path, mobility: Path, out: Path, bundle: dict,
                  *, radio_seed: int, rng_run: int, power: float,
                  exponent: float, token: str) -> dict[str, object]:
    meta = bundle['meta']
    masks = []
    for rd in meta['recorded_rounds']:
        masks.append(str(sum(1 << (int(v[1:]) - 1) for v in rd['evidence_members'])))
    return dict(workload=str(manifest.resolve()), mobility=str(mobility.resolve()),
                bundleId=meta['manifest_sha256'], out=str(out.resolve()),
                seed=radio_seed, run=rng_run, rsuX=meta['rsu_x_cm'] / 100,
                rsuY=meta['rsu_y_cm'] / 100,
                roundStarts=','.join(f"{r['start_s']:.6f}" for r in meta['recorded_rounds']),
                requiredMasks=','.join(masks), periodMs=meta['round_period_ms'],
                collectionWindowMs=meta['collection_window_ms'],
                consensusDeadlineMs=meta['consensus_deadline_ms'],
                txPowerDbm=power, pathLossExponent=exponent,
                chunkBytes=900, chunkGapMs=2.0, pcap='true', runToken=token)


def _raw_artifacts(root: Path) -> dict[str, str]:
    reserved = {'run_record.json', 'strict_summary.json', 'failure.json'}
    return {p.relative_to(root).as_posix(): sha(p)
            for p in sorted(root.rglob('*'))
            if p.is_file() and p.relative_to(root).as_posix() not in reserved}


def _pcap_check(root: Path) -> list[str]:
    captures = sorted(root.glob('*.pcap'))
    require(bool(captures), 'no native PCAP file: 802.11p capture is mandatory')
    def good_header(p: Path) -> bool:
        with p.open('rb') as inp:
            return p.stat().st_size >= 24 and inp.read(4) in PCAP_MAGICS
    require(all(good_header(p) for p in captures),
            'invalid PCAP header or truncated capture')
    require(any(p.stat().st_size > 24 for p in captures),
            'all PCAP files contain only headers; no observed frames')
    return [p.name for p in captures]


def _trace_audit(native_dir: Path, bundle: dict) -> dict:
    meta = bundle['meta']; flows = {int(k): v for k, v in bundle['flows'].items()}
    native = _json(native_dir / 'native_run.json')
    require(native.get('pcap_enabled') is True and native.get('node_count') == 21,
            'C++ must record an enabled 21-node 802.11p PCAP run')
    chunk = native.get('chunk_bytes')
    require(isinstance(chunk, int) and 64 <= chunk <= 1200,
            'native fragment size missing or invalid')
    tx = _csv(native_dir / 'tx.csv', TX_COLUMNS)
    fragments = _csv(native_dir / 'rx_fragments.csv', RX_COLUMNS)
    delivered = _csv(native_dir / 'delivered.csv', DELIVERY_COLUMNS)
    events = _csv(native_dir / 'protocol_events.csv', EVENT_COLUMNS)
    tx_lookup = {}
    transmitted = {}
    bytes_sent = 0
    for x in tx:
        fid = int(x['flow_id']); frag = int(x['fragment']); target = x['target']
        require(fid in flows, 'TX references unknown flow')
        f = flows[fid]
        require(f['tag'] not in ('local_state', 'local_vote'), 'local-only signature sent over radio')
        recipients = f['targets'].split(';')
        require((target == 'BCAST' and f['tag'] == 'proposal') or
                (target in recipients and f['tag'] != 'proposal'),
                'TX destination not authorized by signed manifest')
        require(x['source'] == f['source'] and int(x['kind']) == 1,
                'TX source/kind does not match signed manifest')
        t = _number(x['time_s'], 'TX time')
        round_meta = meta['recorded_rounds'][int(f['round'])]
        require(round_meta['start_s'] - EPS <= t <= round_meta['round_deadline_s'] + EPS,
                'native TX occurs outside signed 420 ms deadline')
        if f['send_s']:
            require(t >= float(f['send_s']) - EPS, 'TX before signed fixed schedule')
        nfrag = (int(f['payload_bytes']) + chunk - 1) // chunk
        size = int(f['payload_bytes']) - frag * chunk
        require(0 <= frag < nfrag, 'TX fragment index out of bounds')
        wire_len = min(size, chunk) + 16
        require(int(x['app_wire_bytes']) == wire_len,
                'TX byte accounting disagrees with C++ segment and header length')
        key = (fid, target, frag)
        require(key not in tx_lookup, 'duplicate native TX fragment')
        tx_lookup[key] = t
        bytes_sent += wire_len
        for rec in (recipients if target == 'BCAST' else [target]):
            pair = (fid, rec, frag)
            require(pair not in transmitted, 'duplicate recipient-specific TX fragment')
            transmitted[pair] = t
    require(len(tx) > 0, 'native simulator emitted no wireless application transmissions')
    require(int(native.get('app_tx_bytes', -1)) == bytes_sent and
            int(native.get('app_tx_packets', -1)) == len(tx),
            'native packet/byte totals inconsistent with raw TX log')
    observed = {}
    for x in fragments:
        fid = int(x['flow_id']); frag = int(x['fragment']); recv = x['receiver']
        require(fid in flows, 'fragment RX references unknown flow')
        f = flows[fid]; key = (fid, recv, frag)
        require(recv in f['targets'].split(';') and x['source'] == f['source'],
                'fragment RX sender/receiver does not match signed manifest')
        nfrag = (int(f['payload_bytes']) + chunk - 1) // chunk
        require(0 <= frag < nfrag and int(x['total']) == nfrag,
                'RX segment count/index inconsistent with payload')
        size = min(chunk, int(f['payload_bytes']) - frag * chunk) + 16
        require(int(x['app_wire_bytes']) == size, 'RX segment length mismatch')
        t = _number(x['time_s'], 'fragment RX time')
        require(key not in observed and key in transmitted and t + EPS >= transmitted[key],
                'fragment RX has no prior matching target-specific TX')
        observed[key] = t
    messages_started = {(fid, rec) for fid, rec, _ in transmitted}
    messages_complete = set()
    for row in delivered:
        fid = int(row['flow_id']); rec = row['receiver']; key = (fid, rec)
        require(fid in flows and key in messages_started,
                'assembled delivery without native transmitter')
        f = flows[fid]; nfrag = (int(f['payload_bytes']) + chunk - 1) // chunk
        t = _number(row['complete_s'], 'complete RX time')
        require(key not in messages_complete, 'duplicate completed message')
        require(all((fid, rec, seg) in observed and observed[fid, rec, seg] <= t + EPS
                    for seg in range(nfrag)), 'completed packet without all earlier fragment receptions')
        messages_complete.add(key)
    require(len(messages_complete) == len(delivered), 'inconsistent message deliveries')
    received_events = set()
    began = set()
    for row in events:
        t = _number(row['time_s'], 'protocol event time')
        r = int(row['round'])
        require(0 <= r < 4, 'invalid protocol round')
        if row['event'] == 'complete_rx':
            received_events.add((int(row['detail']), row['node'], round(t, 6)))
        elif row['event'] == 'begin_tx':
            began.add((int(row['detail']), row['node']))
    for row in delivered:
        require((int(row['flow_id']), row['receiver'], round(float(row['complete_s']), 6))
                in received_events, 'completed RX has no matching native protocol event')
    for x in tx:
        require((int(x['flow_id']), x['source']) in began,
                'radio TX missing native begin_tx event')
    return dict(radio_tx_fragments=len(tx), native_fragment_receipts=len(fragments),
                radio_app_tx_bytes=bytes_sent, completed_signed_messages=len(delivered),
                attempted_target_fragments=len(transmitted),
                fragment_reception_ratio=len(observed)/len(transmitted) if transmitted else None,
                attempted_target_messages=len(messages_started),
                complete_message_delivery_ratio=len(messages_complete)/len(messages_started)
                    if messages_started else None,
                pcap_files=_pcap_check(native_dir))


def strict_audit(manifest: Path, mobility: Path, run_dir: Path) -> dict:
    manifest = manifest.expanduser().resolve()
    mobility = mobility.expanduser().resolve()
    run_dir = run_dir.expanduser().resolve()
    record_path = run_dir / 'run_record.json'
    require(record_path.is_file(), 'run_record.json missing: no audited ns-3 execution recorded')
    record = _json(record_path)
    require(record.get('schema') == SCHEMA and record.get('run_returncode') == 0 and
            record.get('configure_returncode') == 0 and record.get('build_returncode') == 0,
            'native runner/build not recorded as successful')
    require(record.get('manifest_sha256') == sha(manifest) and
            record.get('mobility_sha256') == sha(mobility),
            'run source inputs differ from recorded, signed inputs')
    require(record.get('run_token') and len(record['run_token']) == 32 and
            all(c in '0123456789abcdef' for c in record['run_token']),
            'invalid native execution token')
    require(record.get('native_source_sha256') == sha(_native_source()) and
            record.get('executable_sha256') and record.get('ns3_launcher_sha256'),
            'native C++ source and executable provenance are missing or changed')
    version = record.get('ns3_version', '')
    require(_is_validated_release(version), 'unsupported ns-3 version')
    artifacts = record.get('artifacts', {})
    require(isinstance(artifacts, dict) and artifacts and
            {'tx.csv', 'rx_fragments.csv', 'delivered.csv', 'protocol_events.csv',
             'native_run.json', 'ns3_stdout.txt', 'ns3_stderr.txt',
             'configure.log', 'build.log', 'native_source.cc'} <= set(artifacts),
            'mandatory native evidence files missing from run record')
    require(_raw_artifacts(run_dir) == artifacts,
            'run artifact inventory/hash mismatch or unrecorded file appeared')
    require('Finished native RX-gated 802.11p quorum case:' in
            (run_dir/'ns3_stdout.txt').read_text(encoding='utf-8'),
            'native completion announcement missing from captured stdout')
    native = _json(run_dir / 'native_run.json')
    require(native.get('run_token') == record['run_token'] and
            native.get('seed') == record['radio_seed'] and
            native.get('rng_run') == record['rng_run'] and
            native.get('bundle_id') == sha(manifest),
            'native C++ run token/seed/input differs from Python launcher')
    for name in ('fixture_note', 'synthetic', 'mock', 'simulated', 'test_fixture'):
        require(name not in record and name not in native,
                'unit-test fixture / synthetic provenance is forbidden')
    require(sha(run_dir / 'native_source.cc') == record['native_source_sha256'],
            'recorded compiled source snapshot differs from expected native source')
    require(native.get('pcap_enabled') is True and
            native.get('chunk_bytes') == 900 and
            abs(float(native.get('chunk_gap_ms', -1)) - 2.0) < 1e-5 and
            abs(float(native.get('tx_power_dbm', -1)) -
                record.get('radio_params', {}).get('tx_power_dbm', -99)) < 1e-5 and
            abs(float(native.get('path_loss_exponent', -1)) -
                record.get('radio_params', {}).get('path_loss_exponent', -99)) < 1e-5,
            'native PHY/fragment settings differ from recorded launcher configuration')
    attestation = validate_bundle(manifest, mobility)
    trace = _trace_audit(run_dir, attestation)
    summary = validate_native(manifest, mobility, run_dir, run_dir / 'strict_summary.json')
    round_latencies = [round(1000 * (r['round_end_s'] - attestation['per_round'][r['round']]['start_s']), 3)
                       for r in summary['round_details'] if r['closed_loop_success']]
    latency_p95 = (sorted(round_latencies)[math.ceil(.95 * len(round_latencies)) - 1]
                   if round_latencies else None)
    summary['stage92'] = dict(schema=SCHEMA, run_token=record['run_token'],
                              radio_seed=record['radio_seed'], rng_run=record['rng_run'],
                              real_native_artifacts_recorded=True,
                              provenance_limit='Local hashes and run logs are auditable, not unforgeable remote attestation',
                              protocol_limit='Pre-signed honest-case receipt-gated replay, not online Byzantine reconfiguration',
                              native_80211p_fragment_observations=trace,
                              success_round_latency_ms=round_latencies,
                              success_round_p95_latency_ms=latency_p95)
    _write_json(run_dir / 'strict_summary.json', summary)
    return summary


def run_native(ns3_dir: Path, manifest: Path, mobility: Path, out: Path,
               build: dict, *, rng_run: int, radio_seed: int = 1,
               tx_power: float = 27., exponent: float = 2.) -> dict:
    require(1 <= radio_seed <= 2**32 - 1 and rng_run >= 1,
            'invalid independent radio seed/run index')
    require(math.isfinite(tx_power) and math.isfinite(exponent) and 1.5 <= exponent <= 5,
            'invalid radio power or path-loss exponent')
    require(not out.exists() or not any(out.iterdir()),
            'run output directory is not empty; choose a new directory (no stale native results)')
    out.mkdir(parents=True, exist_ok=True)
    ns3_dir = ns3_dir.expanduser().resolve()
    manifest = manifest.expanduser().resolve(); mobility = mobility.expanduser().resolve()
    bundle = validate_bundle(manifest, mobility)
    token = secrets.token_hex(16)
    flags = _native_flags(manifest, mobility, out, bundle, radio_seed=radio_seed,
                          rng_run=rng_run, power=tx_power, exponent=exponent, token=token)
    commandline = 'scratch/macc-stage9 ' + ' '.join('--' + key + '=' +
                       shlex.quote(str(value)) for key, value in flags.items())
    argv = [str(ns3_dir/'ns3'), 'run', commandline, '--no-build']
    shutil.copy2(_native_source(), out / 'native_source.cc')
    for name in ('configure.log', 'build.log'):
        shutil.copy2(Path(build['build_log_folder']) / name, out / name)
    try:
        p = subprocess.run(argv, cwd=ns3_dir, capture_output=True, text=True,
                           timeout=1200, errors='replace')
        (out / 'ns3_stdout.txt').write_text(p.stdout, encoding='utf-8')
        (out / 'ns3_stderr.txt').write_text(p.stderr, encoding='utf-8')
        if p.returncode:
            raise RuntimeError(f'native ns-3 run returned code {p.returncode}; inspect {out}/ns3_stderr.txt')
        rec = dict(schema=SCHEMA, created_utc=datetime.now(timezone.utc).isoformat(),
                   run_token=token, host_os=platform.platform(),
                   python_version=sys.version, manifest_path=str(manifest),
                   mobility_path=str(mobility), manifest_sha256=sha(manifest),
                   mobility_sha256=sha(mobility),
                   ns3_version=build['ns3_version'], ns3_dir=str(ns3_dir),
                   ns3_launcher_sha256=build['ns3_launcher_sha256'],
                   executable_sha256=build['executable_sha256'],
                   native_source_sha256=build['source_sha256'],
                   configure_command=build['configure_command'],
                   configure_returncode=build['configure_returncode'],
                   build_command=build['build_command'],
                   build_returncode=build['build_returncode'],
                   run_command=argv, run_returncode=p.returncode,
                   radio_seed=radio_seed, rng_run=rng_run, radio_params=dict(tx_power_dbm=tx_power,
                                                         path_loss_exponent=exponent),
                   artifacts=_raw_artifacts(out))
        _write_json(out/'run_record.json', rec)
        return strict_audit(manifest, mobility, out)
    except (Exception, KeyboardInterrupt) as exc:
        _write_json(out/'failure.json', dict(error=str(exc), run_command=argv,
                                           no_native_success_claim=True))
        raise


def _summary_rows(result: dict) -> tuple[dict, list[dict]]:
    m = result['stage92']['native_80211p_fragment_observations']
    row = dict(radio_seed=result['stage92']['radio_seed'], rng_run=result['stage92']['rng_run'],
               success_rounds=result['success_rounds'], round_success_ratio=result['success_rounds']/4,
               radio_app_tx_bytes=m['radio_app_tx_bytes'], radio_tx_fragments=m['radio_tx_fragments'],
               fragment_reception_ratio=m['fragment_reception_ratio'],
               complete_message_delivery_ratio=m['complete_message_delivery_ratio'],
               successful_round_p95_latency_ms=result['stage92']['success_round_p95_latency_ms'],
               evidence_class='REAL_NATIVE_NS3_WITH_LOCAL_AUDIT')
    rr = [dict(radio_seed=row['radio_seed'], rng_run=row['rng_run'],
               round=x['round'], success=int(x['closed_loop_success']),
               deadline_s=x['deadline_s'],
               end_to_end_latency_ms=(round(1000*(x['round_end_s']-
                        result['native_run']['round_starts_s'][x['round']]), 3)
                        if x['closed_loop_success'] else None),
               observed_states=x['observed_states_at_collector'],
               received_votes=len(x['received_remote_votes']),
               certificate_valid=x['valid_quorum_at_rsu'])
          for x in result['round_details']]
    return row, rr


def _write_csv(path: Path, items: list[dict]) -> None:
    if not items:
        return
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(items[0]))
        w.writeheader(); w.writerows(items)


def _bootstrap_ci(values: list[float]) -> tuple[float | None, float | None]:
    # Resample independent radio runs, not the four correlated rounds inside each run.
    if len(values) < 10:
        return None, None
    import random
    rng = random.Random(92026)
    means = sorted(statistics.mean(rng.choices(values, k=len(values))) for _ in range(3000))
    return means[74], means[2924]


def summarize(base: Path, manifest: Path | None = None,
              mobility: Path | None = None) -> dict:
    base = base.expanduser().resolve()
    records = []
    for p in sorted(base.glob('rng_*/run_record.json')):
        rec = _json(p)
        source_manifest = Path(manifest) if manifest is not None else Path(rec['manifest_path'])
        source_mobility = Path(mobility) if mobility is not None else Path(rec['mobility_path'])
        # Never aggregate unverified JSON: independently re-audit each source run.
        r = strict_audit(source_manifest, source_mobility, p.parent)
        records.append(r)
    require(bool(records), 'no Stage92 native runs in batch folder')
    rows, rounds = [], []
    for r in records:
        x, rr = _summary_rows(r)
        rows.append(x); rounds.extend(rr)
    failures = [str(p.relative_to(base)) for p in base.glob('rng_*/failure.json')]
    rates = [x['round_success_ratio'] for x in rows]
    ci = _bootstrap_ci(rates)
    summary = dict(schema='macc_stage92_batch_v1', observed_native_runs=len(rows),
                   failed_native_runs=len(failures), failed_directories=failures,
                   native_rounds=4*len(rows), successful_rounds=sum(x['success_rounds'] for x in rows),
                   mean_round_success_rate=statistics.mean(rates),
                   mean_radio_app_tx_bytes=statistics.mean(x['radio_app_tx_bytes'] for x in rows),
                   confidence_interval_95_seed_bootstrap=ci,
                   note='Success/latency are from pre-signed honest-case closed-loop replay. '
                        'Frame capture is PCAP; fragment ratio is not PHY/MAC PDR. '
                        'CI uses resampling at radio-run level and is omitted below 10 runs.')
    _write_csv(base/'native_runs.csv', rows)
    _write_csv(base/'native_rounds.csv', rounds)
    _write_json(base/'study_summary.json', summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Stage92 strict 802.11p native experiment and paper audit')
    cmds = parser.add_subparsers(dest='action', required=True)
    check = cmds.add_parser('doctor'); check.add_argument('--ns3-dir', required=True, type=Path)
    prep = cmds.add_parser('prepare', help='generate SUMO-derived 20-car 4-round signed inputs')
    prep.add_argument('--mobility', required=True, type=Path)
    prep.add_argument('--out-dir', required=True, type=Path)
    prep.add_argument('--seed', type=int, default=1)
    for c in ('run', 'batch', 'full'):
        p = cmds.add_parser(c)
        p.add_argument('--ns3-dir', required=True, type=Path)
        p.add_argument('--out-dir', required=True, type=Path)
        p.add_argument('--radio-seed', default=1, type=int)
        p.add_argument('--tx-power', default=27., type=float)
        p.add_argument('--path-loss-exponent', default=2., type=float)
        p.add_argument('--replace', action='store_true', help='back up and replace differing ns-3 scratch source')
        if c != 'full':
            p.add_argument('--manifest', required=True, type=Path)
            p.add_argument('--mobility', required=True, type=Path)
        if c == 'run':
            p.add_argument('--rng-run', default=1, type=int)
        else:
            p.add_argument('--rng-runs', nargs='+', type=int, default=[1,2,3,4,5])
        if c == 'full':
            p.add_argument('--seed', default=1, type=int, help='signed workload random seed')
            p.add_argument('--rsu-x-m', default=500., type=float)
            p.add_argument('--rsu-y-m', default=2., type=float)
    audit = cmds.add_parser('audit')
    audit.add_argument('--manifest', required=True, type=Path)
    audit.add_argument('--mobility', required=True, type=Path)
    audit.add_argument('--run-dir', required=True, type=Path)
    aggreg = cmds.add_parser('summarize'); aggreg.add_argument('--batch-dir', required=True, type=Path)
    aggreg.add_argument('--manifest', type=Path, help='override recorded source path for relocated archives')
    aggreg.add_argument('--mobility', type=Path, help='override recorded SUMO path for relocated archives')
    args = parser.parse_args(argv)
    try:
        if args.action == 'doctor':
            result = doctor(args.ns3_dir)
        elif args.action == 'prepare':
            result = create_bundle(args.mobility, args.out_dir, seed=args.seed,
                                   profile='paper_420ms', rsu_x_m=500., rsu_y_m=2.)
            result['input_audit_verdict'] = validate_bundle(result['manifest'], args.mobility)['verdict']
        elif args.action == 'audit':
            result = strict_audit(args.manifest, args.mobility, args.run_dir)
        elif args.action == 'summarize':
            result = summarize(args.batch_dir, args.manifest, args.mobility)
        else:
            out = args.out_dir.expanduser().resolve()
            require(not out.exists() or not any(out.iterdir()),
                    'experiment directory already contains files; choose a fresh output folder')
            out.mkdir(parents=True, exist_ok=True)
            if args.action == 'full':
                from .cli import _run_sumo
                mobility = _run_sumo(out/'sumo')
                bundle = create_bundle(mobility, out/'signed_bundle', seed=args.seed,
                                       profile='paper_420ms',rsu_x_m=args.rsu_x_m,rsu_y_m=args.rsu_y_m)
                manifest = Path(bundle['manifest'])
            else:
                mobility, manifest = args.mobility, args.manifest
            validate_bundle(manifest, mobility)
            build = compile_native(args.ns3_dir, out/'_build', replace=args.replace)
            build['build_log_folder'] = str(out/'_build')
            if args.action == 'run':
                result = run_native(args.ns3_dir, manifest, mobility, out/'native', build,
                                    rng_run=args.rng_run, radio_seed=args.radio_seed,
                                    tx_power=args.tx_power, exponent=args.path_loss_exponent)
            else:
                result = {}
                for k in args.rng_runs:
                    if str(k) in result:
                        raise ValueError('duplicate RNG run requested')
                    try:
                        info = run_native(args.ns3_dir, manifest, mobility,
                                          out/f'rng_{k:04d}', build, rng_run=k,
                                          radio_seed=args.radio_seed, tx_power=args.tx_power,
                                          exponent=args.path_loss_exponent)
                        result[str(k)] = dict(success_rounds=info['success_rounds'],
                                         verdict=info['verdict'])
                    except Exception as exc:
                        result[str(k)] = dict(error=str(exc), verdict='RUN_FAILED')
                if any('error' not in v for v in result.values()):
                    result['summary'] = summarize(out)
                _write_json(out/'batch_execution.json', result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.action in ('batch', 'full') and any(
                isinstance(v, dict) and v.get('verdict') == 'RUN_FAILED'
                for v in result.values()):
            return 2  # Never silently succeed when a requested native RNG run failed.
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f'Stage92 FAILED: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
