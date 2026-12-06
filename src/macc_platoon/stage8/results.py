"""Audit and summarize native ns-3 reception traces, never simulate RF outcomes."""
from __future__ import annotations

import csv
import json
import hashlib
from collections import Counter
from pathlib import Path

from .workload import verify_workload
from .audit import audit_signed_workload


def summarize_native(manifest: str | Path, delivered_csv: str | Path,
                     delivered_dir: str | Path, dest: str | Path,
                     *, deadline_ms: float = 420.) -> dict:
    """Verify native reassembled application bytes and count intended receptions.

    Every claimed successful receiver must have a physical evidence file that
    byte-matches its authenticated workload.  Missing or corrupted outputs
    remain failures (never silently counted as delivered).
    """
    verify_workload(manifest)
    signature_audit = audit_signed_workload(manifest)
    if signature_audit['verdict'] != 'PASS':
        raise ValueError('cannot treat a reduced proposal without local witness as verified')
    manifest = Path(manifest)
    with manifest.open(newline='', encoding='utf-8') as fh:
        flows = {int(row['flow_id']): row for row in csv.DictReader(fh)}
    delivery_path = Path(delivered_csv)
    outcomes = {}
    invalid = 0
    if not delivery_path.exists():
        raise FileNotFoundError('native ns-3 delivery trace not found; simulation has not run')
    with delivery_path.open(newline='', encoding='utf-8') as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames != ['flow_id', 'receiver', 'complete_s', 'app_bytes', 'file']:
            raise ValueError('unexpected native delivery trace schema')
        for row in reader:
            try:
                flow_id = int(row['flow_id'])
                flow = flows[flow_id]
                receiver = row['receiver']
                if receiver not in flow['targets'].split(';'):
                    raise ValueError('receiver was not an intended destination')
                key = flow_id, receiver
                if key in outcomes:
                    raise ValueError('duplicate native flow reception')
                rel = Path(row['file'])
                if rel.is_absolute() or '..' in rel.parts or len(rel.parts) != 1:
                    raise ValueError('untrusted native delivery filename')
                content = (Path(delivered_dir)/rel).read_bytes()
                if (len(content) != int(row['app_bytes']) or
                    len(content) != int(flow['payload_bytes']) or
                    hashlib.sha256(content).hexdigest() != flow['sha256']):
                    invalid += 1
                    continue
                delay_ms = (float(row['complete_s']) - float(flow['send_s']))*1000
                if delay_ms < -0.001:
                    raise ValueError('receiver completed packet before it was sent')
                outcomes[key] = delay_ms
            except (KeyError, ValueError, OSError) as exc:
                raise ValueError(f'bad native trace row: {row}') from exc
    expected = sum(len(f['targets'].split(';')) for f in flows.values())
    delays = sorted(outcomes.values())
    successful_by_tag = Counter(flows[fid]['tag'] for fid, receiver in outcomes)
    expected_by_tag = Counter()
    for f in flows.values():
        expected_by_tag[f['tag']] += len(f['targets'].split(';'))
    tx_file = delivery_path.parent / 'tx.csv'
    tx_count = tx_app_bytes = control_bytes = 0
    if tx_file.exists():
        with tx_file.open(newline='', encoding='utf-8') as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames != ['time_s', 'flow_id', 'source', 'target',
                                     'kind', 'fragment', 'app_wire_bytes']:
                raise ValueError('unexpected native transmitted trace schema')
            for t in reader:
                tx_count += 1
                b = int(t['app_wire_bytes'])
                tx_app_bytes += b
                if int(t['kind']) != 1:
                    control_bytes += b
    native_meta_file = delivery_path.parent / 'native_run.json'
    native_meta = {}
    if native_meta_file.exists():
        native_meta = json.loads(native_meta_file.read_text())
        if native_meta.get('simulator') != 'ns-3':
            raise ValueError('unrecognized native run simulator metadata')
    native_provenance = 'NATIVE_RUN_OUTPUT_PRESENT' if native_meta else 'UNVERIFIED_EXTERNAL_TRACE'
    def pct(q):
        if not delays:
            return None
        p = (len(delays)-1)*q
        lo = int(p)
        return round(delays[lo] + (delays[min(lo+1,len(delays)-1)]-delays[lo])*(p-lo),4)
    result = {
        'measurement_type': native_provenance,
        'independent_signed_workload_audit': signature_audit['verdict'],
        'data_path': str(delivery_path), 'flow_count': len(flows),
        'expected_destinations': expected, 'complete_verified_receivers': len(outcomes),
        'delivery_ratio': round(len(outcomes)/expected,6) if expected else None,
        'incomplete_receivers': expected-len(outcomes), 'corrupted_deliveries': invalid,
        'on_time_verified_receivers': sum(0 <= d <= deadline_ms for d in outcomes.values()),
        'deadline_ms': deadline_ms,
        'app_wire_tx_packets': tx_count if tx_file.exists() else None,
        'app_wire_tx_bytes': tx_app_bytes if tx_file.exists() else None,
        'control_wire_tx_bytes': control_bytes if tx_file.exists() else None,
        'per_tag': {tag: {
            'expected': expected_by_tag[tag],
            'complete': successful_by_tag.get(tag,0),
            'delivery_ratio': round(successful_by_tag.get(tag,0)/expected_by_tag[tag],6)
        } for tag in sorted(expected_by_tag)},
        'native_mode': native_meta.get('network_mode') if native_meta else None,

        'latency_p50_ms': pct(.50), 'latency_p95_ms': pct(.95),
        'latency_p99_ms': pct(.99),
        'note': 'This is per-flow reassembly, not feedback-coupled quorum success; app_wire bytes omit IP, MAC and PHY overhead; PCAP enables separate analysis.'
    }
    out = Path(dest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    return result
