"""Stage 8 isolated adapter/crypto tests. No fake native-radio measurements."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import pytest

from macc_platoon.stage8.fcd import convert_fcd, make_sumo_inputs
from macc_platoon.stage8.workload import (collect_reference_traffic,
                                           verify_workload)
from macc_platoon.stage8.audit import audit_signed_workload
from macc_platoon.stage8.results import summarize_native
from macc_platoon.stage8.cli import main


def fcd_file(path, lines):
    path.write_text('<?xml version="1.0"?>\n<fcd-export>\n' +
                    '\n'.join(lines) + '\n</fcd-export>', encoding='utf-8')
    return path


def test_fcd_active_and_inactive(tmp_path):
    src = fcd_file(tmp_path/'sumo.xml', [
        '<timestep time="0"><vehicle id="V001" x="10" y="3" speed="20"/></timestep>',
        '<timestep time="1"><vehicle id="V002" x="12" y="3" speed="19"/></timestep>',
    ])
    got = convert_fcd(src, tmp_path/'mob.csv', ['V001','V002'])
    with (tmp_path/'mob.csv').open() as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 4 and got['timesteps'] == 2
    assert [x['active'] for x in rows] == ['1','0','0','1']
    assert float(rows[1]['x_m']) > 1000000
    assert rows[0]['node'] == 'V001'


def test_fcd_unrecognized_user_never_becomes_protocol_node(tmp_path):
    src = fcd_file(tmp_path/'fcd.xml', [
        '<timestep time="0"><vehicle id="A_NOT_A_MEMBER" x="15" y="0" speed="9"/>'
        '<vehicle id="V001" x="10" y="0" speed="20"/></timestep>'])
    report = convert_fcd(src, tmp_path/'mob.csv', ['V001'])
    assert report['unrecognized_ids'] == 1
    assert 'A_NOT_A_MEMBER' not in (tmp_path/'mob.csv').read_text()


@pytest.mark.parametrize('times',[('1','1'), ('2','1'),('nan','3'),('-1','2')])
def test_fcd_monotonic_finite_guard(tmp_path, times):
    src = fcd_file(tmp_path/'fcd.xml', [
        f'<timestep time="{t}"><vehicle id="V001" x="1" y="1" speed="1"/></timestep>'
        for t in times])
    with pytest.raises(ValueError):
        convert_fcd(src, tmp_path/'out.csv', ['V001'])
    assert not (tmp_path/'out.csv').exists()


def test_fcd_duplicate_identity_fails(tmp_path):
    src = fcd_file(tmp_path/'fcd.xml', [
        '<timestep time="1"><vehicle id="V001" x="1" y="1" speed="1"/>'
        '<vehicle id="V001" x="2" y="1" speed="1"/></timestep>'])
    with pytest.raises(ValueError, match='duplicate'):
        convert_fcd(src, tmp_path/'out.csv', ['V001'])


def test_fcd_nonfinite_position_fails(tmp_path):
    src = fcd_file(tmp_path/'fcd.xml', [
        '<timestep time="1"><vehicle id="V001" x="nan" y="1" speed="1"/></timestep>'])
    with pytest.raises(ValueError, match='invalid'):
        convert_fcd(src, tmp_path/'out.csv', ['V001'])


def test_inputs_are_real_sumo_not_fake_outputs(tmp_path):
    recipe = make_sumo_inputs(tmp_path/'sumo', 20)
    routes = (tmp_path/'sumo'/'platoon.rou.xml').read_text()
    assert routes.count('<vehicle id=') == 20
    assert 'V020' in routes and 'netconvert' in recipe['netconvert']
    assert not (tmp_path/'sumo'/'platoon.fcd.xml').exists()


@pytest.fixture(scope='module')
def reference(tmp_path_factory):
    root = tmp_path_factory.mktemp('stage8_native')
    report = collect_reference_traffic(root/'adaptive', n_vehicles=8,
                                       rounds=2, seed=5, strategy='adaptive',
                                       evidence_mode='broadcast_zlib')
    return Path(report['manifest'])


def test_signed_stage6_payload_and_proposals(reference):
    check = verify_workload(reference)
    audit = audit_signed_workload(reference)
    assert check['verified_flows'] > 20
    assert audit['full_verified_proposals'] == 2
    assert audit['evidence_signatures_checked'] >= 16
    assert audit['certificate_checked_reports'] == 2
    assert audit['verdict'] == 'PASS'


def test_actual_wire_payload_not_size_only(reference):
    with reference.open() as f:
        flows = list(csv.DictReader(f))
    proposals = [x for x in flows if x['tag'] == 'proposal']
    assert proposals and all(x['kind'] == 'broadcast' for x in proposals)
    for row in proposals:
        p = reference.parent/row['payload_file']
        blob = p.read_bytes()
        assert blob.startswith(b'MACC6Z1\0')
        assert int(row['payload_bytes']) == len(blob)
        assert hashlib.sha256(blob).hexdigest() == row['sha256']


def test_workload_is_seed_deterministic(tmp_path):
    one = collect_reference_traffic(tmp_path/'a', n_vehicles=8, rounds=2,
                                    strategy='adaptive', evidence_mode='broadcast_zlib', seed=5)
    two = collect_reference_traffic(tmp_path/'b', n_vehicles=8, rounds=2,
                                    strategy='adaptive', evidence_mode='broadcast_zlib', seed=5)
    assert Path(one['manifest']).read_bytes() == Path(two['manifest']).read_bytes()


def test_reject_corrupted_signed_payload(reference, tmp_path):
    import shutil
    victim = tmp_path/'copied'
    shutil.copytree(reference.parent, victim)
    path = victim/'workload.csv'
    with path.open() as f:
        row = next(csv.DictReader(f))
    payload = victim/row['payload_file']
    blob = bytearray(payload.read_bytes());blob[0] ^= 1
    payload.write_bytes(blob)
    with pytest.raises(ValueError, match='corrupted'):
        verify_workload(path)


def test_crypto_audit_rejects_recomputed_checksum_for_tampered_packet(reference, tmp_path):
    import shutil
    victim = tmp_path/'fake_signed'
    shutil.copytree(reference.parent, victim)
    manifest = victim/'workload.csv'
    with manifest.open() as f:
        rows = list(csv.DictReader(f))
    chosen = next(x for x in rows if x['tag'] == 'committee_config')
    orig = victim/chosen['payload_file']
    packet = json.loads(orig.read_bytes())
    packet['body']['quorum'] += 1
    forged = json.dumps(packet, sort_keys=True, separators=(',',':')).encode()
    new_file = 'payloads/'+hashlib.sha256(forged).hexdigest()+'.bin'
    (victim/new_file).write_bytes(forged)
    chosen['payload_file'] = new_file
    chosen['sha256'] = hashlib.sha256(forged).hexdigest()
    chosen['payload_bytes'] = str(len(forged))
    with manifest.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys());writer.writeheader();writer.writerows(rows)
    assert verify_workload(manifest)['verified_flows'] > 0
    with pytest.raises(ValueError, match='invalid signed'):
        audit_signed_workload(manifest)


def test_native_absent_results_fail_closed(reference, tmp_path):
    with pytest.raises(FileNotFoundError):
        summarize_native(reference, tmp_path/'not-run.csv',tmp_path/'deliveries',tmp_path/'s.json')


def test_native_receive_binary_is_verified(reference, tmp_path):
    with reference.open() as f:
        flow = next(csv.DictReader(f))
    delivered = tmp_path/'recv'
    delivered.mkdir()
    name = '1_V001.bin'
    content = (reference.parent/flow['payload_file']).read_bytes()
    (delivered/name).write_bytes(content)
    out = tmp_path/'native.csv'
    target = flow['targets'].split(';')[0]
    with out.open('w',newline='') as f:
        w = csv.writer(f)
        w.writerow(['flow_id','receiver','complete_s','app_bytes','file'])
        w.writerow([flow['flow_id'],target,float(flow['send_s'])+.04,len(content),name])
    result = summarize_native(reference, out, delivered, tmp_path/'summary.json')
    assert result['complete_verified_receivers'] == 1
    assert result['expected_destinations'] > 1
    assert result['delivery_ratio'] < 1
    (delivered/name).write_bytes(b'corrupt')
    failed = summarize_native(reference, out, delivered, tmp_path/'summary.json')
    assert failed['complete_verified_receivers'] == 0
    assert failed['corrupted_deliveries'] == 1


def test_native_rejects_unintended_receiver(reference,tmp_path):
    out = tmp_path/'bad.csv'
    out.write_text('flow_id,receiver,complete_s,app_bytes,file\n1,RSU,20,50,test.bin\n')
    with pytest.raises(ValueError, match='bad native trace'):
        summarize_native(reference, out,tmp_path,tmp_path/'out.json')


def test_no_installed_radio_claim(capsys):
    assert main(['check']) == 0
    report = json.loads(capsys.readouterr().out)
    assert 'native_experiment_ready' in report
    assert report['native_experiment_ready'] is False


def test_negative_invalid_configs(tmp_path):
    with pytest.raises(ValueError):
        make_sumo_inputs(tmp_path,3)
    with pytest.raises(ValueError):
        collect_reference_traffic(tmp_path/'x', n_vehicles=8,
                                  evidence_mode='unknown')
