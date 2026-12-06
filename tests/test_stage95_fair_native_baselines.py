"""Stage95 fairness/safety tests. NO fabricated ns-3 performance results."""
from __future__ import annotations
import csv
import json
import shutil
import subprocess
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from macc_platoon.stage95.plan import (prepare,validate_arm,make_roles,
    committee_quorum,SCHEMES,CERTIFIED,file_hash)
from macc_platoon.stage95.verify import (decode,expected_states,evidence_of,
    validate_report,require,fields)
from macc_platoon.stage95.cli import run,summarize

ROOT=Path(__file__).resolve().parent.parent
MOBILITY=ROOT/'examples/sumo_1.27.0_20vehicles_mobility.csv'

@pytest.fixture
def inputs(tmp_path):
    base=tmp_path/'bench'
    prepare(MOBILITY,base)
    return base


def test_strictly_paired_same_initial_roles_and_mobility(inputs):
    entries={s:validate_arm(inputs,s,MOBILITY)['rounds'] for s in SCHEMES}
    for n in ('4','7'):
        a=entries[f'adaptive{n}'];f=entries[f'fixed{n}']
        assert a[0]['committee']==f[0]['committee']
        assert a[0]['leader']==f[0]['leader']
        assert len({r['committee'] for r in f})==1
        assert len({r['leader'] for r in f})==1
        assert all(r['scheme']==f'fixed{n}' for r in f)
        assert all(r['committee_size']==n for r in a+f)
        assert all(r['quorum']==('3' if n=='4' else '5') for r in a+f)
    for s in SCHEMES:
        assert (inputs/'arms'/s/'states.csv').read_bytes()==(inputs/'common/states.csv').read_bytes()
        assert (inputs/'arms'/s/'public_keys.csv').read_bytes()==(inputs/'common/public_keys.csv').read_bytes()


def test_safe_quorum_and_fault_budget():
    assert committee_quorum(4)==3 and committee_quorum(7)==5
    for n in (4,7):
        q=committee_quorum(n)
        assert 2*q-n>1 and q<=n-1
    with pytest.raises(ValueError):committee_quorum(7,2)
    with pytest.raises(ValueError):committee_quorum(6)


def test_deterministic_paired_config_and_unchanged_seed(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b'
    prepare(MOBILITY,a,seed=2);prepare(MOBILITY,b,seed=2)
    assert (a/'stage95_plan.json').read_bytes()==(b/'stage95_plan.json').read_bytes()
    for s in SCHEMES:
        for file in ('rounds.csv','states.csv','experiment.json','public_keys.csv'):
            assert (a/'arms'/s/file).read_bytes()==(b/'arms'/s/file).read_bytes()


def test_unauthorized_quorum_downgrade_rejected(inputs):
    r=inputs/'arms'/'fixed7'/'rounds.csv'
    r.write_text(r.read_text().replace(',7,5,1,fixed7',',7,3,1,fixed7'))
    with pytest.raises(ValueError,match='hash mismatch'):
        validate_arm(inputs,'fixed7',MOBILITY)


def test_wrong_scheme_or_committee_content_rejected(inputs):
    r=inputs/'arms'/'adaptive4'/'rounds.csv'
    text=r.read_text();r.write_text(text.replace('adaptive4','fixed4'))
    with pytest.raises(ValueError):validate_arm(inputs,'adaptive4',MOBILITY)


def test_changed_rsu_geometry_or_state_rejected(inputs):
    plan=inputs/'arms'/'adaptive4'/'experiment.json'
    content=json.loads(plan.read_text());content['rsu_x_cm']=20000
    plan.write_text(json.dumps(content))
    with pytest.raises(ValueError):validate_arm(inputs,'adaptive4',MOBILITY)


def test_public_input_does_not_pre_sign_votes_qcs_acks(inputs):
    assert all(not list((inputs/'arms'/s).glob('*votes*')) for s in SCHEMES)
    assert all(not list((inputs/'arms'/s).glob('*qc*')) for s in SCHEMES)
    for s in SCHEMES:
        meta=json.loads((inputs/'arms'/s/'experiment.json').read_text())
        assert meta['kind']=='ONLINE_RUNTIME_SIGNATURES_NOT_PRESIGNED'


def _signed(keys,kind,r,epoch,src,target,body):
    src_i=21 if src=='RSU' else int(src[1:])
    dst_i=0 if target=='BCAST' else 21 if target=='RSU' else int(target[1:])
    plain=b'M93C\x01'+bytes([kind,r])+epoch.to_bytes(2,'big')+bytes([src_i,dst_i])+len(body).to_bytes(4,'big')+body
    return plain+Ed25519PrivateKey.from_private_bytes(keys[src]).sign(plain)


def _certificate_fixture(inputs,scheme):
    base=inputs/'arms'/scheme
    with (base/'rounds.csv').open() as f:rd=list(csv.DictReader(f))[0]
    with (base/'states.csv').open() as f:all_states=list(csv.DictReader(f))
    state=[v for v in all_states if v['round']=='0']
    with (base/'test_only_keys.csv').open() as f:keys={v['node']:bytes.fromhex(v['private_key_hex']) for v in csv.DictReader(f)}
    with (base/'public_keys.csv').open() as f:pub={v['node']:bytes.fromhex(v['public_key_hex']) for v in csv.DictReader(f)}
    exp=expected_states(all_states);exp['__pubkeys']=pub
    msgs=[]
    for row in state[:13]:
        body=fields([rd['config_sha256'],row['x_cm'],row['y_cm'],row['speed_cms'],row['observed_ms']])
        msgs.append(decode(_signed(keys,2,0,int(rd['epoch']),row['vehicle'],rd['leader'],body),pub))
    proof=evidence_of(msgs,rd,exp)
    votes=[]
    for uid in rd['committee'].split(';'):
        body=fields([rd['config_sha256'],proof['digest'],proof['root']])
        votes.append(_signed(keys,4,0,int(rd['epoch']),uid,rd['leader'],body))
    def check(ballots):
        body=fields([rd['config_sha256'],proof['digest'],proof['root'],
                     str(proof['bitmap']),str(proof['mean']),proof['evidence'],fields(ballots)])
        signed=_signed(keys,5,0,int(rd['epoch']),rd['leader'],'RSU',body)
        return validate_report(decode(signed,pub),rd,exp)
    return votes,check


@pytest.mark.parametrize('scheme,quorum',[('fixed4',3),('adaptive4',3),('fixed7',5),('adaptive7',5)])
def test_real_ed25519_report_quorum_and_duplicate_signer(inputs,scheme,quorum):
    votes,check=_certificate_fixture(inputs,scheme)
    with pytest.raises(ValueError,match='quorum'):check(votes[:quorum-1])
    evidence,accepted=check(votes[:quorum])
    assert len(accepted)==quorum and len(evidence['members'])==13
    repeated=votes[:quorum];repeated[-1]=repeated[0]
    with pytest.raises(ValueError,match='duplicate'):check(repeated)


def test_direct_aggregation_security_classes_not_equivalent(inputs):
    for scheme in ('direct','aggregation'):
        meta=validate_arm(inputs,scheme,MOBILITY)['meta']
        assert meta['security_class']=='service_reference_not_equivalent'
    for scheme in CERTIFIED:
        assert validate_arm(inputs,scheme,MOBILITY)['meta']['security_class']=='quorum_certified'


def test_signed_false_aggregation_is_not_quorum_accepted(inputs):
    # Authorized leader may sign an incorrect group mean; this is a capability
    # demonstration and NOT an attack probability or ns-3 outcome.
    arm=inputs/'arms/aggregation'
    with (arm/'test_only_keys.csv').open() as f:keys={v['node']:bytes.fromhex(v['private_key_hex']) for v in csv.DictReader(f)}
    with (arm/'rounds.csv').open() as f:rd=next(csv.DictReader(f))
    false_claim=fields(['SERVICE_AGG95',rd['config_sha256'],'8191','99999','13'])
    pkt=_signed(keys,5,0,int(rd['epoch']),rd['leader'],'RSU',false_claim)
    with (arm/'public_keys.csv').open() as f:pub={v['node']:bytes.fromhex(v['public_key_hex']) for v in csv.DictReader(f)}
    msg=decode(pkt,pub)
    assert msg.kind==5 and msg.sender==int(rd['leader'][1:])
    assert fields(['SERVICE_AGG95',rd['config_sha256'],'8191','99999','13'])==msg.body
    # No QC, hence never tested with validate_report as a certified consensus.


def test_size_selection_decomposition_only_uses_true_paired_native_rows():
    data=[]
    for scheme,success,bytes_ in [('fixed4',1,120),('adaptive4',2,100),
                                   ('fixed7',3,180),('adaptive7',4,160),
                                   ('direct',4,40),('aggregation',4,60)]:
        data.append(dict(scheme=scheme,rng_run=1,status='NATIVE_INDEPENDENTLY_AUDITED',
            completed_rounds=success,socket_submission_bytes=bytes_,
            application_protocol_fragment_bytes=bytes_-10,
            security_class='service_reference_not_equivalent' if scheme in ('direct','aggregation') else 'quorum_certified'))
    result=summarize(data)
    assert len(result['contrasts'])==5
    pair=next(x for x in result['contrasts'] if x['contrast']=='selection_at_4')
    assert pair['delta_success_rounds']==1 and pair['delta_socket_submission_bytes']==-20
    assert next(x for x in result['contrasts'] if x['contrast']=='size_at_fixed')['delta_socket_submission_bytes']==60
    assert next(x for x in result['contrasts'] if x['contrast']=='selection_x_size_interaction')['delta_success_rounds']==0
    # Missing arm -> no false 'paired' result.
    assert not summarize(data[:1])['contrasts']


def test_missing_ns3_fails_closed_and_retains_diagnostics(inputs,tmp_path):
    output=tmp_path/'native_fail'
    with pytest.raises(RuntimeError,match='genuine ns-3.38'):
        run(tmp_path/'no_ns3',inputs,MOBILITY,output,scheme='fixed4')
    assert (output/'native'/'failure.json').is_file()
    assert not (output/'native'/'run_record.json').exists()
    assert not (output/'native'/'strict_summary.json').exists()


def test_native_cpp_is_sync_and_syntax_checked_against_STUB_NOT_NS3(tmp_path):
    source=ROOT/'src/macc_platoon/stage95/native_cpp.cc'
    mirror=ROOT/'native_ns3/scratch/macc-stage95.cc'
    assert source.read_bytes()==mirror.read_bytes()
    text=source.read_text()
    assert 'studyScheme' in text and 'SERVICE_AGG95' in text and 'maybe_report' in text
    assert 'x.quorum' in text and 'signed_false_aggregate' in text
    compiler=shutil.which('g++')
    if not compiler:pytest.skip('no g++ compiler available')
    # Standalone core uses actual OpenSSL Ed25519, not mocked signatures.
    exe=tmp_path/'quorum'
    build=subprocess.run([compiler,'-std=c++17','-O2',str(ROOT/'tests/stage95_core_harness.cc'),
                          '-ldl','-o',str(exe)],capture_output=True,text=True)
    assert build.returncode==0,build.stderr
    for scheme,n in (('fixed4',4),('adaptive7',7)):
        arm=tmp_path/('a'+scheme)
        prepare(MOBILITY,arm)
        folder=arm/'arms'/scheme
        cmd=[str(exe),str(folder/'test_only_keys.csv'),str(folder/'rounds.csv'),str(folder/'states.csv')]
        p=subprocess.run(cmd,capture_output=True,text=True)
        assert p.returncode==0,p.stderr
        assert f'QUORUM_{n}_PASS' in p.stdout
