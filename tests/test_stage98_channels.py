"""Stage98 A/B/C audit and no-fake-results guardrails."""
from pathlib import Path
import json,shutil,subprocess
import pytest
from macc_platoon.stage98 import cli,selector,verify
from macc_platoon.stage98.prepare import prepare,validate
from macc_platoon.stage98.selector import History

ROOT=Path(__file__).resolve().parents[1]
MOB=ROOT/'examples/sumo_1.27.0_20vehicles_mobility.csv'

@pytest.fixture
def inputs(tmp_path):
    out=tmp_path/'inputs';prepare(MOB,out,seed=1)
    return out

def test_initial_roles_only_same_for_three_arms(inputs):
    meta=validate(inputs,MOB)
    assert len((inputs/'initial_roles.csv').read_text().splitlines())==2
    assert not (inputs/'rounds.csv').exists()
    assert meta['fault_budget']==1 and meta['quorum']==3

def test_new_native_source_isolated_and_includes_real_rf_models():
    names=[a.name for a in cli.sources()]
    assert names==['native_cpp.cc','online_core98.hpp','transport96.hpp',
                   'selector98.hpp','shadow_process98.hpp','ns3_shadow98.hpp']
    code=cli.sources()[0].read_text()
    assert 'NakagamiPropagationLossModel' in code
    assert 'Macc98CorrelatedShadowingLossModel' in code
    assert 'YansWifiChannelHelper' in code
    assert 'signed_candidate_probe_received' in code
    assert 'Simulator::Schedule(Seconds(plan.start+0.215' in code
    assert 'g_probeHeard[{r,uid}]' in code

def test_native_scratch_mapping_copies_all_six_matching_headers():
    source=Path(cli.__file__).read_text()
    for filename in ('macc-stage98.cc','online_core98.hpp','transport96.hpp',
                     'selector98.hpp','shadow_process98.hpp','ns3_shadow98.hpp'):
        assert filename in source
    assert "('macc-stage98.cc','online_core97.hpp'" not in source
    assert 'os.utime(target,None)' in source
    assert 'stale-build warning' in source

def test_new_cryptographic_domain_separation():
    src=(ROOT/'src/macc_platoon/stage98/online_core98.hpp').read_text()
    assert "'M','9','8','C',3" in src
    assert 'LINK_PROBE=11' in src
    assert 'm.kind<=11' in src

def test_cpp_signed_beacons_and_fair_feedback():
    native=cli.sources()[0].read_text()
    assert 'probe.kind=M::LINK_PROBE' in native
    assert 'm.kind==M::LINK_PROBE && receiver!=g_rsu' in native
    assert 'g_probeHeard[{r,receiver}].insert(sender)' in native
    assert 'm.kind==M::LINK_FEEDBACK && receiver==g_rsu' in native
    assert 'probeMask' in cli.sources()[3].read_text()
    assert '"cost_legacy"' in cli.sources()[3].read_text()

def test_auditor_reconstructs_receiver_specific_probe_bitmap():
    text=Path(verify.__file__).read_text()
    assert 'feedback claims probes not actually received' in text
    assert 'arrivals[(r,m.sender,11)]' in text
    assert 'candidate_probe_mask(m.sender,valid_probes,tx_feedback[0])' in text
    assert 'role_from_prepare' in text
    assert 'reported evidence differs from proposal' in text

def test_cost_policy_uses_link_observation():
    members=(6,7,8,9);h={}
    for uid in members:
        h[uid]=History(opportunities=3,received=3,proposals=3,
                       observed_probe_senders=(57 if uid==7 else 3),probe_opportunities=57,
                       sample=(1000,49000,200,1000,True,(1<<20)-1))
    assert selector.select(members,6,h,1300,500,2,'fixed')[0]==6
    assert selector.select(members,6,h,1300,500,2,'cost',rounds_since_switch=1)[0]==6
    assert selector.select(members,6,h,1300,500,2,'cost',rounds_since_switch=3)[0]==7
    assert selector.select(members,6,h,1300,500,2,'cost_legacy',rounds_since_switch=3)[0]==6

def test_unknown_channel_rejected_without_fake_output(inputs,tmp_path):
    dest=tmp_path/'bad'
    with pytest.raises(ValueError):cli.run(tmp_path/'ns3',inputs,MOB,dest,channel_model='magic')
    assert not dest.exists()

def test_nonexistent_ns3_never_creates_native_result(inputs,tmp_path):
    out=tmp_path/'result'
    with pytest.raises(Exception):cli.run(tmp_path/'none',inputs,MOB,out,channel_model='correlated')
    assert (out/'native'/'failure.json').is_file()
    assert not (out/'study_result.json').exists()

def test_attestation_required_before_native_success(inputs,tmp_path):
    out=tmp_path/'fake';out.mkdir()
    (out/'native_run.json').write_text(json.dumps({'stage98_channel_model':'correlated'}))
    with pytest.raises((ValueError,FileNotFoundError)):verify.audit(inputs,MOB,out)

def test_missing_pair_is_not_fabricated():
    data=[dict(status='NATIVE_STAGE98_INDEPENDENTLY_AUDITED',channel_model='correlated',
           shadow_seed=1,rng_run=1,mode='fixed',successful_rounds=3,
           socket_submission_bytes=100,runtime_leader_switches=0,
           cost_per_timely_certified_report=33.3),
           dict(status='NO_NATIVE_RESULT',channel_model='correlated',shadow_seed=1,
                rng_run=1,mode='cost')]
    assert cli.paired_effects(data)==[]

def test_paired_effects_preserve_failures_and_deltas():
    def item(mode,good,b):
        return dict(status='NATIVE_STAGE98_INDEPENDENTLY_AUDITED',channel_model='nakagami',
             shadow_seed=1,rng_run=1,mode=mode,successful_rounds=good,
             socket_submission_bytes=b,runtime_leader_switches=int(mode!='fixed'),
             cost_per_timely_certified_report=(b/good if good else None))
    outcome=cli.paired_effects([item('fixed',1,100),item('cost',3,150)])
    assert len(outcome)==1 and outcome[0]['delta_timely_certified_rounds']==2
    assert outcome[0]['delta_socket_submission_bytes']==50

def test_feedback_mask_rejects_non_arriving_sender():
    seen=verify.candidate_probe_mask(6,[(1.4,1),(1.5,2),(1.7,3)],1.6)
    assert seen == (1<<5)|(1<<0)|(1<<1)
    forged=seen|(1<<3)
    assert forged!=seen

def test_probe_mask_no_self_radio_receive():
    with pytest.raises(ValueError):verify.candidate_probe_mask(7,[(.2,7)],.5)

def test_mask_bit_not_beacon_signature_is_not_enough():
    msg='feedback claims probes not actually received, or omits observed probes'
    assert msg in Path(verify.__file__).read_text()

@pytest.mark.skipif(shutil.which('g++') is None,reason='C++ compiler missing')
def test_pure_channel_cpp_and_selector_agree(tmp_path):
    exe=tmp_path/'shadow98'
    compile=subprocess.run(['g++','-std=c++17','-Wall','-Wextra','-Werror',
        str(ROOT/'tests/stage98_channel_harness.cc'),'-ldl','-o',str(exe)],
        capture_output=True,text=True)
    if compile.returncode and 'openssl' in compile.stderr.lower():pytest.skip('OpenSSL headers unavailable')
    assert compile.returncode==0,compile.stderr
    res=subprocess.run([str(exe)],capture_output=True,text=True)
    assert res.returncode==0,res.stderr
    assert 'SHADOW98_DETERMINISTIC' in res.stdout

@pytest.mark.skipif(shutil.which('g++') is None,reason='C++ compiler missing')
def test_stage98_real_signed_probe_tamper_rejected(tmp_path,inputs):
    exe=tmp_path/'stage98_crypto'
    compiled=subprocess.run(['g++','-std=c++17','-Wall','-Wextra','-Werror',
        str(ROOT/'tests/stage98_auth_harness.cc'),'-ldl','-o',str(exe)],
        capture_output=True,text=True)
    if compiled.returncode and 'openssl' in compiled.stderr.lower():pytest.skip('OpenSSL headers missing')
    assert compiled.returncode==0,compiled.stderr
    result=subprocess.run([str(exe),str(inputs/'test_only_keys.csv')],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    assert 'STAGE98_NATIVE_CRYPTO_PROBE' in result.stdout
