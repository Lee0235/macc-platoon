"""Stage982 correctness, semantic-unification, and fail-closed provenance tests."""
from __future__ import annotations
import csv
import json
import os
import subprocess
from pathlib import Path
from shutil import which
import pytest
from macc_platoon.stage982 import opportunity, feedback, predict, diagnostics, cli
from macc_platoon.stage982.selector import History, select_detailed


def test_local_leader_proposal_not_mistaken_for_lost_radio():
    assert feedback.accepted_proposal(reporter=10,leader=10,feedback_tx_s=1.330,
           proposal_tx_s=1.080,local_vote_times=(1.080,),verified_radio_proposal_times=())


@pytest.mark.parametrize('local_times,proposal_tx,expected',[
    ((),1.08,False), ((1.40,),1.08,False), ((1.05,),1.34,False),
    ((1.08,),1.08,True), ((),None,False)])
def test_leader_feedback_cannot_claim_unsigned_proposal(local_times,proposal_tx,expected):
    assert feedback.accepted_proposal(reporter=10,leader=10,feedback_tx_s=1.33,
        proposal_tx_s=proposal_tx,local_vote_times=local_times)==expected


@pytest.mark.parametrize('air_times,expected',[((),False),((1.07,),False),((1.09,),True),
                                                 ((1.34,),False),((1.08,),True)])
def test_nonleader_requires_verified_ota_evidence_before_feedback(air_times,expected):
    assert feedback.accepted_proposal(reporter=12,leader=10,feedback_tx_s=1.33,
           proposal_tx_s=1.08,verified_radio_proposal_times=air_times)==expected


def test_same_candidate_probe_schedule_is_used_online_and_offline():
    assert feedback.probe_feature(11)==dict(scheduled_ratio=11/19,beta_smoothed=12/21)
    # Physical sent count of 11 is only a diagnostic, NOT a live selector denominator.
    assert feedback.probe_feature(11)['scheduled_ratio']!=11/11
    for n in (0,19):assert 0<=feedback.probe_feature(n)['scheduled_ratio']<=1
    for n in (-1,20):
        with pytest.raises(ValueError):feedback.probe_feature(n)


def synthetic_arms(*,failure_higher_coverage=True):
    committee=['V009','V010','V011','V012']
    index={'trajectories':[{'tag':'t001','initial_leader':'V010','initial_members':committee}]}
    arms=[]
    for member in committee:
        t=1 if member=='V012' else 0
        # One failed, high coverage candidate must lose to a timely lower coverage.
        coverage=13 if t else (20 if failure_higher_coverage else 11)
        arms.append(dict(work_point='W1',trajectory='t001',candidate=member,
            status='NATIVE_STAGE981_FORCED_AUDITED',states='13|13|13|'+str(coverage),
            timely='1|1|1|'+str(t),ack_ms='99|99|99|'+('105' if t else ''),
            socket_bytes='50000',arm_dir='/nonexistent'))
    return arms,index


def test_feasible_oracle_prioritizes_timely_report_over_state_count():
    arms,index=synthetic_arms()
    result=opportunity.analyse(arms,index)
    assert result['rounds'][3]['oracle']=='V012'
    assert result['rounds'][3]['oracle_timely']==1
    assert result['per_work_point']['W1']['salvageable_legal_rounds']==1


def test_invalid_noncommittee_or_unverified_arm_cannot_enter_oracle():
    arms,index=synthetic_arms()
    arms[0]['candidate']='V005'
    with pytest.raises(ValueError,match='non-committee'):
        opportunity.analyse(arms,index)
    arms,index=synthetic_arms()
    arms[0]['status']='NO_NATIVE_RESULT'
    with pytest.raises(ValueError,match='unverified'):
        opportunity.analyse(arms,index)


def test_python_selector_supports_calibrated_gate_without_hardcoded_W1_winner():
    hist={k:History(opportunities=2,received=2,proposals=2,
                    observed_probe_senders=(10 if k==10 else 19),
                    probe_opportunities=19,
                    sample=(1000,50000,200,2000,True,1<<(k-1)))
          for k in (9,10,11,12)}
    stayed=select_detailed((9,10,11,12),10,hist,1200,500,2,'cost',
            rounds_since_switch=3,switch_bytes=100000,observed_gain_multiplier_bytes=24000)
    assert stayed.chosen==10 and stayed.best_gain_bytes>=0
    lower=select_detailed((9,10,11,12),10,hist,1200,500,2,'cost',
            rounds_since_switch=3,switch_bytes=0,hysteresis_bytes=0,
            observed_gain_multiplier_bytes=24000)
    assert lower.chosen!=10 and lower.blocked_by=='switched'
    assert stayed.best_uid==lower.best_uid


def test_no_fake_native_success_without_real_ns3(tmp_path):
    with pytest.raises(Exception):cli.run(tmp_path/'no_ns3',tmp_path/'no_inputs',
                                        tmp_path/'no_mobility',tmp_path/'out')
    assert (tmp_path/'out/native/failure.json').is_file()


def test_ns3_scratch_copies_are_byte_identical_to_the_packaged_sources():
    """Two on-disk copies of the native program must never drift apart.

    `native_ns3/scratch/` is what ns-3 actually builds; `src/macc_platoon/stage982/`
    is what the run record hashes. Editing one and not the other produces a run
    whose provenance points at code that never executed, and no other test in
    the suite would notice.
    """
    root=Path(__file__).parents[1]
    pairs=[('src/macc_platoon/stage982/native_cpp.cc','native_ns3/scratch/macc-stage982.cc'),
           ('src/macc_platoon/stage982/selector982.hpp','native_ns3/scratch/selector982.hpp')]
    for packaged,scratch in pairs:
        assert (root/scratch).read_bytes()==(root/packaged).read_bytes(), \
            f'{scratch} has drifted from {packaged}'


def test_stage982_sources_retained_separately_from_stage98():
    names={p.name for p in cli.sources()}
    assert names=={'native_cpp.cc','online_core98.hpp','transport96.hpp',
                   'selector982.hpp','shadow_process98.hpp','ns3_shadow98.hpp'}
    code=next(p.read_text() for p in cli.sources() if p.name=='native_cpp.cc')
    assert 'leader_local_proposal_authenticated' in code
    assert 'const unsigned opportunities=19;' in code
    assert 'stage982_leader_feedback_semantics' in code
    assert 'selectorSwitchBytes' in code


def test_new_run_uses_distinct_native_program_and_provenance():
    code=Path(cli.__file__).read_text()
    assert "'macc-stage982'" in code
    assert "'scratch/macc-stage982'" in code
    assert "'macc_stage982_run_v1'" in code
    assert "'NATIVE_STAGE982_INDEPENDENTLY_AUDITED'" in code


def test_stage981_existing_audit_is_not_rewritten():
    root=Path(__file__).parents[1]/'src/macc_platoon/stage981'
    assert (root/'opportunity.py').is_file()
    # Source-level provenance should remain distinct; no schema alias.
    assert 'stage982_feasible_timely_oracle_v1' not in (root/'opportunity.py').read_text()


def test_native_header_cpp_replay_consistency(tmp_path):
    if not which('g++'):pytest.skip('g++ unavailable')
    header=next(p for p in cli.sources() if p.name=='selector982.hpp')
    snippet='''#include "selector982.hpp"
#include <cassert>
int main(){using namespace macc98select;
 std::map<uint8_t,History> h;
 for(uint8_t u=9;u<=12;u++){
   History x;x.opportunities=2;x.received=2;x.proposals=2;
   x.probeOpportunities=19;x.observedProbeSenders=(u==10?10:19);
   x.hasLatest=true;x.latest.uid=u;x.latest.sampleMs=1000;
   x.latest.xCm=50000;x.latest.yCm=200;x.latest.speedCms=2000;h[u]=x;
 }
 auto stay=select({9,10,11,12},10,h,1200,500,2,"cost",3,100000,12000,0,24000);
 assert(stay.chosen==10);
 auto swap=select({9,10,11,12},10,h,1200,500,2,"cost",3,0,12000,0,24000);
 assert(swap.chosen!=10);
 auto fixed=select({9,10,11,12},10,h,1200,500,2,"fixed",3,0,12000,0,24000);
 assert(fixed.chosen==10);
 return 0;}
'''
    src=tmp_path/'harness.cc';src.write_text(snippet)
    output=tmp_path/'harness'
    subprocess.run(['g++','-std=c++17','-Wall','-Wextra','-Werror','-I',str(header.parent),
                    str(src),'-o',str(output)],check=True,capture_output=True,text=True)
    subprocess.run([str(output)],check=True)


def test_calibration_does_not_double_charge_warmed_committee(tmp_path):
    from macc_platoon.stage982.calibration import derive
    file=tmp_path/'training.json'
    file.write_text(json.dumps(dict(marginal_control_bytes_mean=0,
         l2_enable=dict(enabling_cost_bytes=864))))
    committee=derive(file,preflight_arp_fanout='committee',training_id='TRAIN_NEW_SUMO_001')
    leader=derive(file,preflight_arp_fanout='leader',training_id='TRAIN_NEW_SUMO_001')
    assert committee['suggested_selector_switch_bytes']==0
    assert leader['suggested_selector_switch_bytes']==864
    assert committee['initial_committee_warm_extra_bytes']==864
    assert 'lower bound' in committee['limitations']


def test_calibration_rejects_ambiguous_or_missing_training_measurement(tmp_path):
    from macc_platoon.stage982.calibration import derive
    p=tmp_path/'not_cost.json';p.write_text('{}')
    with pytest.raises(ValueError,match='must supply'):
        derive(p,preflight_arp_fanout='committee',training_id='train')
    with pytest.raises(ValueError,match='mandatory'):
        derive(p,preflight_arp_fanout='committee',training_id='')


def test_stage982_offline_probe_feature_is_cumulative_not_full_information():
    source=Path(predict.__file__).read_text()
    assert 'rx_feedback' in source and 'next_decision' in source
    assert 'total_received' in source and 'feedback_rounds' in source
    assert '(total_received+1)/(19*feedback_rounds+2)' in source
    assert 'if time is None or time>next_decision' in source


def test_pooled_auc_names_its_own_work_point_confound():
    """A pooled AUC over three channel difficulties is not predictive power.

    The three work points occupy disjoint probe-ratio ranges and have different
    label rates by construction, so the pooled value mostly says "which work
    point is this". The summary must carry that warning next to the number,
    because it is the number a hurried reader quotes.
    """
    rows=[dict(work_point='W0',probe_ratio=0.95,probe_ratio_instant=0.95,
               probe_ratio_attempted=0.95,probe_heard=18,label=1,distance_m=50.0,
               coverage_radius_m=200.0),
          dict(work_point='W0',probe_ratio=0.90,probe_ratio_instant=0.90,
               probe_ratio_attempted=0.90,probe_heard=17,label=1,distance_m=60.0,
               coverage_radius_m=210.0),
          dict(work_point='W2',probe_ratio=0.45,probe_ratio_instant=0.45,
               probe_ratio_attempted=0.45,probe_heard=8,label=0,distance_m=300.0,
               coverage_radius_m=400.0),
          dict(work_point='W2',probe_ratio=0.40,probe_ratio_instant=0.40,
               probe_ratio_attempted=0.40,probe_heard=7,label=0,distance_m=320.0,
               coverage_radius_m=410.0)]
    stats=predict.analyse(rows)
    assert stats['auc_probe']==1.0
    text=stats['pooled_auc_confound']
    assert 'W0 0.900-0.950' in text and 'W2 0.400-0.450' in text
    assert 'do not overlap' in text and 'never quote the pooled' in text


def test_cli_pins_the_rng_stream_base_it_actually_passes(monkeypatch):
    """The native program supports assignStreams; the CLI must actually use it.

    Left at -1, ns-3 assigns streams in creation order, so adding one call
    re-maps every stream and two arms stop being comparable. The default has to
    be an explicit base (100, matching Stage 9.8.1) and an override must reach
    the launcher unchanged.
    """
    seen={}
    def fake(*args,**kwargs):
        seen.update(kwargs)
        return {'status':'STUB'}
    monkeypatch.setattr(cli,'run',fake)
    base=['run','--ns3-dir','/tmp/ns3','--input-dir','/tmp/in',
          '--mobility','/tmp/m.csv','--out-dir','/tmp/out']
    cli.main(base)
    assert seen['assign_streams']==100
    cli.main(base+['--assign-streams','250'])
    assert seen['assign_streams']==250


def test_legacy_flag_is_the_whole_behavioural_difference():
    """Stage 9.8's leader bit was always 0; everyone else's was the radio truth.

    g_proposalAccepted was only set on radio receipt (stage98:651) and a leader
    never receives its own broadcast, so the legacy fix is exactly this one
    predicate. Everything downstream (pProposal, delivery, score) inherits its
    behaviour from here.
    """
    from macc_platoon.stage982.replay import legacy_flag
    assert legacy_flag(True, sender_is_leader=True) is False   # the P0-A correction
    assert legacy_flag(False, sender_is_leader=True) is False
    assert legacy_flag(True, sender_is_leader=False) is True   # ordinary member, radio truth
    assert legacy_flag(False, sender_is_leader=False) is False


def test_replay_self_check_against_recorded_decision_log():
    """The corrected replay must reproduce the arm's own decision log exactly.

    Guarded by the arm existing on disk: the replay is evidence processing, so
    it runs wherever the evidence runs, and skips where it does not. If this
    test runs and the score deviates by more than 1e-6, the replay is wrong and
    no legacy-semantics claim may be built on it.
    """
    from pathlib import Path
    from macc_platoon.stage982.replay import replay_arm
    native = Path('results/stage982/native_W1/native')
    inputs = Path('results/stage981/inputs/t0258')
    if not (native / 'online_decisions.csv').is_file() or not inputs.is_dir():
        pytest.skip('recorded arm not present on this machine')
    r = replay_arm(native, inputs, semantics='corrected', mode='cost')
    assert r['self_check']['passed']
    assert all(not x['flipped'] for x in r['rounds'])


def test_replay_rejects_unknown_semantics():
    from macc_platoon.stage982.replay import replay_arm
    with pytest.raises(ValueError):
        replay_arm(Path('nowhere'), Path('nowhere'), semantics='drifted')


@pytest.fixture(scope='module')
def native_budget_fixture(tmp_path_factory):
    ns3_dir = os.environ.get('STAGE982_NS3_DIR')
    if not ns3_dir:
        pytest.skip('需要通过 STAGE982_NS3_DIR 指定真实 ns-3.38')
    ns3 = Path(ns3_dir)
    development = (Path(__file__).resolve().parents[1] / 'results/tmc_v3_evidence' /
                   'three_arm_development')
    inputs = development / 'inputs/faa52971f73b7f2e12cd'
    mobility = development / 'mobility/d39211ab416d9d18de39.csv'
    build = cli.build(ns3, tmp_path_factory.mktemp('stage982-build'))
    return ns3, inputs, mobility, build


def test_native_switch_request_budget_blocks_second_prepare(native_budget_fixture, tmp_path):
    from macc_platoon.stage982.verify import decode, strings

    ns3, inputs, mobility, build = native_budget_fixture
    # 四轮正式 cost 的驻留约束已经排除第二次请求；这里只用开发用消融检验额度。
    common = dict(build_info=build, mode='cost_no_residency', channel_model='nakagami',
                  nakagami_m=1.5, path_loss_exponent=2.8, rng_run=2, shadow_seed=2,
                  selector_switch_bytes=0, selector_hysteresis_bytes=0, dynamic_verify_count=True)
    uncapped = cli.run(ns3, inputs, mobility, tmp_path/'uncapped', **common)
    capped = cli.run(ns3, inputs, mobility, tmp_path/'capped', max_switch_requests=1, **common)
    assert uncapped['status'] == capped['status'] == 'NATIVE_STAGE982_INDEPENDENTLY_AUDITED'
    assert uncapped['runtime_leader_switches'] == 2
    assert capped['max_switch_requests'] == capped['online_switch_requests'] == 1
    assert capped['runtime_leader_switches'] == 1

    def rows(path):
        with path.open(newline='', encoding='utf8') as f:
            return list(csv.DictReader(f))

    pubkeys = {r['node']: bytes.fromhex(r['public_key_hex']) for r in rows(inputs/'public_keys.csv')}

    def signed_prepares(native):
        prepares = {}
        for row in rows(native/'tx_messages.csv'):
            if row['kind'] == '1':
                signed = decode((native/row['file']).read_bytes(), pubkeys)
                _, _, _, view, _, leader, *_ = strings(signed.body)
                assert signed.round not in prepares
                prepares[signed.round] = (leader, int(view))
        assert set(prepares) == {0, 1, 2, 3}
        return prepares

    capped_native, uncapped_native = (Path(run['native_dir']) for run in (capped, uncapped))
    kept = rows(capped_native/'online_decisions.csv')
    free = rows(uncapped_native/'online_decisions.csv')
    assert kept[:2] == free[:2]
    assert [(r['to_round'], r['switched'], r['blocked_by']) for r in kept] == [
        ('1', '1', 'switched'), ('2', '0', 'not_better'), ('3', '0', 'request_budget_exhausted')]
    assert free[2]['blocked_by'] == 'switched'
    assert kept[2]['old_leader'] == kept[2]['new_leader'] == free[2]['old_leader'] == 'V012'
    assert kept[2]['best_candidate'] == free[2]['best_candidate'] == free[2]['new_leader'] == 'V011'
    assert float(kept[2]['best_gain_bytes']) == float(free[2]['best_gain_bytes']) > 0
    assert float(kept[2]['estimated_gain_bytes']) == 0
    assert signed_prepares(capped_native) == {0: ('V010', 1), 1: ('V012', 2), 2: ('V012', 2), 3: ('V012', 2)}
    assert signed_prepares(uncapped_native) == {0: ('V010', 1), 1: ('V012', 2), 2: ('V012', 2), 3: ('V011', 3)}
