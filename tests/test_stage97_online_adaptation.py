"""Stage97 P0/P1 tests, never claim results from fake ns-3 packets."""
from __future__ import annotations
import csv
import json
import shutil
import subprocess
from pathlib import Path
import pytest
from macc_platoon.stage97.prepare import prepare,validate
from macc_platoon.stage97.selector import History,select
from macc_platoon.stage97.cli import run,MODES,sources
from macc_platoon.stage97.verify import audit,decode,require

MOBILITY=Path(__file__).resolve().parents[1]/'examples'/'sumo_1.27.0_20vehicles_mobility.csv'

@pytest.fixture
def prepared(tmp_path):
    p=tmp_path/'inputs';prepare(MOBILITY,p,seed=1)
    return p

def test_stage97_outputs_one_initial_role_not_future(prepared):
    meta=validate(prepared,MOBILITY)
    assert meta['initial_members']==['V006','V007','V008','V009']
    assert sorted(x.name for x in prepared.glob('*.csv'))==sorted([
       'initial_roles.csv','states.csv','schedule_burst.csv',
       'schedule_spread.csv','test_only_keys.csv','public_keys.csv'])
    assert meta['rounds']==4 and meta['quorum']==3 and meta['fault_budget']==1
    assert not (prepared/'rounds.csv').exists()

def test_stage97_no_future_role_or_qc_inputs(prepared):
    for f in prepared.iterdir():
        assert not any(s in f.name for s in ['proposal','vote','qc','future_roles'])
    # Even if someone introduces a future-role oracle into the input folder,
    # the validator fails closed.
    (prepared/'rounds.csv').write_text('malicious future roles')
    with pytest.raises(ValueError,match='future roles'):
        validate(prepared,MOBILITY)

def test_stage97_tampered_initial_config_rejected(prepared):
    file=prepared/'initial_roles.csv';p=file.read_text().replace('V006','V001')
    file.write_text(p)
    with pytest.raises(ValueError,match='tampered'):
        validate(prepared,MOBILITY)

def test_stage97_tampered_mobility_rejected(prepared,tmp_path):
    dst=tmp_path/'different_mobility.csv'
    dst.write_bytes(MOBILITY.read_bytes()+b'\n')
    with pytest.raises(ValueError,match='mobility hash'):
        validate(prepared,dst)

def test_stage97_selector_stable_hysteresis():
    c=(6,7,8,9);h={}
    for uid in c:
        h[uid]=History(opportunities=3,received=3,proposals=3,
           sample=(1000,49000,200,0,True))
    assert select(c,6,h,1500,500,2,'fixed')[0]==6
    assert select(c,6,h,1500,500,2,'cost')[0]==6
    h[6].sample=(1000,20000,200,0,True)
    h[7].sample=(1000,50000,200,0,True)
    assert select(c,6,h,1500,500,2,'score')[0]==7
    assert select(c,6,h,1500,500,2,'cost',rounds_since_switch=1)[0]==6
    assert select(c,6,h,1500,500,2,'cost',rounds_since_switch=3)[0]==7

def test_stage97_selector_no_oracle_missing_feedback():
    c=(6,7,8,9)
    h={6:History(opportunities=3,received=3,proposals=3,sample=(1000,50000,200,0,True))}
    assert select(c,6,h,1500,500,2,'score')[0]==6
    assert select(c,6,h,1500,500,2,'cost',rounds_since_switch=3)[0]==6

def test_stage97_scheme_wire_fields_not_text():
    native=sources()[0].read_text()
    assert 'std::to_string(r.policy.view)' in native
    assert 'std::to_string(std::llround(r.start*1000))' in native
    body=native[native.index('M::Bytes configuration('):native.index('void load_rounds(')]
    assert 'g_scheme' not in body and 'P97' in body

def test_stage97_online_configuration_requires_real_ack_and_activation():
    native=sources()[0].read_text()
    assert 'configAcks.size()>=rd.quorum' in native
    assert 'x.installed.count(uid)' in native
    assert 'g_feedback[previous].find(uid)' in native
    assert 'g_rounds[0]' in native
    assert 'm.kind==M::LINK_FEEDBACK' in native
    assert 'choose_next(previous+1)' not in native

def test_stage97_protocol_never_consults_expected_truth():
    code=sources()[1].read_text()
    body=code[code.index('inline void check_state('):code.index('inline std::vector<Bytes> proposal_parts(')]
    assert 'expected.at(' not in body
    assert 'sum+=std::stoll(unstr(m.body).at(3))' in body
    assert '(void)trace;' in body
    assert 'b[2]==\'7\'&&b[3]==\'C\'&&b[4]==2' in code

def test_stage97_native_not_faked_when_ns3_missing(prepared,tmp_path):
    bad=tmp_path/'nonexistent_ns3'
    out=tmp_path/'failed'
    with pytest.raises(Exception):
        run(bad,prepared,MOBILITY,out,mode='cost')
    failed=json.loads((out/'native'/'failure.json').read_text())
    assert failed['native_result_claimed'] is False
    assert not (out/'study_result.json').exists()

def test_stage97_incomplete_native_audit_rejected(prepared,tmp_path):
    fake=tmp_path/'fake_radio'
    fake.mkdir()
    (fake/'native_run.json').write_text(json.dumps({'stage95_scheme':'cost',
        'stage97_online_control':True}))
    with pytest.raises((FileNotFoundError,ValueError)):
        audit(prepared,MOBILITY,fake)

@pytest.mark.skipif(shutil.which('g++') is None,reason='needs C++17 compiler/OpenSSL headers')
def test_stage97_native_core_honest_signed_payload_not_sumotruth(prepared,tmp_path):
    root=Path(__file__).resolve().parents[1]
    exe=tmp_path/'stage97_core'
    result=subprocess.run(['g++','-std=c++17','-Wall','-Wextra',
       str(root/'tests/stage97_core_harness.cc'),'-ldl','-o',str(exe)],
       capture_output=True,text=True)
    if result.returncode and 'openssl' in result.stderr.lower():
        pytest.skip('OpenSSL development headers unavailable')
    assert result.returncode==0,result.stderr
    test=subprocess.run([str(exe),str(prepared/'test_only_keys.csv'),str(prepared/'states.csv')],
                        capture_output=True,text=True)
    assert test.returncode==0,test.stderr
    assert 'SOURCE_PAYLOAD' in test.stdout

@pytest.mark.skipif(shutil.which('g++') is None,reason='needs C++17 compiler')
def test_stage97_selector_native_cpp_compiles_and_runs(tmp_path):
    root=Path(__file__).resolve().parents[1]
    harness=tmp_path/'test.cc';harness.write_text(f'''
#include "{(root/'src/macc_platoon/stage97/selector97.hpp').as_posix()}"
#include <cassert>
int main(){{using namespace macc97select;std::vector<uint8_t> c={{6,7,8,9}};
std::map<uint8_t,History> h;for(int u:c){{auto &x=h[u];x.received=3;x.opportunities=3;
x.proposals=3;x.latest.uid=u;x.latest.sampleMs=1000;x.latest.xCm=49000;x.hasLatest=true;}}
assert(!select(c,6,h,1500,500,2,"cost").switched);
h[6].latest.xCm=20000;h[7].latest.xCm=50000;
assert(select(c,6,h,1500,500,2,"score").chosen==7);
assert(select(c,6,h,1500,500,2,"cost",1).chosen==6);
assert(select(c,6,h,1500,500,2,"cost",3).chosen==7);}}
''')
    exe=tmp_path/'exe'
    build=subprocess.run(['g++','-std=c++17','-Wall','-Wextra','-Werror',str(harness),'-o',str(exe)],capture_output=True,text=True)
    assert build.returncode==0,build.stderr
    assert subprocess.run([str(exe)],capture_output=True).returncode==0

def test_stage97_auditor_enforces_activation_for_each_state():
    """Fail closed if a state is received from a vehicle without activation."""
    code=Path(__file__).resolve().parents[1]/'src/macc_platoon/stage97/verify.py'
    text=code.read_text()
    assert "require(m.sender in installed,'state received from node without activation')" in text
    assert "if False else None" not in text


def test_stage97_nack_timers_never_make_active_leader_request_itself():
    native=sources()[0].read_text()
    body=native[native.index('void issue_nack('):native.index('void flush_retry(')]
    assert 'member==x.policy.leader' in body
