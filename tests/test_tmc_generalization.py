"""Additive generalization-driver tests. Test fixtures are NOT radio data."""
import json
from pathlib import Path
import sys
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'experiments'))
sys.path.insert(0,str(ROOT/'src'))
import tmc_generalization as g
import tmc_fcd_to_stage982 as fcd
v1=g.v1


def test_core_plan_and_inputs(tmp_path):
    p=g.make_plan(tmp_path/'plan')
    grouped=g.blocks(p)
    assert len(p['cases'])==128 and len(grouped)==16
    assert len({c['case_id'] for c in p['cases']})==128
    for block in grouped.values():
        f=block['F']; assert len(block)==8
        assert block['S']['leader_plan']==[f['initial_leader']]*3+[block['T']['leader_plan'][0]]
        assert block['T']['leader_plan']==[block['T']['leader_plan'][0]]*4
        assert all(block[a]['max_switch_requests']==1 for a in ('O1800','O200','P'))
        assert block['O1800']['gate']==1800 and block['O200']['gate']==200
        for c in block.values(): v1.verify_input(tmp_path/'plan',c)
    assert {c['params']['n'] for c in p['cases']}=={10,15,20}
    assert {c['params']['layout'] for c in p['cases']}=={'center','spread'}
    assert len({(c['params']['quorum_ratio'],c['params']['exponent']) for c in p['cases'] if any(f['group']=='interaction' for f in c['facets'])})==9
    root,checked=g.checked(tmp_path/'plan'/'plan.json');assert root==tmp_path/'plan'
    assert checked['plan_sha256']==p['plan_sha256']


def test_no_fake_independent_families(tmp_path):
    path=tmp_path/'manifest.json'
    row=dict(mobility=str(v1.ORIGINAL_TRACE),starts=[25.8],family_id='renamed',provenance='not independent')
    path.write_text(json.dumps([row]))
    with pytest.raises(ValueError,match='development trace'):
        g.trace_entries(path,'formal')
    path.write_text(json.dumps([row,dict(row,family_id='renamed2')]))
    with pytest.raises(ValueError,match='duplicate'):
        g.trace_entries(path,'pilot')


def test_no_publication_without_complete_native_results(tmp_path):
    root=tmp_path/'p';g.make_plan(root,profile='smoke')
    with pytest.raises(ValueError,match='incomplete'):
        g.summarize(root/'plan.json')
    r=v1.load(root/'summary'/'summary.json')
    assert r['audited_cases']==0 and not r['eligible_for_export']
    with pytest.raises(ValueError,match='complete'):
        g.plot(root/'plan.json')
    assert not (root/'figures').exists()


def test_family_weighting_and_zero_denominator():
    rows=[dict(family_id='A',y=0.) for _ in range(99)]+[dict(family_id='B',y=100.)]
    assert g.family_stats(rows,'y')==(50.,None,None,2)
    assert g.family_stats([dict(family_id='A',y=None)],'y')==(None,None,None,0)
    rows=[dict(family_id=str(i),y=float(i)) for i in range(8)]
    m,lo,hi,k=g.family_stats(rows,'y');assert k==8 and lo<=m<=hi


def test_paired_net_not_rescues():
    a=dict(y=[1,1,0,0],states=[13,13,11,12],metrics=dict(certification=50,bytes_per_round=100))
    b=dict(y=[0,1,1,1],states=[12,13,13,13],metrics=dict(certification=75,bytes_per_round=130))
    r=g.contrast(a,b,13)
    assert (r['added_rounds'],r['lost_rounds'],r['net_rounds'],r['quorum_crossings'])==(2,1,1,2)
    assert r['delta_tcr']==25 and r['delta_payload_per_round']==30


def test_plot_and_tables_with_TEST_ONLY_fixture(tmp_path,monkeypatch):
    """This mock is used in pytest only; no fixture plot is distributed."""
    pytest.importorskip('matplotlib')
    root=tmp_path/'p';p=g.make_plan(root)
    def fake_read(root,plan,c):
        n=c['params']['n']; q=c['state_quorum']; a=c['arm']
        if c['params']['exponent']==2.8: y=[0,0,0,0]
        elif a=='F':y=[1,0,0,0]
        else:y=[1,0,0,1]
        leaders=c['leader_plan'] or [c['initial_leader']]*4
        states=[q if z else max(0,q-1) for z in y]
        rr=[dict(round=i,leader=leaders[i],timely_certified_ack=bool(z),verified_timely_states=states[i],
                 latency_ms=100. if z else None,activation_delivered_vehicles=n,certificate_sent=bool(z)) for i,z in enumerate(y)]
        m=dict(certification=25*sum(y),quorum=25*sum(y),collection=100*sum(states)/(4*n),
               capped_delay=sum(100 if z else 420 for z in y)/4,bytes_per_round=1000+sum(y)*200,
               switch_rate=0,installed=100,success_count=sum(y),rounds=4,actual_switches=sum(x!=z for x,z in zip(leaders,leaders[1:])),
               bytes_per_success=(4000+sum(y)*800)/sum(y) if sum(y) else None,success_latency_ms=100 if sum(y) else None)
        return dict(metrics=m,y=y,states=states,leaders=leaders,rounds=rr,native=None,binary='TEST_ONLY')
    monkeypatch.setattr(g,'read_arm',fake_read)
    monkeypatch.setattr(g,'prefix_status',lambda *x:'TEST_ONLY')
    s=g.summarize(root/'plan.json');assert s['eligible_for_export'] and s['complete_blocks']==16
    assert len(v1.csv_rows(root/'summary'/'run_metrics.csv'))==128
    assert len(v1.csv_rows(root/'summary'/'round_metrics.csv'))==512
    assert len(v1.csv_rows(root/'summary'/'quorum_channel.csv'))==9
    table=v1.csv_rows(root/'summary'/'family_channel.csv')
    assert len(table)==3 and next(r for r in table if float(r['exponent'])==2.8)['F_payload_per_success']==''
    out=g.plot(root/'plan.json');assert len(list(out.glob('*.pdf')))==21 and len(list(out.glob('*.png')))==21
    assert (out/'table_generalization.tex').exists() and (out/'table_quorum_channel.tex').exists()
    with pytest.raises(ValueError,match='empty'):g.plot(root/'plan.json')
    file=root/'summary'/'curve_data.csv';file.write_text(file.read_text()+'\n')
    with pytest.raises(ValueError,match='changed'):g.plot(root/'plan.json',tmp_path/'new')


def test_actual_archived_native_records_if_present():
    count=0
    for dirname in ('three_arm_development','low_gate_development'):
        root=ROOT/'results'/'tmc_v3_evidence'/dirname
        if not (root/'plan.json').is_file():continue
        p=v1.load(root/'plan.json')
        for c in p['cases']:
            inp=root/c['input_dir']
            if not (inp/'test_only_keys.csv').exists():pytest.skip('archive intentionally omitted test-only keys')
            r=g.read_arm(root,p,c)  # genuine strict re-audit; no new simulator runs
            assert len(r['y'])==4 and sum(r['y'])==r['metrics']['success_count']
            count+=1
    if count==0:pytest.skip('no development archive in this checkout')
    assert count==10


def test_fcd_conversion_complete_fixed_membership(tmp_path):
    # XML format fixture only, not used by any performance test.
    ids=[f'car{i:02}' for i in range(20)]
    xml=['<fcd-export>']
    for t in range(31):
        xml.append(f'<timestep time="{t/10}">')
        xml.extend(f'<vehicle id="{u}" x="{i*10+t}" y="1.5" speed="10"/>' for i,u in enumerate(ids))
        xml.append('</timestep>')
    xml.append('</fcd-export>'); src=tmp_path/'f.xml';src.write_text('\n'.join(xml))
    out=fcd.convert(src,tmp_path/'f.csv',ids,0,3)
    assert len(v1.eval_inputs.read_trace(out))==31
    assert v1.load(out.with_suffix('.csv.provenance.json'))['output_sha256']==v1.checksum(out)
