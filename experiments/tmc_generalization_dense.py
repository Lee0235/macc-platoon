#!/usr/bin/env python3
"""V5 generalization study; additive wrapper around the native Stage982 driver.
No radio outcomes are manufactured. Only complete, independently re-audited
blocks enter the paper outputs. Run from the repository root.
"""
from __future__ import annotations
import argparse
import collections
import math
import random
import statistics as st
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / 'src'))
import tmc_supplement as v1
import tmc_channel_panels_export as style

KIND = 'v5_generalization_dense_v1'
AXES = {
    'n': (10, 11, 12, 13, 14, 15, 16, 17, 18, 20),
    'quorum_ratio': (.50, .55, .60, .65, .70, .75, .80),
    'spacing': (.8, .85, .9, .95, 1., 1.05, 1.1, 1.15, 1.175, 1.2),
    'speed': (.75, .8, .85, .9, .95, 1., 1.05, 1.1, 1.175, 1.25),
    'exponent': (2.6, 2.625, 2.65, 2.675, 2.7, 2.725, 2.75, 2.775, 2.79, 2.8),
    'layout': ('center', 'spread'),
}
INTERACTION_Q = (.50, .65, .80)
INTERACTION_ALPHA = (2.60, 2.70, 2.80)
PANEL = {
    'n': ('a', 'Fleet size'),
    'quorum_ratio': ('b', 'State quorum (%)'),
    'spacing': ('c', 'Longitudinal spacing scale'),
    'speed': ('d', 'Mobility time scale'),
    'exponent': ('e', 'Path-loss exponent'),
    'layout': ('f', 'Committee layout'),
}
ORDER = ('F', 'T', 'S', 'O1800', 'O200', 'P')
LABEL = {'F':'Fixed', 'T':'Fixed target', 'S':'Scheduled',
         'O1800':'Cost (1800)', 'O200':'Cost (200)', 'P':'Probe'}
# Retain the archived channel panel's font, marker and line conventions.
# F, P and original Cost retain their precise archived method styles.
STYLE_INDEX = {'F':0, 'T':1, 'S':2, 'P':3, 'O1800':5, 'O200':6}
GATES = {'O1800':1800, 'O200':200}
METRICS = ('certification', 'quorum', 'collection', 'capped_delay',
           'bytes_per_round', 'switch_rate', 'installed', 'success_latency_ms')
MIN_CI_FAMILIES = 8  # descriptive below this threshold; not an IEEE requirement


def extension_hashes():
    return {str(p.relative_to(ROOT)):v1.checksum(p) for p in
            (Path(__file__).resolve(), Path(style.__file__).resolve())}


def conditions(channel, profile):
    base = dict(v1.BASE, exponent=2.70, channel=channel)
    cells = {}
    def add(p, facet):
        k = v1.digest(p)
        if k not in cells:
            cells[k] = [p, []]
        if facet not in cells[k][1]:
            cells[k][1].append(facet)
    for axis, xs in AXES.items():
        for x in xs if profile == 'core' else (base[axis],):
            add(dict(base, **{axis:x}), dict(group='sensitivity', axis=axis, x=x))
    # Prespecified two-factor test; baseline rows/columns are deduplicated.
    for q in INTERACTION_Q if profile == 'core' else (base['quorum_ratio'],):
        for alpha in INTERACTION_ALPHA if profile == 'core' else (base['exponent'],):
            add(dict(base, quorum_ratio=q, exponent=alpha),
                dict(group='interaction', axis='quorum_channel', x=[q,alpha]))
    return list(cells.values())


def trace_entries(manifest, phase):
    """Family labels are provenance declarations, not proof of independence."""
    if manifest is None:
        if phase != 'pilot':
            raise ValueError('formal requires a manifest of independent, held-out sources')
        rows = [dict(mobility=str(v1.ORIGINAL_TRACE), starts=[v1.STARTS[0]],
                     family_id=v1.ORIGINAL_FAMILY, provenance='Original development trace')]
        parent = ROOT
    else:
        manifest = Path(manifest).resolve()
        rows = v1.load(manifest)
        parent = manifest.parent
    if not isinstance(rows, list) or not rows:
        raise ValueError('manifest must be a nonempty JSON array')
    orig_sha = v1.checksum(v1.ORIGINAL_TRACE)
    orig_content = v1.digest(v1.eval_inputs.read_trace(v1.ORIGINAL_TRACE))
    seen_family, seen_sha, seen_content, seen_fcd = set(), set(), set(), set()
    entries, provenance = [], []
    for row in rows:
        p = (parent / row['mobility']).resolve()
        family = row['family_id'].strip().casefold()
        description = row['provenance'].strip()
        starts = row['starts']
        if not family or not description or not isinstance(starts, list) or not starts or any(
                type(x) not in (float,int) or not math.isfinite(x) or x < 3 for x in starts
        ) or len(set(starts)) != len(starts):
            raise ValueError('invalid family, provenance, or window list')
        sha = v1.checksum(p)
        frames = v1.eval_inputs.read_trace(p)
        content = v1.digest(frames)
        if len(next(iter(frames.values()))) != 20:
            raise ValueError('use a 20-vehicle source for all panels (10/15 are central subcohorts)')
        if family in seen_family or sha in seen_sha or content in seen_content:
            raise ValueError('duplicate family or source content; put all windows of a source in one entry')
        if phase == 'formal' and (sha == orig_sha or content == orig_content or family == v1.ORIGINAL_FAMILY):
            raise ValueError('development trace is not a held-out source')
        side=p.with_suffix(p.suffix+'.provenance.json')
        fcd_sha=None
        if side.exists():
            lineage=v1.load(side)
            if lineage['output_sha256']!=sha:raise ValueError('FCD-derived mobility differs from its provenance')
            fcd_sha=lineage['source_sha256']
            if fcd_sha in seen_fcd:raise ValueError('multiple files derived from the same FCD source are not independent families')
            seen_fcd.add(fcd_sha)
        seen_family.add(family); seen_sha.add(sha); seen_content.add(content)
        entries.append(dict(mobility=str(p), starts=starts, cluster_id=family))
        provenance.append(dict(family_id=family, source=str(p), sha256=sha,
                               normalized_content_sha256=content, provenance=description,
                               fcd_source_sha256=fcd_sha,starts=starts))
    if phase == 'formal' and len(entries) < 3:
        raise ValueError('formal design requires >=3 declared independent families; recommend 8–9 or more')
    return entries, provenance


def make_plan(out, manifest=None, phase='pilot', profile='core', seeds=None, channel='baseline'):
    seeds = list(seeds if seeds is not None else ([1] if phase == 'pilot' else [1,2,3]))
    if not seeds or len(set(seeds)) != len(seeds) or any(type(s) is not int or s < 1 for s in seeds):
        raise ValueError('RNG runs must be distinct positive integers')
    if phase == 'formal' and (len(seeds)<3 or profile != 'core'):
        raise ValueError('formal requires >=3 RNG runs and core profile')
    entries, provenance = trace_entries(manifest, phase)
    cells = conditions(channel, profile)
    points=[]
    for p, facets in cells:
        for mode, gate, arm in [('fixed',1800,'F'),('fixed',1800,'S'),
                                 ('cost',1800,'O'),('cost',200,'O'),('probe',1800,'P')]:
            points.append(([p,gate,mode,arm],facets))
    design = dict(kind=KIND, phase=phase, profile=profile, points=points,
                  extension_sha256=extension_hashes(), declared_trace_provenance=provenance,
                  gate_values=GATES, axes=AXES, min_ci_families=MIN_CI_FAMILIES,
                  target_rule='lexically_last_non_initial_committee_member (frozen development rule)',
                  online_request_budget=1, probe_request_budget=1,
                  analysis_unit='source trajectory family; average within family first',
                  comparison_scope='same configured scenario; complete external random mapping not established')
    out = Path(out).resolve()
    # Existing input generation, deterministic role preparation, and plan freezing.
    plan = v1.make_plan(out, entries, ['generalization'], 1800, 2.70, seeds,
                        channel=channel, diagnostic=design)
    # Add each alternative fixed from round 0. Native forced-plan interface
    # supports installing a different initial leader; no fake stitched run.
    cases=[]
    for c in plan['cases']:
        c=dict(c)
        if c['arm']=='O': c['arm']='O'+str(c['gate'])
        if c['arm']=='P': c['max_switch_requests']=1
        c['case_id']=v1.digest({k:v for k,v in c.items() if k not in ('case_id','facets')})[:28]
        cases.append(c)
        if c['arm'] != 'F': continue
        target=v1.scheduled_leader_plan(c)[-1]
        for u in c['committee']:
            if u==c['initial_leader']: continue
            alt=dict(c, arm='T' if u==target else 'fixed_'+u, leader_plan=[u]*4)
            alt['case_id']=v1.digest({k:v for k,v in alt.items() if k not in ('case_id','facets')})[:28]
            cases.append(alt)
    plan['cases']=cases
    plan.pop('plan_sha256')
    plan['plan_sha256']=v1.digest(plan)
    v1.dump(out/'plan.json',plan)
    blocks(plan)  # validate the complete design before any native execution
    return plan


def checked(path):
    root, plan = v1.checked_plan(path)
    d=plan.get('diagnostic_design',{})
    if d.get('kind')!=KIND or d.get('extension_sha256')!=extension_hashes():
        raise ValueError('wrong design or extension code changed after plan; create a new plan')
    # The native runner also checks prepared input hashes. Original sources are
    # frozen here as provenance; a changed source must not silently be reused.
    for row in plan['source_files']:
        if v1.checksum(Path(row['path']))!=row['sha256']:
            raise ValueError('source trajectory changed after plan')
    blocks(plan)
    return root,plan


def blocks(plan):
    grouped=collections.defaultdict(dict)
    for c in plan['cases']:
        a=c['arm']; g=grouped[c['condition_id']]
        if a in g: raise ValueError('duplicate arm')
        g[a]=c
    design=plan['diagnostic_design']
    expected={(ep['episode_id'],seed,v1.digest(p)) for ep in plan['episodes']
              for seed in plan['seeds'] for p,_ in conditions(plan['channel'],design['profile'])}
    seen=set(); ids=set()
    for key,g in grouped.items():
        f=g['F']; target=v1.scheduled_leader_plan(f)[-1]
        alts={'fixed_'+u for u in f['committee'] if u not in (f['initial_leader'],target)}
        if set(g)!=set(ORDER)|alts: raise ValueError('incomplete design block')
        sig=(f['episode_id'],f['rng_run'],v1.digest(f['params']))
        if sig in seen or sig not in expected: raise ValueError('invalid condition coverage')
        seen.add(sig)
        for a,c in g.items():
            if c['case_id'] in ids: raise ValueError('duplicate case ID')
            ids.add(c['case_id'])
            for k in ('condition_id','episode_id','cluster_id','params','rng_run','policy_seed',
                      'input_dir','input_meta_sha256','mobility','mobility_sha256',
                      'initial_leader','committee','state_quorum','facets'):
                if c[k]!=f[k]: raise ValueError('unmatched condition: '+k)
            path = v1.scheduled_leader_plan(f) if a=='S' else [target]*4 if a=='T' else \
                   [a.removeprefix('fixed_')]*4 if a in alts else None
            mode='cost' if a in GATES else 'probe' if a=='P' else 'fixed'
            if (c['leader_plan']!=path or c['mode']!=mode or c['gate']!=GATES.get(a,1800)
                    or c.get('max_switch_requests')!=(1 if a in (*GATES,'P') else None)):
                raise ValueError('incorrect planned action or budget')
    if seen!=expected: raise ValueError('missing planned condition')
    return grouped


def run(path,ns3,replace=False,retry_failed=False,limit=None):
    checked(path)
    return v1.execute(path,ns3,replace=replace,retry_failed=retry_failed,limit=limit)


def summarize_rounds(m,rr):
    y=[int(r['timely_certified_ack']) for r in rr]
    if any(i not in (0,1) for i in y): raise ValueError('bad timely indicator')
    m=dict(m, success_latency_ms=st.mean(r['latency_ms'] for r in rr if r['timely_certified_ack']) if sum(y) else None)
    return m,y,[int(r['verified_timely_states']) for r in rr],[r['leader'] for r in rr]


def read_arm(root,plan,c):
    m,rr,nd = v1.measured(root,plan,c,reaudit=True)
    m,y,states,leaders=summarize_rounds(m,rr)
    if any(s<0 or s>c['params']['n'] or (t and s<c['state_quorum']) for s,t in zip(states,y)):
        raise ValueError('state quorum invariant violated')
    if (c['leader_plan'] is not None and leaders!=c['leader_plan']) or \
       (c['arm']=='F' and leaders!=[c['initial_leader']]*4) or \
       (c['arm'] in (*GATES,'P') and (leaders[0]!=c['initial_leader'] or m['actual_switches']>1)):
        raise ValueError('audited role sequence violates plan')
    record=v1.load(nd/'stage982_run_record.json')
    for src in v1.native.sources():
        if record['source_sha256'].get(src.name)!=v1.checksum(src):
            raise ValueError('native source does not match frozen current code')
    if 'max_switch_requests' not in c and 'max_switch_requests' in record['config']:
        raise ValueError('unplanned request limit')
    return dict(metrics=m,y=y,states=states,leaders=leaders,rounds=rr,
                native=nd,binary=record['binary_sha256'])


def prefix_status(f,a):
    """Observable signed history, not proof of equal hidden/exogenous RNG state."""
    if f['leaders'][0]!=a['leaders'][0]: return 'different_initial_leader'
    i=next((i for i in range(1,4) if f['leaders'][i]!=a['leaders'][i]),4)
    if i==4: return 'same_role_sequence'
    try:
        return 'recorded_prefix_equal' if v1.fingerprint(f['native'],i-1)==v1.fingerprint(a['native'],i-1) else 'recorded_prefix_differs'
    except (ValueError,KeyError,FileNotFoundError,StopIteration): return 'prefix_unverifiable'


def contrast(f,a,q):
    """Roundwise differences between executed arms, not action-level causal labels."""
    yf,ya=f['y'],a['y']; sf,sa=f['states'],a['states']
    gain=sum(not x and y for x,y in zip(yf,ya)); loss=sum(x and not y for x,y in zip(yf,ya))
    cross=sum(x<q<=y for x,y in zip(sf,sa))
    cross_success=sum(x<q<=y and yy for x,y,yy in zip(sf,sa,ya))
    return dict(net_rounds=sum(ya)-sum(yf), added_rounds=gain,lost_rounds=loss,
                quorum_crossings=cross,crossings_certified=cross_success,
                delta_tcr=a['metrics']['certification']-f['metrics']['certification'],
                delta_payload_per_round=a['metrics']['bytes_per_round']-f['metrics']['bytes_per_round'],
                outcome_sign='positive' if gain>loss else 'negative' if gain<loss else 'zero')


def family_stats(rows,key):
    grouped=collections.defaultdict(list)
    for r in rows:
        val=r.get(key)
        if val is not None: grouped[r['family_id']].append(float(val))
    vals=[st.mean(x) for x in grouped.values()]
    if not vals:return None,None,None,0
    mean=st.mean(vals); lo=hi=None
    if len(vals)>=MIN_CI_FAMILIES:
        rng=random.Random(573)
        draw=sorted(st.mean(rng.choices(vals,k=len(vals))) for _ in range(2000))
        lo,hi=draw[50],draw[1949]
    return mean,lo,hi,len(vals)


def aggregate_outputs(root,plan,complete,attempts):
    report=root/'summary'; report.mkdir(exist_ok=True)
    rows=[]; round_rows=[]; pairs=[]; fixed_refs=[]; condition_rows=[]
    ids={(c['condition_id'],c['arm']):c['case_id'] for c in plan['cases']}
    for c,g in complete:
        f=g['F']; p=c['params']; common=dict(condition_id=c['condition_id'],family_id=c['cluster_id'],
            episode_id=c['episode_id'],rng_run=c['rng_run'],state_quorum=c['state_quorum'],**p)
        fixed=[r for a,r in g.items() if a in ('F','T') or a.startswith('fixed_')]
        union=sum(max(r['y'][i] for r in fixed) for i in range(4))
        local=max(sum(r['y']) for r in fixed)
        fixed_refs.append(dict(**common,reference=sum(f['y']),fixed_target=sum(g['T']['y']),
                               best_fixed_hindsight=local, fixed_arm_union=union,
                               within_block_composite_gap=union-local))
        condition_rows.append((common,c['facets'],g))
        for a,r in g.items():
            case_id=ids[c['condition_id'],a]
            b=dict(**common,case_id=case_id,arm=a,**r['metrics'],role_path=';'.join(r['leaders']),
                   initial_role=r['leaders'][0],round_success=';'.join(map(str,r['y'])),
                   round_states=';'.join(map(str,r['states'])),
                   configured_role_changes=r['metrics']['actual_switches'],
                   final_activation_vehicles=r['rounds'][-1]['activation_delivered_vehicles'])
            rows.append(b)
            for i,rr in enumerate(r['rounds']):
                if rr['timely_certified_ack'] and rr['verified_timely_states']<c['state_quorum']:
                    raise ValueError('timely certification violates quorum')
                status=('timely' if rr['timely_certified_ack'] else
                        'quorum_not_met' if rr['verified_timely_states']<c['state_quorum'] else
                        'quorum_met_certificate_not_sent' if not rr['certificate_sent'] else
                        'certificate_sent_no_timely_ack')
                round_rows.append(dict(**common,case_id=case_id,arm=a,round=i,leader=rr['leader'],
                    collected_states=rr['verified_timely_states'],quorum_met=int(rr['verified_timely_states']>=c['state_quorum']),
                    signed_quorum_margin=(rr['verified_timely_states']-c['state_quorum'])/p['n'],
                    timely=int(rr['timely_certified_ack']),latency_ms=rr['latency_ms'],
                    activation_delivered_vehicles=rr['activation_delivered_vehicles'],
                    certificate_sent=int(rr['certificate_sent']),observed_outcome=status))
        for lhs,rhs in [('S','F'),('S','T'),('O200','F'),('O200','S'),('O200','O1800'),('P','F')]:
            pairs.append(dict(**common,contrast=lhs+'-'+rhs,**contrast(g[rhs],g[lhs],c['state_quorum']),
                              observed_prefix=prefix_status(g[rhs],g[lhs])))
    v1.write_rows(report/'attempts.csv',attempts)
    v1.write_rows(report/'run_metrics.csv',rows)
    v1.write_rows(report/'round_metrics.csv',round_rows)
    v1.write_rows(report/'paired_contrasts.csv',pairs)
    v1.write_rows(report/'fixed_references.csv',fixed_refs)
    # Detailed curves: independent-family means, every complete block equally
    # weighted within its family. Nonexistent successful latency stays NA.
    curve=[]
    for axis,values in AXES.items():
        for x in values if plan['diagnostic_design']['profile']=='core' else (v1.BASE[axis],):
            selected=[(co,g) for co,fs,g in condition_rows if dict(group='sensitivity',axis=axis,x=x) in fs]
            for arm in ORDER:
                data=[dict(family_id=co['family_id'],**g[arm]['metrics']) for co,g in selected]
                for metric in METRICS:
                    mean,lo,hi,k=family_stats(data,metric)
                    curve.append(dict(axis=axis,x=x,arm=arm,metric=metric,mean=mean,ci_low=lo,ci_high=hi,
                                      families=k,complete_blocks=len(data),eligible_blocks=sum(r.get(metric) is not None for r in data)))
    v1.write_rows(report/'curve_data.csv',curve)
    # The paper table compares independent sources on the same three fixed
    # channel points, all other variables at baseline. Not per-family tuning.
    base=[(co,g) for co,fs,g in condition_rows if any(f['axis']=='exponent' and f['group']=='sensitivity' for f in fs)]
    families=sorted({co['family_id'] for co,g in base})
    table=[]
    for family in families+[None]:
        chosen=[(co,g) for co,g in base if family is None or co['family_id']==family]
        if not chosen: continue
        tr=dict(family_id=family or 'Macro mean',blocks=len(chosen),families=len({co['family_id'] for co,g in chosen}))
        for a in ORDER:
            data=[dict(family_id=co['family_id'],**g[a]['metrics']) for co,g in chosen]
            tr[a+'_tcr']=family_stats(data,'certification')[0]
            tr[a+'_payload']=family_stats(data,'bytes_per_round')[0]
        data=[dict(family_id=co['family_id'],**contrast(g['F'],g['S'],co['state_quorum'])) for co,g in chosen]
        tr['S_minus_F_tcr'],tr['S_minus_F_ci_low'],tr['S_minus_F_ci_high'],_=family_stats(data,'delta_tcr')
        tr['S_minus_F_payload']=family_stats(data,'delta_payload_per_round')[0]
        tr['S_win_blocks']=sum(r['net_rounds']>0 for r in data)
        tr['S_tie_blocks']=sum(r['net_rounds']==0 for r in data)
        tr['S_loss_blocks']=sum(r['net_rounds']<0 for r in data)
        other=[dict(family_id=co['family_id'],**contrast(g['S'],g['O200'],co['state_quorum'])) for co,g in chosen]
        tr['O200_minus_S_tcr']=family_stats(other,'delta_tcr')[0]
        tr['O200_minus_S_payload']=family_stats(other,'delta_payload_per_round')[0]
        table.append(tr)
    v1.write_rows(report/'generalization_table.csv',table)
    by_family_channel=[]
    for family in families:
        for alpha in AXES['exponent']:
            selected=[(co,g) for co,g in base if co['family_id']==family and co['exponent']==alpha]
            if not selected:continue
            row=dict(family_id=family,exponent=alpha,blocks=len(selected))
            for a in ORDER:
                mm=[g[a]['metrics'] for co,g in selected]
                success=sum(m['success_count'] for m in mm)
                payload=sum(4*m['bytes_per_round'] for m in mm)
                row.update({a+'_tcr':st.mean(m['certification'] for m in mm),
                            a+'_payload_per_round':payload/(4*len(mm)),
                            a+'_payload_per_success':payload/success if success else None})
            for lhs,rhs in [('S','F'),('O200','S'),('S','T')]:
                row[lhs+'_minus_'+rhs+'_tcr']=row[lhs+'_tcr']-row[rhs+'_tcr']
            by_family_channel.append(row)
    v1.write_rows(report/'family_channel.csv',by_family_channel)
    interaction=[]
    for q in INTERACTION_Q:
        for alpha in INTERACTION_ALPHA:
            selected=[(co,g) for co,fs,g in condition_rows if dict(group='interaction',axis='quorum_channel',x=[q,alpha]) in fs]
            if not selected: continue
            d=[]
            for co,g in selected:
                fixed=[r for a,r in g.items() if a in ('F','T') or a.startswith('fixed_')]
                qabs=co['state_quorum']; f=g['F']
                d.append(dict(family_id=co['family_id'],
                    composite_state_opportunity=25*sum(f['states'][i]<qabs<=max(r['states'][i] for r in fixed) for i in range(4)),
                    composite_cert_opportunity=25*sum(not f['y'][i] and max(r['y'][i] for r in fixed) for i in range(4)),
                    **contrast(f,g['S'],qabs)))
            row=dict(quorum_ratio=q,state_quorum=round(q*20),exponent=alpha,blocks=len(d))
            for metric in ('composite_state_opportunity','composite_cert_opportunity','delta_tcr','delta_payload_per_round','quorum_crossings','crossings_certified'):
                row[metric],row[metric+'_ci_low'],row[metric+'_ci_high'],row['families']=family_stats(d,metric)
            interaction.append(row)
    v1.write_rows(report/'quorum_channel.csv',interaction)
    return table


def summarize(path):
    root,plan=checked(path); grouped=blocks(plan); attempts=[]; complete=[]; binaries=set()
    for condition,arms in grouped.items():
        found={}
        for a,c in arms.items():
            try:
                r=read_arm(root,plan,c); found[a]=r; binaries.add(r['binary']); status='AUDITED'; error=''
            except Exception as exc:
                status='INVALID_OR_MISSING'; error=str(exc)
            attempts.append(dict(condition_id=condition,case_id=c['case_id'],arm=a,
                                 family_id=c['cluster_id'],status=status,error=error))
        if set(found)==set(arms):complete.append((arms['F'],found))
    report=root/'summary'; report.mkdir(exist_ok=True)
    v1.write_rows(report/'attempts.csv',attempts)
    result=dict(plan_sha256=plan['plan_sha256'],extension_sha256=extension_hashes(),phase=plan['diagnostic_design']['phase'],
                profile=plan['diagnostic_design']['profile'],planned_cases=len(plan['cases']),
                audited_cases=sum(x['status']=='AUDITED' for x in attempts),planned_blocks=len(grouped),
                complete_blocks=len(complete),binary_hashes=sorted(binaries),reaudited=True)
    result['eligible_for_export']=len(complete)==len(grouped) and len(binaries)==1
    # Incomplete or mixed binaries must never silently produce a paper figure.
    if result['eligible_for_export']:
        aggregate_outputs(root,plan,complete,attempts)
        result['output_sha256']={f:v1.checksum(report/f) for f in ('curve_data.csv','run_metrics.csv','round_metrics.csv','paired_contrasts.csv','fixed_references.csv','generalization_table.csv','family_channel.csv','quorum_channel.csv','attempts.csv')}
    v1.dump(report/'summary.json',result)
    if not result['eligible_for_export']:
        raise ValueError(f'incomplete or mixed-binary matrix: {result}; see summary/attempts.csv; no paper outputs are eligible')
    return result


def tex_escape(s):
    mapping={'\\':r'\textbackslash{}','&':r'\&','%':r'\%','$':r'\$','#':r'\#','_':r'\_','{':r'\{','}':r'\}','~':r'\textasciitilde{}','^':r'\textasciicircum{}'}
    return ''.join(mapping.get(ch,ch) for ch in str(s))


def export_table(rows,out,phase):
    heading='Held-out trajectory families' if phase=='formal' else 'Development traces (pilot only)'
    lines=[r'\begin{table*}[t]',r'\centering',r'\caption{'+heading+r': timely certification (\%) and additional submitted payload per round. Each family averages its prespecified windows, RNG runs and channel points; the final row weights families equally.}',r'\label{tab:generalization}',r'\small',r'\begin{tabular}{lrrrrrrrrr}',r'\hline',r'Family & Blocks & Fixed & Target & Scheduled & Cost-1800 & Cost-200 & Probe & $\Delta$TCR (pp) & $\Delta$B/round \\',r'\hline']
    for r in rows:
        cols=[tex_escape(r['family_id']),str(r['blocks'])]+[f'{float(r[a+"_tcr"]):.1f}' for a in ORDER]+[f'{float(r["S_minus_F_tcr"]):+.1f}',f'{float(r["S_minus_F_payload"]):+.1f}']
        lines.append(' & '.join(cols)+r' \\')
    lines += [r'\hline',r'\end{tabular}',r'\par\smallskip\footnotesize $\Delta$ denotes Scheduled minus Fixed; Target is the same prespecified candidate held from round 0. All online methods use a one-request cap.',r'\end{table*}']
    (out/'table_generalization.tex').write_text('\n'.join(lines)+'\n',encoding='utf8')


def export_interaction(rows,out,phase):
    lookup={(int(r['state_quorum']),float(r['exponent'])):r for r in rows}
    caption=('Development-only ' if phase!='formal' else '')+('Quorum--channel interaction: fixed-arm composite state opportunity (\\%) / executed Scheduled--Fixed certification difference (pp). All cells use the same declared source families, windows and RNG settings.')
    lines=[r'\begin{table}[t]',r'\centering',r'\caption{'+caption+'}',r'\label{tab:quorum_channel}',r'\small',r'\begin{tabular}{crrr}',r'\hline',r'$q$ & 2.60 & 2.70 & 2.80 \\',r'\hline']
    for q in (10,13,16):
        cells=[]
        for alpha in INTERACTION_ALPHA:
            r=lookup[q,alpha]
            cells.append(f"{float(r['composite_state_opportunity']):.1f} / {float(r['delta_tcr']):+.1f}")
        lines.append(str(q)+' & '+' & '.join(cells)+r' \\')
    lines += [r'\hline',r'\end{tabular}',r'\par\smallskip\footnotesize Fixed-arm opportunities are retrospective composite statistics, not realizable path bounds.',r'\end{table}']
    (out/'table_quorum_channel.tex').write_text('\n'.join(lines)+'\n',encoding='utf8')


def render(curve,out,phase,metric='certification'):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family':'serif','font.size':8,'axes.labelsize':8,
                         'pdf.fonttype':42,'ps.fonttype':42,'legend.fontsize':6})
    ylabel={'certification':'Timely certification (%)','bytes_per_round':'Socket bytes / round','quorum':'State quorum attained (%)'}[metric]
    out.mkdir(parents=True,exist_ok=True)
    fig,axs=plt.subplots(2,3,figsize=(9.9,5.0))
    def draw(ax,axis):
        vals=AXES[axis]; categorical=axis=='layout'; xx=list(range(len(vals))) if categorical else [x*100 if axis=='quorum_ratio' else x for x in vals]
        for arm in ORDER:
            sel=[next((r for r in curve if r['axis']==axis and r['arm']==arm and r['metric']==metric and str(r['x'])==str(x)),None) for x in vals]
            if any(r is None or r['mean'] in ('',None) for r in sel):raise ValueError('missing measured panel cell')
            ys=[float(r['mean']) for r in sel]; j=STYLE_INDEX[arm]
            # Two unordered committee layouts are categorical: no interpolation.
            line,=ax.plot(xx,ys,marker=style.MARKERS[j],linestyle='None' if categorical else style.LINES[j],
                          markersize=3.3,linewidth=1.25,color=style.COLOURS[j],label=LABEL[arm])
            if all(r['ci_low'] not in ('',None) and r['ci_high'] not in ('',None) for r in sel):
                lo=[float(r['ci_low']) for r in sel]; hi=[float(r['ci_high']) for r in sel]
                if categorical:ax.errorbar(xx,ys,yerr=[[a-b for a,b in zip(ys,lo)],[b-a for a,b in zip(ys,hi)]],fmt='none',ecolor=line.get_color(),alpha=.45,capsize=2)
                else:ax.fill_between(xx,lo,hi,alpha=.10,color=line.get_color())
        ax.set_xticks(xx, ['Centered','Spread'] if categorical else None)
        ax.set_xlabel(PANEL[axis][1]); ax.set_ylabel(ylabel)
        ax.grid(alpha=.18,linestyle=':')
        if metric in ('certification','quorum'):ax.set_ylim(-3,103)
        ax.legend(loc='best',frameon=True,framealpha=.9,edgecolor='.8',handlelength=1.2,columnspacing=.7,ncol=2,fontsize=6)
    for (axis,(letter,_)),ax in zip(PANEL.items(),axs.flat):
        draw(ax,axis); ax.set_title(f'({letter}) {PANEL[axis][1]}',fontsize=8)
        single,sax=plt.subplots(figsize=(3.3,2.5)); draw(sax,axis)
        single.tight_layout()
        for ext in ('pdf','png'):single.savefig(out/f'fig_gen_{metric}_{letter}_{axis}.{ext}',dpi=300,bbox_inches='tight')
        plt.close(single)
    if phase!='formal':fig.suptitle('Development only — not held-out evidence',fontsize=9)
    fig.tight_layout(rect=(0,0,1,.96) if phase!='formal' else None)
    for ext in ('pdf','png'):fig.savefig(out/f'fig_generalization_{metric}_2x3.{ext}',dpi=300,bbox_inches='tight')
    plt.close(fig)


def plot(path,out=None):
    root,plan=checked(path); report=root/'summary'; s=v1.load(report/'summary.json')
    if s['plan_sha256']!=plan['plan_sha256'] or s['extension_sha256']!=extension_hashes() or not s['eligible_for_export'] or not s['reaudited']:
        raise ValueError('requires a complete, current, re-audited summary')
    for f,h in s['output_sha256'].items():
        if v1.checksum(report/f)!=h:raise ValueError('summary file changed: '+f)
    out=Path(out).resolve() if out else root/'figures'
    if out.exists() and any(out.iterdir()):
        raise ValueError('figure output directory must be empty; choose a new directory to preserve provenance')
    out.mkdir(parents=True,exist_ok=True)
    export_table(v1.csv_rows(report/'generalization_table.csv'),out,s['phase'])
    if s['profile']=='core':
        export_interaction(v1.csv_rows(report/'quorum_channel.csv'),out,s['phase'])
        curve=v1.csv_rows(report/'curve_data.csv')
        for metric in ('certification','bytes_per_round','quorum'):render(curve,out,s['phase'],metric)
    v1.dump(out/'figure_manifest.json',dict(plan_sha256=plan['plan_sha256'],phase=s['phase'],profile=s['profile'],
        files_sha256={p.name:v1.checksum(p) for p in out.iterdir() if p.is_file() and p.name!='figure_manifest.json'},
        note='Only complete audited blocks. Family-level bootstrap only at >=8 declared source families. Pilot exports are not formal evidence.'))
    return out


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    q=sub.add_parser('plan');q.add_argument('--out',type=Path,required=True);q.add_argument('--manifest',type=Path)
    q.add_argument('--phase',choices=('pilot','formal'),default='pilot');q.add_argument('--profile',choices=('smoke','core'),default='core')
    q.add_argument('--seeds',type=int,nargs='+');q.add_argument('--channel',choices=v1.native.CHANNELS,default='baseline')
    q=sub.add_parser('run');q.add_argument('--plan',type=Path,required=True);q.add_argument('--ns3-dir',type=Path,required=True);q.add_argument('--replace',action='store_true');q.add_argument('--retry-failed',action='store_true');q.add_argument('--limit',type=int)
    q=sub.add_parser('summarize');q.add_argument('--plan',type=Path,required=True)
    q=sub.add_parser('plot');q.add_argument('--plan',type=Path,required=True);q.add_argument('--out',type=Path)
    a=p.parse_args(argv)
    if a.cmd=='plan':
        plan=make_plan(a.out,a.manifest,a.phase,a.profile,a.seeds,a.channel)
        print(f"Frozen {len(plan['cases'])} native executions in {len(blocks(plan))} blocks; {len(plan['source_files'])} source families. No outcomes generated.")
    elif a.cmd=='run':
        if a.limit is not None and a.limit<1:p.error('--limit must be positive')
        result=run(a.plan,a.ns3_dir,a.replace,a.retry_failed,a.limit);print(result)
        if result.get('failed'):return 1
    elif a.cmd=='summarize':print(summarize(a.plan))
    else: print(plot(a.plan,a.out))
    return 0

if __name__=='__main__':raise SystemExit(main())
