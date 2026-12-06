"""Stage982 post-hoc calibration: never inject counterfactual future outcomes into RSU.

The former Stage981 candidate arms were run independently under an enforced
leader plan. They may bound feasible reliability, but are NOT counterfactual
observations available to an online selector during the fixed-leader run.
"""
from __future__ import annotations
import csv
import json
from pathlib import Path
from . import opportunity,predict


def load_csv(path:Path)->list[dict]:
    with Path(path).open(newline='',encoding='utf8') as f:
        return list(csv.DictReader(f))


def evaluate(stage981_root:Path,out_dir:Path,*,require_probe_files=True)->dict:
    root=Path(stage981_root).resolve();dest=Path(out_dir).resolve()
    if not (root/'inputs/trajectories.json').is_file():
        raise FileNotFoundError('Stage981 inputs/trajectories.json is required')
    if dest==root or root in dest.parents:
        raise ValueError('new results must be outside historical Stage981 evidence tree')
    if dest.exists() and any(dest.iterdir()):
        raise ValueError('Stage982 output directory must be empty')
    index=json.loads((root/'inputs/trajectories.json').read_text(encoding='utf8'))
    # Re-root only paths to files that demonstrably exist in this user's tree.
    for trajectory in index['trajectories']:
        trajectory['directory']=str(root/'inputs'/trajectory['tag'])
        if not Path(trajectory['directory']).is_dir():
            raise FileNotFoundError(trajectory['directory'])
    rows=load_csv(root/'counterfactual/counterfactual_arms.csv')
    leaders={item['tag']:item['initial_leader'] for item in index['trajectories']}
    frozen=json.loads((root/'calibration/classification.json').read_text(encoding='utf8'))['frozen']
    for row in rows:
        path=root/'counterfactual'/row['work_point']/row['trajectory']/row['candidate']
        if row['candidate']==leaders[row['trajectory']]:
            path=root/'calibration'/f'L{float(frozen[row["work_point"]]):.1f}'/row['trajectory']
        if not (path/'native/probe_observations.csv').is_file() and require_probe_files:
            raise FileNotFoundError(path/'native/probe_observations.csv')
        row['arm_dir']=str(path)
    oracle=opportunity.analyse(rows,index)
    pairs=predict.pairs(rows,index)
    stats=predict.analyse(pairs)
    cost={}
    for w in ('W0','W1','W2'):
        f=root/'cost'/f'{w}.json'
        if f.is_file():
            v=json.loads(f.read_text(encoding='utf8'))
            arm=v.get('oracle_switch') or {}
            cost[w]=dict(
                planned_oracle_candidate=arm.get('oracle'),
                mean_delta_timely_rounds=arm.get('delta_rounds_mean'),
                mean_delta_total_socket_bytes=arm.get('delta_bytes_mean'),
                control_plane_delta_bytes=arm.get('delta_control_mean'),
                l2_enable_bytes=(v.get('l2_enable') or {}).get('enabling_cost_bytes'),
                warning='Changes in total bytes include the extra certified report; they are not all switching-control overhead.')
    payload=dict(schema='macc_stage982_offline_audit_v1',
        oracle=oracle['per_work_point'],
        probe_predictability=dict(feature=stats.get('feature'),
             per_work_point=stats.get('per_work_point'),
             exploratory_pooled_auc=stats.get('auc_probe'),
             pooled_auc_confound=stats.get('pooled_auc_confound'),
             note=stats.get('note')),
        cost=cost,
        research_caveats=[
             'Feasible offline oracle uses only the four current committee members.',
             'Online RSU cannot access forced-arm observations, outcomes or future truth.',
             'Historical Stage981 native data retain their OLD proposal-feedback semantics; do not treat this offline reanalysis as a corrected ns-3 run.',
             'The scheduled (19) denominator is a feature definition, not evidence that 19 probes were physically sent.',
             'All five trajectory windows come from one SUMO trace; no cross-trajectory independence claim.',
             'Switch gate/penalty must be calibrated on separate training traces, and fixed before evaluating test traces.'
        ])
    dest.mkdir(parents=True,exist_ok=True)
    (dest/'stage982_feasible_oracle.json').write_text(json.dumps(oracle,indent=2,ensure_ascii=False,sort_keys=True)+'\n',encoding='utf8')
    (dest/'stage982_predictability_pairs.json').write_text(json.dumps(pairs,indent=2,ensure_ascii=False,sort_keys=True)+'\n',encoding='utf8')
    (dest/'stage982_predictability.json').write_text(json.dumps(stats,indent=2,ensure_ascii=False,sort_keys=True)+'\n',encoding='utf8')
    (dest/'stage982_diagnostic_summary.json').write_text(json.dumps(payload,indent=2,ensure_ascii=False,sort_keys=True)+'\n',encoding='utf8')
    return payload
