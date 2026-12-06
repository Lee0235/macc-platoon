"""Conservative switching-control byte calibration from independent *training* arms.

This never estimates the full cost of a newly successful certified report. It
only breaks down actual control/init bytes versus reliability-dependent data
bytes so the selector's heuristic gate is not confused with a physical cost.
The caller must supply training measurements from a different SUMO trace than
the test set; no runtime selector reads this tool or the offline oracle.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path


def derive(training_cost_json:Path,*,preflight_arp_fanout:str,training_id:str)->dict:
    file=Path(training_cost_json).resolve()
    if preflight_arp_fanout not in ('leader','committee'):
        raise ValueError('unknown preflight ARP fanout')
    if not training_id.strip():raise ValueError('training trace provenance ID is mandatory')
    if not file.is_file():raise FileNotFoundError(file)
    data=json.loads(file.read_text(encoding='utf8'))
    if not {'marginal_control_bytes_mean','l2_enable'} <= data.keys():
        raise ValueError('must supply genuine Stage981 cost measurement columns')
    marginal=max(0.,float(data['marginal_control_bytes_mean']))
    initial_fanout=max(0.,float(data['l2_enable']['enabling_cost_bytes']))
    if marginal>500000 or initial_fanout>500000:
        raise ValueError('unreasonable training switch-cost measurement')
    # A fully warmed committee already paid any extra fanout cost BEFORE any
    # leader is switched. Charging the same 864 bytes again per switch is wrong.
    incremental=marginal+(initial_fanout if preflight_arp_fanout=='leader' else 0.)
    return dict(schema='macc_stage982_training_switch_cost_v1',
        training_trace_id=training_id,
        training_cost_sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
        preflight_arp_fanout=preflight_arp_fanout,
        observed_incremental_control_bytes=round(incremental,3),
        suggested_selector_switch_bytes=round(incremental),
        initial_committee_warm_extra_bytes=round(initial_fanout,3),
        selection_hysteresis_bytes_not_calibrated=300,
        limitations=(
           'This is a lower bound on switching-related control+initialization UDP bytes, '
           'not a calibrated deadline-miss loss nor a measured 420ms success probability. '
           'Use only with independent training/test SUMO traces; with leader-only warming '
           'ARP delays can dominate and must be separately measured.'))


def write(path:Path,data:dict)->None:
    dest=Path(path);dest.parent.mkdir(parents=True,exist_ok=True)
    if dest.exists():raise FileExistsError('refusing to overwrite calibration')
    dest.write_text(json.dumps(data,indent=2,sort_keys=True,ensure_ascii=False)+'\n',encoding='utf8')
