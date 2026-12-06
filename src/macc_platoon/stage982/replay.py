"""Stage 9.8.3 step 1: offline selector replay over recorded feedback payloads.

Why this exists (STAGE983_P0_EVIDENCE_DESIGN_CN.md):

* The probe-denominator fix (P0-B) never touches the online path - both Stage
  9.8 and Stage 9.8.2 use 19 planned slots (native_cpp.cc:620 / :629) and carry
  the same probeDelivery expression. It only changes the offline *feature*, so
  it needs no behavioural evidence.
* The proposal-feedback fix (P0-A) does reach the score through
  ``pProposal=(proposals+1)/(received+2)``, weighted 0.35 inside ``delivery``,
  which is 0.15 of the cost score and 0.70 of the score-mode score. Under the
  legacy semantics a leader reported ``received=0`` for its own locally
  authenticated proposal (``g_proposalAccepted`` was only set on radio
  receipt), which the corrected semantics raise to 1.

This module rebuilds the RSU-side ``History`` from an existing audited arm's
signed feedback payloads and asks exactly one question: would the legacy
semantics have chosen a different leader in any round? No C++ change, no new
ns-3 run.

Self-check discipline: under ``corrected`` semantics the replay must reproduce
the arm's own decision log (leader sequence and per-round base score to 1e-6).
A replay that fails the self-check proves nothing about legacy semantics; the
failure is reported, never smoothed over.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from macc_platoon.stage982.selector import History, select_detailed
from macc_platoon.stage982.verify import decode, strings

EPS = 1e-6
OBS_FIELDS = ('OBS98', '<configHash>', '<sampleMs>', '<xCm>', '<yCm>',
              '<speedCms>', '<received:0|1>', '<probeMask>')


def _rows(path: Path):
    with path.open(newline='', encoding='utf8') as f:
        return list(csv.DictReader(f))


def _pubkeys(inputs: Path) -> dict[str, bytes]:
    return {row['node']: bytes.fromhex(row['public_key_hex'])
            for row in _rows(inputs / 'public_keys.csv')}


def load_feedback(native: Path, inputs: Path) -> dict[int, dict[int, dict]]:
    """Signed feedback that reached the RSU before each round's decision.

    Mirrors the native side: ``g_feedback[r]`` keeps the first observation per
    (round, sender) via ``emplace``, and ``choose_next`` runs at
    ``start+0.455 s``, so later duplicates and late arrivals are invisible to
    the decision and must be invisible here too.
    """
    keys = _pubkeys(inputs)
    cut = {int(r['from_round']): float(r['decision_s'])
           for r in _rows(native / 'online_decisions.csv')}
    out: dict[int, dict[int, dict]] = {}
    for row in _rows(native / 'rx_messages.csv'):
        if row['kind'] != '10' or row['receiver'] != 'RSU':
            continue
        r = int(row['round'])
        # choose_next only runs for r<3, so round-3 feedback feeds no decision.
        if r not in cut or float(row['complete_s']) > cut[r] + EPS:
            continue
        m = decode((native / row['file']).read_bytes(), keys)
        x = strings(m.body)
        if len(x) != 8 or x[0] != 'OBS98' or x[6] not in ('0', '1'):
            raise ValueError(f'invalid feedback body in {row["file"]}')
        obs = dict(sample_ms=int(x[2]), x_cm=int(x[3]), y_cm=int(x[4]),
                   speed_cms=int(x[5]), proposal_received=x[6] == '1',
                   probe_mask=int(x[7]))
        if not obs['probe_mask'] >> (m.sender - 1) & 1:
            raise ValueError(f'feedback {row["file"]} lost its own mask bit')
        out.setdefault(r, {}).setdefault(m.sender, obs)
    return out


def legacy_flag(proposal_received: bool, sender_is_leader: bool) -> bool:
    """Stage 9.8 semantics for the feedback's proposal bit.

    ``g_proposalAccepted`` was only ever set on radio receipt
    (stage98/native_cpp.cc:651), and a leader never receives its own broadcast,
    so under legacy semantics the leader's own bit is always 0 no matter what
    the payload says. This one function is the entire behavioural difference
    between the two accounting eras.
    """
    return bool(proposal_received) and not sender_is_leader


def replay_arm(native: Path, inputs: Path, *, semantics: str = 'corrected',
               mode: str = 'cost', switch_bytes: int = 1500,
               hysteresis_bytes: int = 300,
               gain_multiplier_bytes: int = 24000) -> dict:
    """Replay the selector round by round under one feedback semantics.

    ``legacy`` forces the leader's own proposal flag to 0, which is what Stage
    9.8 recorded (``received = g_proposalAccepted`` was never true for the
    sender of the proposal). ``corrected`` uses the recorded flag as-is.
    """
    if semantics not in ('legacy', 'corrected'):
        raise ValueError("semantics must be 'legacy' or 'corrected'")
    if mode not in ('cost', 'score'):
        raise ValueError("mode must be 'cost' or 'score'")

    meta = json.loads((inputs / 'stage97_input.json').read_text())
    rsu_x, rsu_y = meta['rsu_x_cm'] / 100.0, meta['rsu_y_cm'] / 100.0
    roles = _rows(inputs / 'initial_roles.csv')
    committee = tuple(int(s[1:]) for s in roles[0]['committee'].split(';'))
    outcomes = _rows(native / 'round_outcomes.csv')
    if len(outcomes) != 4:
        raise ValueError('expected a 4-round arm')
    leaders = [int(r['leader'][1:]) for r in outcomes]
    decisions = {int(r['from_round']): r
                 for r in _rows(native / 'online_decisions.csv')}
    # A fixed-mode arm never acts on the selector's choice (blocked_by=fixed_mode
    # on every decision), so its logged leader sequence is not a decision the
    # replay could reproduce; only its scores are. Autonomous arms (cost/score)
    # must reproduce the leader sequence too.
    arm_fixed = all(d['blocked_by'] == 'fixed_mode' and int(d['switched']) == 0
                    for d in decisions.values())
    feedback = load_feedback(native, inputs)
    record_path = native / 'stage982_run_record.json'
    config = json.loads(record_path.read_text()).get('config', {}) if record_path.is_file() else {}
    max_switch_requests = config.get('max_switch_requests')

    hist: dict[int, History] = {}
    last_switch = 0
    switch_requests = 0
    rounds = []
    for r in range(3):
        for u in committee:
            h = hist.setdefault(u, History())
            h.opportunities += 1
            obs = feedback.get(r, {}).get(u)
            if obs is None:
                continue
            received = legacy_flag(obs['proposal_received'],
                                   u == leaders[r]) if semantics == 'legacy' \
                else obs['proposal_received']
            h.received += 1
            h.proposals += 1 if received else 0
            h.probe_opportunities += 19
            h.observed_probe_senders += bin(obs['probe_mask']).count('1') - 1
            h.sample = (obs['sample_ms'], obs['x_cm'], obs['y_cm'],
                        obs['speed_cms'], received)
        decision_s = float(decisions[r]['decision_s'])
        d = select_detailed(committee, leaders[r], hist,
                            round(decision_s * 1000), rsu_x, rsu_y, mode,
                            r + 1 - last_switch, switch_bytes, 12000.0,
                            hysteresis_bytes, gain_multiplier_bytes)
        if d.chosen != leaders[r]:
            if max_switch_requests is not None and switch_requests >= max_switch_requests:
                d.chosen = leaders[r]
                d.blocked_by = 'request_budget_exhausted'
            else:
                last_switch = r + 1
                switch_requests += 1
        logged = decisions[r]
        rounds.append(dict(
            from_round=r, decision_s=decision_s,
            expected_next=leaders[r + 1], chosen=d.chosen,
            flipped=d.chosen != leaders[r + 1],
            base_score=d.previous_score, logged_base=float(logged['old_score']),
            best_uid=d.best_uid, best_score=d.best_score,
            logged_best=int(logged['best_candidate'][1:]),
            best_gain_bytes=d.best_gain_bytes,
            logged_gain=float(logged['best_gain_bytes']),
            gate_bytes=d.gate_bytes, blocked_by=d.blocked_by,
            logged_blocked_by=logged['blocked_by']))

    diverged = [x for x in rounds if x['flipped']]
    leader_ok = (all(not x['flipped'] for x in rounds) if not arm_fixed
                 else True)  # fixed arms never act on the choice; nothing to reproduce
    check = dict(
        arm_fixed=arm_fixed,
        leader_sequence_ok=leader_ok,
        score_ok=all(abs(x['base_score'] - x['logged_base']) <= 1e-6
                     for x in rounds),
        best_ok=all(x['best_uid'] == x['logged_best'] for x in rounds),
        gain_ok=all(abs(x['best_gain_bytes'] - x['logged_gain']) <= 1e-6
                    for x in rounds))
    check['passed'] = (check['score_ok'] and check['best_ok'] and check['gain_ok']
                       and leader_ok) or semantics == 'legacy'
    return dict(schema='macc_stage983_replay_v1', semantics=semantics, mode=mode,
                committee=list(committee), rounds=rounds,
                flipped_rounds=[x['from_round'] for x in diverged],
                self_check=check)


def compare(native: Path, inputs: Path, **kwargs) -> dict:
    """Both semantics side by side, plus the delta the design asks for."""
    corrected = replay_arm(native, inputs, semantics='corrected', **kwargs)
    legacy = replay_arm(native, inputs, semantics='legacy', **kwargs)
    if not corrected['self_check']['passed']:
        raise ValueError(
            'corrected-semantics replay failed its own self-check against the '
            'arm decision log; the legacy result would be meaningless. '
            f"check={corrected['self_check']}")
    flips = []
    for c, l in zip(corrected['rounds'], legacy['rounds']):
        if c['chosen'] != l['chosen']:
            flips.append(dict(from_round=c['from_round'],
                              corrected_chosen=c['chosen'],
                              legacy_chosen=l['chosen'],
                              corrected_base=c['base_score'],
                              legacy_base=l['base_score'],
                              base_delta=round(l['base_score'] - c['base_score'], 9),
                              gate_bytes=c['gate_bytes'],
                              best_gain_bytes=c['best_gain_bytes'],
                              blocked_by=c['blocked_by']))
    return dict(schema='macc_stage983_replay_compare_v1',
                native=str(native), inputs=str(inputs),
                self_check=corrected['self_check'],
                decision_flips=flips,
                verdict=('decision-identical' if not flips
                         else f'{len(flips)} decision flip(s) at rounds '
                              f'{[f["from_round"] for f in flips]}'),
                corrected=corrected, legacy=legacy)
