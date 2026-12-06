"""What a leader switch actually costs, measured instead of assumed.

The Stage 9.8 cost arm compares a heuristic score gain, converted with a
24,000 B penalty constant, against an 1,800 B gate. Neither number was ever
tied to a measurement. This module replaces both with measured quantities:

  marginal   the bytes a switch adds when the same committee is already warmed
             and every round re-establishes its configuration anyway,
  l2_enable  the one-off link-layer warm-up that makes a switch possible at all
             (committee-wide fanout versus leader-only fanout),
  recovery   retransmission bytes attributable to the switch.

`marginal` is measured by running the same arm with a leader plan that switches
in round 2 and comparing it with the plan that does not switch.
"""
from __future__ import annotations
import csv
import json
from pathlib import Path
from . import calibrate

KIND_NAMES = {1: "CONFIG", 2: "STATE", 3: "PROPOSAL", 4: "VOTE", 5: "REPORT", 6: "ACK",
              7: "NACK", 8: "CONFIG_ACK", 9: "ACTIVATE", 10: "LINK_FEEDBACK",
              11: "LINK_PROBE"}
CONTROL = {"CONFIG", "CONFIG_ACK", "ACTIVATE"}


def _read(path: Path) -> list[dict]:
    if not Path(path).is_file():
        return []
    with Path(path).open(newline="", encoding="utf8") as handle:
        return list(csv.DictReader(handle))


def byte_split(native: Path) -> dict[str, int]:
    kinds = {row["id"]: int(row["kind"]) for row in _read(native / "tx_messages.csv")}
    out: dict[str, int] = {}
    for row in _read(native / "tx_fragments.csv"):
        name = KIND_NAMES.get(kinds.get(row["id"]), "OTHER")
        out[name] = out.get(name, 0) + int(row["app_wire_bytes"])
    return out


def run_marginal(ns3, trajectory, mobility, dest, *, level, leader_a, leader_b,
                 build_info=None, reuse=True) -> dict:
    plan = f"{leader_a},{leader_a},{leader_b},{leader_b}"
    result = calibrate.one(ns3, Path(trajectory["directory"]), mobility, dest,
                           level=float(level), plan=plan, build_info=build_info,
                           reuse=reuse)
    native = Path(dest) / "native"
    return dict(plan=plan, trajectory=trajectory["tag"], level=level,
                socket_bytes=result["socket_submission_bytes"],
                app_bytes=result["app_fragment_tx_bytes"],
                timely_rounds=result["successful_rounds"],
                states="|".join(str(v) for v in result["states_by_round"]),
                control_bytes=sum(v for k, v in byte_split(native).items() if k in CONTROL),
                split=byte_split(native),
                retransmissions=len([row for row in _read(native / "recovery_events.csv")
                                     if row.get("status") not in (None, "")]),
                native=native)


def measure(ns3, trajectories: dict, mobility: Path, root: Path, work_point: str,
            level: float, *, build_info=None, reuse=True) -> dict:
    root = Path(root).resolve()
    rows = []
    for trajectory in trajectories["trajectories"]:
        members = sorted(trajectory["initial_members"])
        reference = trajectory["initial_leader"]
        other = next(name for name in members if name != reference)
        base = calibrate.one(ns3, Path(trajectory["directory"]), mobility,
                             root / "baseline" / trajectory["tag"], level=float(level),
                             plan=reference, build_info=build_info, reuse=reuse)
        base_native = root / "baseline" / trajectory["tag"] / "native"
        switch = run_marginal(ns3, trajectory, mobility,
                              root / "switch" / trajectory["tag"], level=float(level),
                              leader_a=reference, leader_b=other,
                              build_info=build_info, reuse=reuse)
        base_split = byte_split(base_native)
        rows.append(dict(
            trajectory=trajectory["tag"], work_point=work_point, level=level,
            reference=reference, switched_to=other,
            base_bytes=base["socket_submission_bytes"],
            switch_bytes=switch["socket_bytes"],
            delta_bytes=switch["socket_bytes"] - base["socket_submission_bytes"],
            base_control=sum(v for k, v in base_split.items() if k in CONTROL),
            switch_control=switch["control_bytes"],
            delta_control=switch["control_bytes"] - sum(v for k, v in base_split.items()
                                                        if k in CONTROL),
            base_timely=base["successful_rounds"], switch_timely=switch["timely_rounds"],
            base_states="|".join(str(v) for v in base["states_by_round"]),
            switch_states=switch["states"],
            distinct_control=self_consistent_control(base_split, switch["split"])))
    warmup = measure_warmup(ns3, trajectories, mobility, root / "warmup", work_point,
                            level, build_info=build_info, reuse=reuse)
    summary = dict(work_point=work_point, level=level, per_trajectory=rows,
                   marginal_bytes_mean=_mean([row["delta_bytes"] for row in rows]),
                   marginal_control_bytes_mean=_mean([row["delta_control"] for row in rows]),
                   reliability_delta_mean=_mean([row["switch_timely"] - row["base_timely"]
                                                 for row in rows]),
                   l2_enable=warmup)
    _write(root / "handoff_cost.csv", list(rows[0].keys()), rows)
    return summary


def self_consistent_control(base_split: dict, switch_split: dict) -> int:
    """Control bytes are per-round, so a switch must not change their total."""
    return sum(switch_split.get(name, 0) - base_split.get(name, 0)
               for name in CONTROL)


def measure_warmup(ns3, trajectories: dict, mobility: Path, root: Path, work_point: str,
                   level: float, *, build_info=None, reuse=True) -> dict:
    """Committee-wide fanout is what makes a later switch resolvable at L2."""
    root = Path(root).resolve()
    rows = []
    for trajectory in trajectories["trajectories"][:1]:
        plan = trajectory["initial_leader"]
        out = {}
        for fanout in ("leader", "committee"):
            result = calibrate.one(ns3, Path(trajectory["directory"]), mobility,
                                   root / fanout / trajectory["tag"], level=float(level),
                                   plan=plan, build_info=build_info, reuse=reuse,
                                   fanout=fanout)
            out[fanout] = result
        rows.append(dict(trajectory=trajectory["tag"],
                         leader_fanout_bytes=out["leader"]["preflight_probe_bytes"],
                         committee_fanout_bytes=out["committee"]["preflight_probe_bytes"],
                         enabling_cost_bytes=(out["committee"]["preflight_probe_bytes"]
                                              - out["leader"]["preflight_probe_bytes"]),
                         leader_timely=out["leader"]["successful_rounds"],
                         committee_timely=out["committee"]["successful_rounds"]))
    _write(root / "warmup_cost.csv", list(rows[0].keys()), rows)
    return dict(rows=rows,
                enabling_cost_bytes=_mean([row["enabling_cost_bytes"] for row in rows]))


def measure_oracle_switch(ns3, trajectories: dict, mobility: Path, root: Path,
                          work_point: str, level: float, oracle: str, *,
                          build_info=None, reuse=True) -> dict:
    """Switch to the candidate the counterfactual shows is best, in the last round.

    This is the benefit side of the same ledger: the control bytes paid and the
    rounds recovered when the policy switches to the candidate an omniscient
    observer of the same observations would have picked.
    """
    root = Path(root).resolve()
    rows = []
    for trajectory in trajectories["trajectories"]:
        reference = trajectory["initial_leader"]
        plan = f"{reference},{reference},{reference},{oracle}"
        result = calibrate.one(ns3, Path(trajectory["directory"]), mobility,
                               root / "oracle_switch" / trajectory["tag"],
                               level=float(level), plan=plan,
                               build_info=build_info, reuse=reuse)
        native = root / "oracle_switch" / trajectory["tag"] / "native"
        base_dir = root / "baseline" / trajectory["tag"]
        base = json.loads((base_dir / "study_result.json").read_text(encoding="utf8"))
        base_control = sum(v for k, v in byte_split(base_dir / "native").items()
                           if k in CONTROL)
        rows.append(dict(trajectory=trajectory["tag"], work_point=work_point,
                         level=level, plan=plan, oracle=oracle,
                         base_bytes=base["socket_submission_bytes"],
                         switch_bytes=result["socket_submission_bytes"],
                         delta_bytes=result["socket_submission_bytes"]
                         - base["socket_submission_bytes"],
                         base_control=base_control,
                         switch_control=sum(v for k, v in byte_split(native).items()
                                            if k in CONTROL),
                         base_timely=base["successful_rounds"],
                         switch_timely=result["successful_rounds"],
                         base_states="|".join(str(v) for v in base["states_by_round"]),
                         switch_states="|".join(str(v) for v in result["states_by_round"])))
    _write(root / "oracle_switch.csv", list(rows[0].keys()), rows)
    return dict(oracle=oracle, per_trajectory=rows,
                delta_rounds_mean=_mean([row["switch_timely"] - row["base_timely"]
                                         for row in rows]),
                delta_bytes_mean=_mean([row["delta_bytes"] for row in rows]),
                delta_control_mean=_mean([row["switch_control"] - row["base_control"]
                                          for row in rows]))


def oracle_candidate(root: Path, work_point: str) -> str | None:
    """Candidate with the most delivered states at a work point (offline upper bound)."""
    path = Path(root) / "opportunity.json"
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf8"))
    totals: dict[str, int] = {}
    for row in data.get("rounds", []):
        if row["work_point"] != work_point:
            continue
        for key, value in row.items():
            if key.startswith("states_"):
                totals[key[7:]] = totals.get(key[7:], 0) + int(value)
    if not totals:
        return None
    return max(totals, key=lambda name: totals[name])


def _mean(values):
    clean = [v for v in values if v is not None]
    return round(sum(clean) / len(clean), 2) if clean else None


def _write(path: Path, columns, rows) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with Path(path).open("w", newline="", encoding="utf8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
