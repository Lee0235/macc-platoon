"""Offline counterfactual: what each candidate would have delivered as leader.

Each arm pins one committee member as leader for all four rounds, with byte-
identical signed inputs, trajectory, propagation environment and RNG stream.
The arm is therefore the answer to "what would this node have done?", measured
rather than modelled. An online policy cannot use these outcomes; they are the
performance ceiling that decides whether adapting is worth anything at all.
"""
from __future__ import annotations
import csv
import json
from pathlib import Path
from macc_platoon.stage981 import calibrate


def run(ns3: Path, trajectories: dict, mobility: Path, root: Path, workpoints: dict,
        *, build_info: dict | None = None, reuse: bool = True,
        calibration_root: Path | None = None) -> list[dict]:
    root = Path(root).resolve()
    rows = []
    for name, level in sorted(workpoints.items()):
        for trajectory in trajectories["trajectories"]:
            tag = trajectory["tag"]
            for candidate in trajectory["initial_members"]:
                dest = root / name / tag / candidate
                calibration_arm = (Path(calibration_root) / f"L{float(level):.1f}" / tag
                                   if calibration_root else None)
                if (reuse and calibration_arm is not None
                        and candidate == trajectory["initial_leader"]
                        and (calibration_arm / "study_result.json").is_file()):
                    result = json.loads((calibration_arm / "study_result.json")
                                        .read_text(encoding="utf8"))
                    dest = calibration_arm
                else:
                    result = calibrate.one(ns3, Path(trajectory["directory"]), mobility,
                                           dest, level=float(level), plan=candidate,
                                           build_info=build_info, reuse=reuse)
                rows.append(dict(work_point=name, level=level, trajectory=tag,
                                 candidate=candidate,
                                 states_min=min(result["states_by_round"]),
                                 states="|".join(str(v) for v in result["states_by_round"]),
                                 timely="|".join("1" if v else "0"
                                                 for v in result["timely_by_round"]),
                                 timely_rounds=result["successful_rounds"],
                                 ack_ms="|".join("" if v is None else f"{v:.3f}"
                                                 for v in result["ack_latency_ms"]),
                                 socket_bytes=result["socket_submission_bytes"],
                                 arm_dir=str(dest), status=result["status"]))
    _write(root / "counterfactual_arms.csv", list(rows[0].keys()), rows)
    return rows


def analyse(arms: list[dict], trajectories: dict) -> dict:
    """Safety-feasible oracle: timely QC/ACK first, then coverage and costs.

    It is an OFFLINE clairvoyant comparison, NOT an online policy and
    does not include the switching cost of a dynamic oracle plan.
    """
    leaders = {item["tag"]: item["initial_leader"] for item in trajectories["trajectories"]}
    committees = {item["tag"]: set(item["initial_members"]) for item in trajectories["trajectories"]}
    index: dict[tuple, dict[str, dict]] = {}
    for arm in arms:
        index.setdefault((arm["work_point"], arm["trajectory"]), {})[arm["candidate"]] = arm
    rounds = []
    for (work_point, tag), by_candidate in sorted(index.items()):
        reference = leaders[tag]
        if set(by_candidate)!=committees[tag] or reference not in by_candidate:
            raise ValueError("incomplete or non-committee counterfactual arms")
        if any(arm["status"]!="NATIVE_STAGE981_FORCED_AUDITED" for arm in by_candidate.values()):
            raise ValueError("unsigned/unverified counterfactual arm")
        for round_id in range(4):
            table = {}
            for candidate, arm in by_candidate.items():
                table[candidate] = dict(
                    states=int(arm["states"].split("|")[round_id]),
                    timely=int(arm["timely"].split("|")[round_id]),
                    ack=arm["ack_ms"].split("|")[round_id],
                    bytes=int(arm["socket_bytes"]))
            states = {name: value["states"] for name, value in table.items()}
            timely = {name: value["timely"] for name, value in table.items()}
            oracle = max(sorted(table), key=lambda name: (
                table[name]["timely"],  # cannot prefer failed high-coverage report
                table[name]["states"],
                -float(table[name]["ack"] or 1e9),
                -table[name]["bytes"]))
            rounds.append(dict(
                work_point=work_point, trajectory=tag, round=round_id,
                reference=reference, reference_states=states[reference],
                reference_timely=timely[reference],
                oracle=oracle, oracle_states=states[oracle], oracle_timely=timely[oracle],
                oracle_legal=1, oracle_policy="timely_first_fixed_committee",
                state_spread=max(states.values()) - min(states.values()),
                timely_votes=sum(timely.values()),
                switch_would_help=int(timely[reference] == 0 and timely[oracle] == 1),
                all_candidates_identical=int(len(set(states.values())) == 1
                                             and len(set(timely.values())) == 1),
                **{f"states_{name}": value for name, value in states.items()},
                **{f"timely_{name}": value for name, value in timely.items()}))
    summary = {}
    for work_point in sorted({row["work_point"] for row in rounds}):
        subset = [row for row in rounds if row["work_point"] == work_point]
        summary[work_point] = dict(
            rounds=len(subset),
            rounds_with_any_failure=sum(1 for row in subset if row["timely_votes"] < 4),
            rounds_with_disagreement=sum(1 for row in subset
                                         if not row["all_candidates_identical"]),
            rounds_where_reference_fails=sum(1 for row in subset
                                             if row["reference_timely"] == 0),
            rounds_where_switching_would_help=sum(row["switch_would_help"] for row in subset),
            mean_state_spread=round(sum(row["state_spread"] for row in subset) / len(subset), 3),
            max_state_spread=max(row["state_spread"] for row in subset),
            salvageable_legal_rounds=sum(row["switch_would_help"] for row in subset))
    columns = list(dict.fromkeys(key for row in rounds for key in row))
    # No implicit mutation of the historical Stage981 experiment tree.
    # Caller writes the returned JSON/CSV in its Stage982 output location.
    return dict(schema="stage982_feasible_timely_oracle_v1",
        note=("Only current fixed-committee candidates are legal. This oracle sees "
              "future counterfactual outcomes, ignores dynamic switch overhead "
              "and is not a deployable online policy."),
        per_work_point=summary, rounds=rounds)


def _write(path: Path, columns, rows) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with Path(path).open("w", newline="", encoding="utf8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def dump(path: Path, data) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                          encoding="utf8")
