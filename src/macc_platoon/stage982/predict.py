"""Does a delivered probe observation predict the next round's delivery?

Condition B of the Stage 9.8.1 design. For each candidate arm k the observation
Q(k,t) is the signed probe reception ratio that k itself reported after round t,
and the label Y(k,t+1) is whether k actually produced a timely certified report
in round t+1 of that same arm. Using the arm's own Q keeps observation and
outcome in the same traffic realisation instead of splicing two arms together.

The comparison baseline is the geometric score the selector already uses: the
candidate's own reported distance to the RSU. If Q cannot beat distance, the
online observation adds nothing. If Y has no variance, no predictor can be
validated and the honest answer is "not identifiable at this work point".
"""
from __future__ import annotations
import csv
import math
from pathlib import Path
from .feedback import probe_feature

LANE_OFFSET_M = 3.6  # vehicle lane y=-1.6 m, RSU y=+2.0 m


def pairs(arms: list[dict], trajectories: dict) -> list[dict]:
    index = {item["tag"]: item for item in trajectories["trajectories"]}
    out = []
    for arm in arms:
        native = Path(arm["arm_dir"]) / "native"
        if not native.is_dir() and "root" in trajectories:
            native = Path(trajectories["root"]) / "counterfactual" / arm["work_point"] / arm["trajectory"] / arm["candidate"] / "native"
        observations = _read(native / "probe_observations.csv")
        outcomes = _read(native / "round_outcomes.csv")
        trajectory = index[arm["trajectory"]]
        rsu_x = int(trajectory["rsu_x_cm"]) / 100.0
        states = _states(Path(trajectory["directory"]) / "states.csv")
        fleet = _fleet(Path(trajectory["directory"]) / "states.csv")
        candidate = arm["candidate"]
        # Online Stage982 updates probe history ONLY upon a signed feedback
        # actually arriving at the RSU before the next decision. Stage981
        # forced-arm logs carry the same signed RX, but no online selector.
        rx_feedback={(int(m["round"]),m["source"]):float(m["verified_s"])
                     for m in _read(native / "rx_messages.csv")
                     if m["kind"]=="10" and m["receiver"]=="RSU"}
        total_received=0
        feedback_rounds=0
        for round_id in range(3):
            row = next((item for item in observations
                        if int(item["round"]) == round_id
                        and item["candidate"] == candidate), None)
            if row is None:
                continue
            time=rx_feedback.get((round_id,candidate))
            next_decision=float(outcomes[round_id]["round_start_s"])+0.455
            if time is None or time>next_decision+1e-6:
                continue  # unavailable at RSU, so no predictor label
            total_received+=int(row["probe_heard"])
            feedback_rounds+=1
            position = states.get((round_id, candidate))
            radius = None if position is None else _radius(fleet.get(round_id, {}), position)
            out.append(dict(work_point=arm["work_point"], trajectory=arm["trajectory"],
                            candidate=candidate, round=round_id,
                            # The scheduler allocates 19 OTHER-vehicle slots,
                            # whether or not a sender manages to transmit.
                            # Match Stage982 runtime estimator, not an
                            # omniscient denominator of actual transmissions.
                            probe_ratio=(total_received+1)/(19*feedback_rounds+2),
                            probe_ratio_instant=probe_feature(int(row["probe_heard"]))["beta_smoothed"],
                            received_feedback_rounds=feedback_rounds,
                            probe_ratio_scheduled=probe_feature(int(row["probe_heard"]))["scheduled_ratio"],
                            probe_ratio_attempted=(
                                int(row["probe_heard"])/int(row["opportunities"])
                                if int(row["opportunities"]) else None),
                            probe_heard=int(row["probe_heard"]),
                            opportunities_scheduled=19,
                            opportunities_attempted=int(row["opportunities"]),
                            distance_m=None if position is None else round(
                                math.hypot(position - rsu_x, LANE_OFFSET_M), 3),
                            coverage_radius_m=None if radius is None else round(radius, 3),
                            next_state=int(outcomes[round_id + 1]["states_collected"]),
                            label=int(outcomes[round_id + 1]["timely"])))
    if any(row["probe_heard"]<0 or row["probe_heard"]>19 or
           row["opportunities_attempted"]>19 or
           (row["probe_ratio_attempted"] is not None and row["probe_ratio_attempted"]>1.000001)
           for row in out):
        raise ValueError("invalid Stage982 probe reception/denominator counts")
    missing = [row for row in out if row["distance_m"] is None]
    if missing:
        raise ValueError("candidate position missing from the state input")
    return out


def _read(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(newline="", encoding="utf8") as handle:
        return list(csv.DictReader(handle))


def _states(path: Path) -> dict[tuple[int, str], float]:
    table = {}
    for row in _read(path):
        table[(int(row["round"]), row["vehicle"])] = float(row["x_cm"]) / 100.0
    return table


def _fleet(path: Path) -> dict[int, dict[str, float]]:
    table: dict[int, dict[str, float]] = {}
    for row in _read(path):
        table.setdefault(int(row["round"]), {})[row["vehicle"]] = float(row["x_cm"]) / 100.0
    return table


def _radius(fleet: dict[str, float], center: float) -> float:
    """Worst-case hop the leader would serve: its distance to the farthest vehicle."""
    return max(abs(value - center) for value in fleet.values()) if fleet else 0.0


def auc(scores: list[float], labels: list[int]) -> float | None:
    positives = [s for s, y in zip(scores, labels) if y == 1]
    negatives = [s for s, y in zip(scores, labels) if y == 0]
    if not positives or not negatives:
        return None
    wins = 0.0
    for a in positives:
        for b in negatives:
            wins += 1.0 if a > b else 0.5 if a == b else 0.0
    return wins / (len(positives) * len(negatives))


def permutation(scores: list[float], labels: list[int], blocks: list[str],
                draws: int = 2000, seed: int = 20261026) -> float | None:
    """Block permutation: shuffle scores only inside a work point."""
    observed = auc(scores, labels)
    if observed is None:
        return None
    generator = __import__("random").Random(seed)
    groups: dict[str, list[int]] = {}
    for index, block in enumerate(blocks):
        groups.setdefault(block, []).append(index)
    extreme = 0
    for _ in range(draws):
        shuffled = list(scores)
        for indices in groups.values():
            values = [scores[i] for i in indices]
            generator.shuffle(values)
            for slot, value in zip(indices, values):
                shuffled[slot] = value
        value = auc(shuffled, labels)
        if value is not None and abs(value - 0.5) >= abs(observed - 0.5):
            extreme += 1
    return (extreme + 1) / (draws + 1)


def bootstrap(scores: list[float], labels: list[int], draws: int = 2000,
              seed: int = 20261027) -> tuple[float | None, float | None]:
    """Percentile interval for the AUC, so a 60-pair cell is not over-read."""
    if auc(scores, labels) is None:
        return None, None
    generator = __import__("random").Random(seed)
    n = len(scores)
    values = []
    for _ in range(draws):
        indices = [generator.randrange(n) for _ in range(n)]
        value = auc([scores[i] for i in indices], [labels[i] for i in indices])
        if value is not None:
            values.append(value)
    if not values:
        return None, None
    values.sort()
    return (round(values[int(0.025 * len(values))], 4),
            round(values[min(len(values) - 1, int(0.975 * len(values)))], 4))


def _pooled_confound(rows: list[dict], per_point: dict) -> str:
    """Explain why the pooled AUC is not a predictive claim.

    The three work points are three channel difficulties. Their probe ratios
    occupy disjoint ranges and their label rates differ by construction, so a
    pooled AUC is dominated by "which work point is this" rather than by "which
    candidate is better". Quote the per-work-point values instead.
    """
    spans = []
    for point in sorted(per_point):
        values = per_point[point]["probe_ratio_values"]
        if values:
            spans.append(f"{point} {min(values):.3f}-{max(values):.3f}")
    if not spans:
        return "no per-work-point features were available"
    ordered = sorted((min(per_point[p]["probe_ratio_values"]),
                      max(per_point[p]["probe_ratio_values"])) for p in per_point
                     if per_point[p]["probe_ratio_values"])
    disjoint = all(ordered[i][1] < ordered[i + 1][0] for i in range(len(ordered) - 1))
    verdict = ("the ranges do not overlap, so the pooled value separates work points "
               "rather than candidates" if disjoint
               else "the ranges overlap, but the label rate still differs by work point")
    return ("Pooled AUC is confounded by work point (" + "; ".join(spans) + "): "
            + verdict + ". Report the per-work-point AUCs; never quote the pooled "
            "number as predictive power.")


def analyse(rows: list[dict]) -> dict:
    if not rows:
        return dict(pairs=0, note="no observation/label pairs were produced")
    labels = [row["label"] for row in rows]
    scores = [row["probe_ratio"] for row in rows]
    distance = [-row["distance_m"] for row in rows]
    radius = [-row["coverage_radius_m"] for row in rows]
    blocks = [row["work_point"] for row in rows]
    result = dict(
        pairs=len(rows),
        positives=sum(labels),
        distinct_labels=sorted(set(labels)),
        feature="(cumulative_probes_observed_in_timely_RSU_feedback + 1) / (19 * feedback_rounds + 2)",
        diagnostic_attempted_denominator="received / physical probe TX count, not online available",
        auc_probe=auc(scores, labels),
        auc_distance=auc(distance, labels),
        auc_coverage_radius=auc(radius, labels),
        permutation_p=permutation(scores, labels, blocks),
        note=("These are arm-local OFFLINE pairs; they cannot be imported into the "
              "RSU decision of a different arm. Pooled permutation p does not "
              "establish significance across independent SUMO trajectories. "
              "19 is a scheduled eligible opportunity count, not actual TX."))
    per_point = {}
    for point in sorted({row["work_point"] for row in rows}):
        subset = [row for row in rows if row["work_point"] == point]
        per_point[point] = dict(
            pairs=len(subset), positives=sum(row["label"] for row in subset),
            auc_attempted_diagnostic=auc([row["probe_ratio_attempted"] for row in subset
                                          if row["probe_ratio_attempted"] is not None],
                                         [row["label"] for row in subset
                                          if row["probe_ratio_attempted"] is not None]),
            auc_probe=auc([row["probe_ratio"] for row in subset],
                          [row["label"] for row in subset]),
            auc_probe_ci=bootstrap([row["probe_ratio"] for row in subset],
                                   [row["label"] for row in subset]),
            auc_distance=auc([-row["distance_m"] for row in subset],
                             [row["label"] for row in subset]),
            auc_coverage_radius=auc([-row["coverage_radius_m"] for row in subset],
                                    [row["label"] for row in subset]),
            probe_ratio_values=sorted({row["probe_ratio"] for row in subset}))
    result["per_work_point"] = per_point
    result["pooled_auc_confound"] = _pooled_confound(rows, per_point)
    return result
