"""PHY/MAC work-point scan and region freezing.

The scan runs one forced-leader arm per (link-budget level, trajectory) with the
arm's own initial leader. It therefore measures the environment, not the
selector: the same four-member committee, the same schedule, the same signed
inputs, only the propagation exponent changes.

The classification rule is fixed in code BEFORE any level is scanned, so that a
region cannot be chosen after seeing how an adaptive policy performs in it:

  W0 (high reliability): every round of every trajectory is timely certified.
                         If several levels qualify, take the HIGHEST exponent,
                         i.e. the one closest to the decoding edge, because it
                         is the most informative W0.
  W2 (severe degradation): no round is timely certified. Take the LOWEST
                         exponent that qualifies, again the closest edge.
  W1 (transition):         0 < timely < 1. If several levels qualify, take the
                         one whose timely rate is closest to 0.5.

If W1 is empty the grid is declared inadequate and the caller must refine it
rather than invent a work point.
"""
from __future__ import annotations
import csv
import json
from pathlib import Path
from . import runner
from .phy import summarise

LEVELS = (2.0, 2.5, 2.8, 3.1)
COLUMNS = ["level", "trajectory", "candidate", "states_min", "states_mean",
           "timely_rounds", "timely_rate", "ack_max_ms", "per_mean", "per_p90",
           "sinr_median_db", "sinr_p10_db", "drops_at_phy", "socket_bytes", "status",
           "missing_by_round"]


def _existing(dest: Path) -> dict | None:
    summary = dest / "study_result.json"
    if summary.is_file():
        data = json.loads(summary.read_text(encoding="utf8"))
        if data.get("status") == "NATIVE_STAGE981_FORCED_AUDITED":
            return data
    return None


def one(ns3: Path, inputs: Path, mobility: Path, dest: Path, *, level: float,
        plan: str, build_info: dict | None = None, fanout: str = "committee",
        reuse: bool = True) -> dict:
    if reuse and dest.exists():
        cached = _existing(dest)
        if cached:
            return cached
    return runner.run(ns3, inputs, mobility, dest, leader_plan=plan, exponent=level,
                      fanout=fanout, build_info=build_info)["audit"]


def row_for(level: float, tag: str, result: dict, native: Path) -> dict:
    states = result["states_by_round"]
    latencies = [v for v in result["ack_latency_ms"] if v is not None]
    links = summarise(native)["links"] if (Path(native) / "phy_frames.csv").is_file() else []
    if not links:
        links = _load(Path(native) / "phy_links.csv")
    pers = [float(link["per"]) for link in links if link["per"] not in (None, "")]
    sinrs = [float(link["median_sinr_db"]) for link in links
             if link["median_sinr_db"] not in (None, "")]
    return dict(level=level, trajectory=tag, candidate=result["plan"].split(",")[0],
                states_min=min(states), states_mean=round(sum(states) / len(states), 3),
                timely_rounds=result["successful_rounds"],
                timely_rate=round(result["successful_rounds"] / 4.0, 3),
                ack_max_ms=round(max(latencies), 3) if latencies else None,
                per_mean=round(sum(pers) / len(pers), 6) if pers else None,
                per_p90=_quantile(pers, 0.9),
                sinr_median_db=_quantile(sinrs, 0.5),
                sinr_p10_db=_quantile(sinrs, 0.1),
                drops_at_phy=result.get("phy", {}).get("total_dropped"),
                socket_bytes=result["socket_submission_bytes"], status=result["status"],
                missing_by_round="|".join(",".join(detail["missing"])
                                          for detail in result["round_details"]))


def _quantile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return round(ordered[index], 3)


def _load(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(newline="", encoding="utf8") as handle:
        return list(csv.DictReader(handle))


def write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def classify(rows: list[dict]) -> dict:
    """Apply the pre-registered rule to the pooled per-level measurements."""
    levels = sorted({float(row["level"]) for row in rows})
    pooled = {}
    for level in levels:
        subset = [row for row in rows if float(row["level"]) == level]
        timely = sum(int(row["timely_rounds"]) for row in subset)
        total = 4 * len(subset)
        pooled[level] = dict(level=level, timely_rate=round(timely / total, 4),
                             timely_rounds=timely, rounds=total,
                             coverage_mean=round(sum(float(row["states_mean"])
                                                    for row in subset) / len(subset), 3),
                             coverage_min=min(int(row["states_min"]) for row in subset),
                             per_mean=round(_mean([row["per_mean"] for row in subset]), 6),
                             sinr_p10_db=_quantile([row["sinr_p10_db"] for row in subset
                                                    if row["sinr_p10_db"] is not None], 0.1))
    high = [lvl for lvl in levels if pooled[lvl]["timely_rate"] == 1.0]
    none_ok = [lvl for lvl in levels if pooled[lvl]["timely_rate"] == 0.0]
    mid = [lvl for lvl in levels if 0.0 < pooled[lvl]["timely_rate"] < 1.0]
    frozen = {"W0": None, "W1": None, "W2": None}
    if high:
        frozen["W0"] = max(high)
    if mid:
        frozen["W1"] = min(mid, key=lambda lvl: abs(pooled[lvl]["timely_rate"] - 0.5))
    if none_ok:
        frozen["W2"] = min(none_ok)
    return dict(pooled=[pooled[level] for level in levels], frozen=frozen,
                levels=list(levels),
                note=("W0 = highest exponent that still certifies every round; "
                      "W2 = lowest exponent that certifies none; "
                      "W1 = interior level whose timely rate is closest to 0.5."))


def _mean(values):
    clean = [float(v) for v in values if v not in (None, "")]
    return sum(clean) / len(clean) if clean else 0.0
