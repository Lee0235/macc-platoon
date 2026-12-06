"""Trajectory and work-point inputs for Stage 9.8.1.

A "trajectory" is a non-overlapping episode window taken from the recorded
SUMO run. Each window is a genuine SUMO vehicle configuration (different
spacings, speeds and fleet extent), but all five windows come from one SUMO
run, so they are NOT independent scenarios. That limitation is stated in every
report this module feeds.

The roadside unit is placed at the platoon centroid of the window, so the two
axes stay separable: the trajectory changes the fleet shape, the link-budget
level changes the propagation environment, and the mean distance from vehicle
to RSU is held approximately constant instead of drifting with time.
"""
from __future__ import annotations
import json
from pathlib import Path
from macc_platoon.stage9.bundle import VEHICLES, read_mobility, _sample
from macc_platoon.stage98.prepare import prepare

DEFAULT_STARTS = (25.8, 33.8, 41.8, 49.8, 57.8)
LEAD_MS = 2000
RSU_Y_CM = 200


def tag(start_s: float) -> str:
    return f"t{int(round(start_s * 10)):04d}"


def centroid(frames, start_s: float) -> tuple[float, float]:
    """Platoon centroid (metres) at the window opening."""
    _, shot = _sample(frames, start_s)
    xs = [shot[v][0] for v in VEHICLES if shot[v][3]]
    ys = [shot[v][1] for v in VEHICLES if shot[v][3]]
    if len(xs) != len(VEHICLES):
        raise ValueError(f"trajectory {start_s}: fleet incomplete at window opening")
    return sum(xs) / len(xs), sum(ys) / len(ys)


def geometry(mobility: Path, start_s: float) -> dict:
    """Fleet extent and vehicle-to-RSU distance range for one window."""
    frames = read_mobility(mobility)
    cx, cy = centroid(frames, start_s)
    _, shot = _sample(frames, start_s)
    dist = {v: ((shot[v][0] - cx) ** 2 + (shot[v][1] - RSU_Y_CM / 100.0) ** 2) ** 0.5
            for v in VEHICLES}
    xs = [shot[v][0] for v in VEHICLES]
    return dict(start_s=start_s, centroid_x_m=cx, centroid_y_m=cy,
                fleet_extent_m=max(xs) - min(xs),
                min_distance_m=min(dist.values()), max_distance_m=max(dist.values()),
                mean_distance_m=sum(dist.values()) / len(dist),
                per_vehicle_distance_m=dist)


def build(mobility: Path, root: Path, starts=DEFAULT_STARTS) -> dict:
    """Create one validated input directory per trajectory window."""
    mobility = Path(mobility).resolve()
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    index = {"schema": "macc_stage981_trajectories_v1", "mobility": str(mobility),
             "rsu_placement": "platoon_centroid_at_window_open",
             "note": ("All windows are cut from a single SUMO run. They vary the fleet "
                      "configuration and the distance ordering of candidates, not the "
                      "scenario, and must not be reported as independent scenarios."),
             "trajectories": []}
    for start in starts:
        geometry_row = geometry(mobility, start)
        out = root / tag(start)
        if out.exists() and any(out.iterdir()):
            raise RuntimeError(f"trajectory directory already populated: {out}")
        meta = prepare(mobility, out, seed=1, start_s=float(start), lead_ms=LEAD_MS,
                       rsu_x_cm=int(round(geometry_row["centroid_x_m"] * 100)),
                       rsu_y_cm=RSU_Y_CM)
        entry = dict(tag=tag(start), directory=str(out),
                     rsu_x_cm=meta["rsu_x_cm"], rsu_y_cm=meta["rsu_y_cm"],
                     initial_leader=meta["initial_leader"],
                     initial_members=meta["initial_members"],
                     input_sha256=meta["files_sha256"], **geometry_row)
        entry.pop("per_vehicle_distance_m", None)
        entry["per_vehicle_distance_m"] = {k: round(v, 3) for k, v in
                                           geometry_row["per_vehicle_distance_m"].items()}
        index["trajectories"].append(entry)
    (root / "trajectories.json").write_text(
        json.dumps(index, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf8")
    return index


def load(root: Path) -> dict:
    root = Path(root).resolve()
    index = json.loads((root / "trajectories.json").read_text(encoding="utf8"))
    if index.get("schema") != "macc_stage981_trajectories_v1":
        raise ValueError("wrong trajectory index schema")
    return index
