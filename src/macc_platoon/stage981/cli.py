"""Command line for the Stage 9.8.1 calibration and opportunity audit."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from . import calibrate, cost, inputs, opportunity, predict, report, runner

LEVELS = list(calibrate.LEVELS)


def _root(path) -> Path:
    root = Path(path).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def build_cached(ns3: Path, root: Path) -> dict:
    path = root / "build.json"
    if path.is_file():
        cached = json.loads(path.read_text(encoding="utf8"))
        if cached.get("binary_sha256"):
            return cached
    logdir = root / "build"
    logdir.mkdir(parents=True, exist_ok=True)
    info = runner.build(ns3, logdir)
    payload = dict(version=info["version"], binary_sha256=info["binary_sha256"],
                   configure_command=info["configure_command"],
                   build_command=info["build_command"])
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf8")
    return payload


def cmd_inputs(args) -> dict:
    root = _root(args.root)
    index = inputs.build(Path(args.mobility), root / "inputs")
    return dict(trajectories=len(index["trajectories"]),
                tags=[item["tag"] for item in index["trajectories"]])


def cmd_calibrate(args) -> dict:
    root = _root(args.root)
    ns3 = Path(args.ns3_dir).resolve()
    info = build_cached(ns3, root)
    index = inputs.load(root / "inputs")
    rows = []
    for level in args.levels:
        for trajectory in index["trajectories"]:
            dest = root / "calibration" / f"L{level:.1f}" / trajectory["tag"]
            result = calibrate.one(ns3, Path(trajectory["directory"]), Path(args.mobility),
                                   dest, level=float(level),
                                   plan=trajectory["initial_leader"],
                                   build_info=info)
            rows.append(calibrate.row_for(float(level), trajectory["tag"], result,
                                          dest / "native"))
            calibrate.write(root / "calibration" / "calibration.csv", rows)
    verdict = calibrate.classify(rows)
    (root / "calibration" / "classification.json").write_text(
        json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf8")
    return verdict


def frozen_workpoints(root: Path) -> dict:
    path = root / "calibration" / "classification.json"
    if not path.is_file():
        raise RuntimeError("calibrate first: classification.json is missing")
    verdict = json.loads(path.read_text(encoding="utf8"))
    frozen = verdict["frozen"]
    missing = [name for name, level in frozen.items() if level is None]
    if missing:
        raise RuntimeError(f"calibration produced no work point for {missing}; refine the grid")
    return frozen


def cmd_counterfactual(args) -> dict:
    root = _root(args.root)
    ns3 = Path(args.ns3_dir).resolve()
    info = build_cached(ns3, root)
    index = inputs.load(root / "inputs")
    frozen = frozen_workpoints(root)
    arms = opportunity.run(ns3, index, Path(args.mobility), root / "counterfactual", frozen,
                           build_info=info, calibration_root=root / "calibration")
    analysis = opportunity.analyse(arms, index)
    opportunity.dump(root / "opportunity.json", analysis)
    return analysis["per_work_point"]


def cmd_predict(args) -> dict:
    root = _root(args.root)
    index = inputs.load(root / "inputs")
    arms = report.load_arms(root / "counterfactual" / "counterfactual_arms.csv")
    rows = predict.pairs(arms, index)
    result = predict.analyse(rows)
    report.dump(root / "predictability.json", result)
    report.dump(root / "predictability_pairs.json", rows)
    return result


def cmd_cost(args) -> dict:
    root = _root(args.root)
    ns3 = Path(args.ns3_dir).resolve()
    info = build_cached(ns3, root)
    index = inputs.load(root / "inputs")
    frozen = frozen_workpoints(root)
    out = {}
    for name in args.work_points:
        out[name] = cost.measure(ns3, index, Path(args.mobility),
                                 root / "cost" / name, name, float(frozen[name]),
                                 build_info=info)
        oracle = cost.oracle_candidate(root, name)
        if oracle:
            out[name]["oracle_switch"] = cost.measure_oracle_switch(
                ns3, index, Path(args.mobility), root / "cost" / name, name,
                float(frozen[name]), oracle, build_info=info)
        report.dump(root / "cost" / f"{name}.json", out[name])
    return out


def cmd_report(args) -> dict:
    root = _root(args.root)
    return report.build(root, Path(args.output))


def cmd_all(args) -> dict:
    root = _root(args.root)
    ns3 = Path(args.ns3_dir).resolve()
    steps = {}
    cmd_inputs(args)
    steps["calibration"] = cmd_calibrate(args)
    steps["counterfactual"] = cmd_counterfactual(args)
    steps["predictability"] = cmd_predict(args)
    steps["cost"] = cmd_cost(args)
    steps["report"] = cmd_report(args)
    return steps


def main(argv=None):
    parser = argparse.ArgumentParser(prog="macc-stage981", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("inputs", "calibrate", "counterfactual", "predict", "cost", "all"):
        part = sub.add_parser(name)
        part.add_argument("--root", type=Path, required=True)
        part.add_argument("--mobility", type=Path, required=True)
        if name not in ("inputs", "predict"):
            part.add_argument("--ns3-dir", type=Path, required=True)
        if name in ("calibrate", "all"):
            part.add_argument("--levels", nargs="+", type=float, default=LEVELS)
        if name in ("cost", "all"):
            part.add_argument("--work-points", nargs="+", default=["W0", "W1"])
    part = sub.add_parser("report")
    part.add_argument("--root", type=Path, required=True)
    part.add_argument("--output", type=Path,
                      default=Path("STAGE981_CALIBRATION_REPORT_CN.md"))

    args = parser.parse_args(argv)
    if args.command == "inputs":
        result = cmd_inputs(args)
    elif args.command == "calibrate":
        result = cmd_calibrate(args)
    elif args.command == "counterfactual":
        result = cmd_counterfactual(args)
    elif args.command == "predict":
        result = cmd_predict(args)
    elif args.command == "cost":
        result = cmd_cost(args)
    elif args.command == "report":
        result = cmd_report(args)
    else:
        result = cmd_all(args)
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
