"""Optional simple plot of model outputs (not real vehicular measurements)."""
import argparse
import csv
from pathlib import Path
import matplotlib.pyplot as plt

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", type=Path, default=Path("results/sweep_summary.csv"))
    p.add_argument("--output", type=Path, default=Path("figures/model_load.png"))
    args = p.parse_args()
    with args.input.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for strategy in ("direct", "aggregation", "quorum", "adaptive"):
        r = sorted((x for x in rows if x["strategy"] == strategy),
                   key=lambda x: int(x["n_vehicles"]))
        plt.plot([int(x["n_vehicles"]) for x in r],
                 [float(x["mean_total_bytes"]) for x in r],
                 marker="o", label=strategy)
    plt.xlabel("Vehicles per platoon")
    plt.ylabel("Total application-level transmitted bytes")
    plt.title("Protocol-level simulation (not measured V2X traffic)")
    plt.legend()
    plt.tight_layout()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(args.output, dpi=180)
    print("Saved", args.output)

if __name__ == "__main__":
    main()
