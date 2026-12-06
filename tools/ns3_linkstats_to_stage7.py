#!/usr/bin/env python3
"""Convert externally exported ns-3 link-window statistics to a radio profile.

Input is a *normalized* CSV exported by an ns-3 instrumentation script:
 time_ms,src,dst,tx_count,rx_count,rate_mbps,propagation_ms
Link-window counts are aggregated empirical loss estimates, not packet-level
replay and NOT a claim this script executes ns-3. dst=BCAST sets broadcast
physical frame parameters; individual receiver links are separate rows.
"""
import argparse
import csv
import math
from pathlib import Path


def convert(source: Path, output: Path) -> int:
    points = []
    with source.open(newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        required = {"time_ms", "src", "dst", "tx_count", "rx_count",
                    "rate_mbps", "propagation_ms"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("ns-3 link stats missing required columns")
        prev = {}
        for row in reader:
            src, dst = row["src"].strip(), row["dst"].strip()
            t = float(row["time_ms"])
            tx, rx = int(row["tx_count"]), int(row["rx_count"])
            rate, prop = float(row["rate_mbps"]), float(row["propagation_ms"])
            if (not src or not dst or not all(map(math.isfinite, (t, rate, prop)))
                    or t < 0 or tx <= 0 or not 0 <= rx <= tx or rate <= 0 or prop < 0):
                raise ValueError("bad external ns-3 link-window record")
            key = (src, dst)
            if key in prev and t <= prev[key]:
                raise ValueError("link window timestamps must strictly increase")
            prev[key] = t
            # Profile rejects p=1, so cap empirical 100% loss at 0.999 to
            # make the assumed upper bound explicit; report this caveat.
            points.append((t, src, dst, min(.999, 1-rx/tx), rate, prop))
    if not points:
        raise ValueError("empty external link statistics")
    points.sort(key=lambda x: (x[1], x[2], x[0]))
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["time_ms", "src", "dst", "loss_probability",
                         "rate_mbps", "propagation_ms"])
        writer.writerows(points)
    return len(points)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print("normalized", convert(args.input, args.output), "link windows")


if __name__ == "__main__":
    main()
