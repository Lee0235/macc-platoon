#!/usr/bin/env python3
"""Convert SUMO FCD timestep/vehicle XML into Stage 7 1D mobility CSV.

This preserves x coordinate and instantaneous speed only. It does NOT model
road-network geometry, lane-change collisions, or wireless propagation.
Vehicle identifiers not in V### form are mapped in encounter order.
"""
import argparse
import csv
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def convert(src: Path, dst: Path, mapping_file: Path | None = None):
    mapping: dict[str, str] = {}
    last = {}
    previous_active: set[str] = set()
    records = []
    for _, elem in ET.iterparse(str(src), events=("end",)):
        if elem.tag != "timestep":
            continue
        time_ms = round(float(elem.attrib["time"]) * 1000, 6)
        current_active = set()
        for vehicle in elem.findall("vehicle"):
            old = vehicle.attrib["id"]
            if old not in mapping:
                mapping[old] = old if re.fullmatch(r"V\d{3,}", old) else f"V{len(mapping)+1:03d}"
                if list(mapping.values()).count(mapping[old]) != 1:
                    raise ValueError("vehicle ID mapping collision")
            uid = mapping[old]
            position = float(vehicle.attrib["x"])
            speed = float(vehicle.attrib.get("speed", "0"))
            records.append((time_ms, uid, position, speed, "true"))
            last[uid] = (position, speed)
            current_active.add(uid)
        for uid in sorted(previous_active - current_active):
            records.append((time_ms, uid, last[uid][0], 0, "false"))
        previous_active = current_active
        elem.clear()
    if not records:
        raise ValueError("input FCD contains no vehicle samples")
    records.sort(key=lambda x: (x[0], x[1]))
    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("w", newline="", encoding="utf-8") as stream:
        w = csv.writer(stream)
        w.writerow(["time_ms", "vehicle_id", "x_m", "speed_mps", "active"])
        w.writerows(records)
    if mapping_file:
        mapping_file.write_text(json.dumps(mapping, indent=2), encoding="utf-8")
    return len(records)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--mapping", type=Path)
    args = p.parse_args()
    print(f"wrote {convert(args.input, args.output, args.mapping)} rows to {args.output}")


if __name__ == "__main__":
    main()
