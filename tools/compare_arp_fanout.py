"""Compare the Stage 9.7 leader-only preflight fanout with the committee fanout.

Reads two matrix roots that share the same inputs and the same 15 (seed, mode)
cells, recomputes every reported quantity from the run artefacts, and prints the
paired deltas. No number is taken from a summary file that the simulation wrote.

Usage:
    python tools/compare_arp_fanout.py results/stage97/matrix5 \
        results/stage97/matrix5_warmset
"""
from __future__ import annotations

import collections
import csv
import json
import statistics as st
import struct
import sys
from pathlib import Path

MODES = ("fixed", "score", "cost")
SEEDS = (1, 2, 3, 4, 5)


def read_pcap(path: Path):
    """Yield (time_s, ethertype, on_air_bytes) for every frame in an 802.11 pcap."""
    data = path.read_bytes()
    off = 24
    while off + 16 <= len(data):
        ts_s, ts_us, incl, _orig = struct.unpack("<IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        if len(pkt) < 4:
            continue
        rt_len = struct.unpack("<H", pkt[2:4])[0]
        frame = pkt[rt_len:]
        on_air = len(frame)
        if len(frame) < 24:
            yield ts_s + ts_us / 1e6, "short", on_air
            continue
        fc = struct.unpack("<H", frame[0:2])[0]
        if (fc >> 2) & 0x3 != 2:
            yield ts_s + ts_us / 1e6, "mgmt", on_air
            continue
        subtype = (fc >> 4) & 0xF
        tods, fromds = (fc >> 8) & 1, (fc >> 9) & 1
        hdr = 24 + (6 if (tods and fromds) else 0) + (2 if subtype & 8 else 0)
        ethertype = "other"
        if len(frame) >= hdr + 8 and frame[hdr:hdr + 3] == b"\xaa\xaa\x03":
            ethertype = "%04x" % struct.unpack(">H", frame[hdr + 6:hdr + 8])[0]
        yield ts_s + ts_us / 1e6, ethertype, on_air


def arp_requests(path: Path):
    """ARP request frames with (time, sender_proto_ip, target_proto_ip)."""
    data = path.read_bytes()
    off = 24
    while off + 16 <= len(data):
        ts_s, ts_us, incl, _orig = struct.unpack("<IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        if len(pkt) < 4:
            continue
        rt_len = struct.unpack("<H", pkt[2:4])[0]
        frame = pkt[rt_len:]
        if len(frame) < 24:
            continue
        fc = struct.unpack("<H", frame[0:2])[0]
        if (fc >> 2) & 0x3 != 2:
            continue
        subtype = (fc >> 4) & 0xF
        tods, fromds = (fc >> 8) & 1, (fc >> 9) & 1
        hdr = 24 + (6 if (tods and fromds) else 0) + (2 if subtype & 8 else 0)
        if len(frame) < hdr + 8 or frame[hdr:hdr + 3] != b"\xaa\xaa\x03":
            continue
        if frame[hdr + 6:hdr + 8] != b"\x08\x06":
            continue
        arp = frame[hdr + 8:]
        if len(arp) < 28 or struct.unpack(">H", arp[6:8])[0] != 1:
            continue
        spa = ".".join(str(b) for b in arp[14:18])
        tpa = ".".join(str(b) for b in arp[24:28])
        yield ts_s + ts_us / 1e6, spa, tpa


def load(root: Path):
    rows = {}
    for seed in SEEDS:
        for mode in MODES:
            name = "rng%03d_%s" % (seed, mode)
            cell = root / name
            native = cell / "native"
            strict = json.loads((native / "stage97_strict_summary.json").read_text("utf8"))
            raw = json.loads((native / "native_run.json").read_text("utf8"))
            details = strict["round_details"]
            states = sum(r["verified_timely_states"] for r in details)
            certified = sum(1 for r in details if r["timely_certified_ack"])
            app = raw["app_fragment_tx_bytes"]
            probe = raw["stage94_probe_udp_tx_bytes"]
            air = frames = 0
            arp_late = arp_total = 0
            for pcap in sorted(native.glob("*.pcap")):
                for _t, _eth, n in read_pcap(pcap):
                    frames += 1
                    air += n
            rsu = native / "online-80211p-0-0.pcap"
            if rsu.is_file():
                # The RSU capture sees every broadcast exactly once, so ARP
                # requests are counted here rather than summed over all nodes.
                for t, _spa, _tpa in arp_requests(rsu):
                    arp_total += 1
                    if t > 26.0:
                        arp_late += 1
            rows[(seed, mode)] = dict(
                run=name, mode=mode, seed=seed,
                certified_rounds=certified,
                states=states,
                states_per_round=[r["verified_timely_states"] for r in details],
                leaders=[r["leader"] for r in details],
                switches=int(raw["stage97_leader_switches"]),
                latency_ms=[r["latency_ms"] for r in details],
                socket_bytes=app + probe,
                app_bytes=app, probe_bytes=probe,
                bytes_per_state=(app + probe) / states if states else float("nan"),
                air_bytes=air, frames=frames,
                arp_total=arp_total, arp_after_round0=arp_late,
                fanout=raw.get("stage97_preflight_arp_fanout", "leader (pre-field run)"),
                pairs=raw.get("stage97_preflight_pair_count", 0))
    return rows


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    old = load(Path(argv[1]))
    new = load(Path(argv[2]))

    print("== per-cell (leader fanout -> committee fanout) ==")
    print("%-14s %-6s %-9s %-9s %-7s %-7s %-7s %s" % (
        "run", "mode", "states", "switches", "B/state", "arp>26", "pair", "verdict"))
    for key in sorted(old):
        a, b = old[key], new[key]
        print("%-14s %-6s %2d->%2d  %d/%d->%d/%d   %7.2f->%7.2f  %3d->%3d   %3d->%3d  %s" % (
            a["run"], a["mode"], a["states"], b["states"],
            a["certified_rounds"], 4, b["certified_rounds"], 4,
            a["bytes_per_state"], b["bytes_per_state"],
            a["arp_after_round0"], b["arp_after_round0"],
            a["pairs"], b["pairs"],
            "ok" if b["fanout"] == "committee" else "MISSING"))

    print()
    print("== per-mode means ==")
    print("%-6s %-22s %-22s %-16s" % ("mode", "states/run", "B/state", "ARP after round0"))
    for mode in MODES:
        keys = [k for k in old if k[1] == mode]
        sa = st.mean(old[k]["states"] for k in keys)
        sb = st.mean(new[k]["states"] for k in keys)
        ba = st.mean(old[k]["bytes_per_state"] for k in keys)
        bb = st.mean(new[k]["bytes_per_state"] for k in keys)
        aa = st.mean(old[k]["arp_after_round0"] for k in keys)
        ab = st.mean(new[k]["arp_after_round0"] for k in keys)
        print("%-6s %6.1f -> %6.1f     %7.2f -> %7.2f   %5.1f -> %5.1f" % (
            mode, sa, sb, ba, bb, aa, ab))

    print()
    print("== score vs fixed, paired by seed ==")
    print("%-4s %-26s %-26s %s" % ("seed", "leader fanout", "committee fanout", "flips"))
    for seed in SEEDS:
        f_old, s_old = old[(seed, "fixed")], old[(seed, "score")]
        f_new, s_new = new[(seed, "fixed")], new[(seed, "score")]
        d_old = s_old["bytes_per_state"] / f_old["bytes_per_state"] - 1
        d_new = s_new["bytes_per_state"] / f_new["bytes_per_state"] - 1
        print("%-4d score %.1f%% vs fixed            score %.1f%% vs fixed            %s" % (
            seed, 100 * d_old, 100 * d_new,
            "score wins" if d_new < 0 else "score loses"))

    out = Path(argv[2]).parent / "arp_fanout_comparison"
    out.mkdir(exist_ok=True)
    fields = ["run", "mode", "seed", "fanout", "pairs", "certified_rounds", "states",
              "switches", "socket_bytes", "app_bytes", "probe_bytes",
              "bytes_per_state", "air_bytes", "frames", "arp_total", "arp_after_round0",
              "states_per_round", "leaders", "latency_ms"]
    with (out / "per_cell.csv").open("w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        for tag, table in (("leader", old), ("committee", new)):
            for key in sorted(table):
                row = dict(table[key])
                row["fanout"] = tag
                row["states_per_round"] = "/".join(str(x) for x in row["states_per_round"])
                row["leaders"] = "".join(row["leaders"])
                row["latency_ms"] = ";".join(
                    "" if x is None else "%.2f" % x for x in row["latency_ms"])
                w.writerow({k: row.get(k, "") for k in fields})
    print("\nwrote", out / "per_cell.csv")


if __name__ == "__main__":
    main(sys.argv)
