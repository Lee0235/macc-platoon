#!/usr/bin/env python3
"""Stage 9.7 contribution-1 verification.

Recomputes, from the raw run directories alone:

  1. build provenance (single binary, ns-3 release, source hashes, return codes)
  2. protocol closure (per-round handover integrity, fail-closed counters)
  3. the three review metrics the TMC draft depends on:
       (a) certified-report success rate inside the 420 ms budget
       (b) total communication overhead including reconfiguration and failures
       (c) actual primary-agent switch count
  4. the measured switch cost, to confront it with the selector's modelled
     switchBytes = 1500 B placeholder.

Writes four CSV files into the directory given by --out. Read-only with respect
to the run directories: nothing under results/ is ever rewritten.
"""
from __future__ import annotations
import argparse
import collections
import csv
import hashlib
import json
import statistics as st
import struct
from pathlib import Path

MODES = ("fixed", "score", "cost")
ROUND0 = 25.25          # first round activation, seconds
PERIOD = 0.700          # round period, seconds


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pcap_frames(path: Path):
    """Yield (time_s, ethertype_or_kind, on_air_bytes) for a radiotap pcap."""
    data = path.read_bytes()
    magic = struct.unpack("<I", data[:4])[0]
    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    off, out = 24, []
    while off + 16 <= len(data):
        ts_s, ts_us, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        rt = struct.unpack("<H", pkt[2:4])[0] if len(pkt) >= 4 else 0
        frame = pkt[rt:]
        on_air = len(frame)
        if len(frame) < 24:
            # 802.11 ACK/CTS and other short control frames: count, cannot classify
            out.append((ts_s + ts_us / 1e6, "short", on_air))
            continue
        fc = struct.unpack("<H", frame[0:2])[0]
        ftype = (fc >> 2) & 0x3
        subtype = (fc >> 4) & 0xF
        if ftype != 2:
            out.append((ts_s + ts_us / 1e6, "mgmt%x" % subtype, on_air))
            continue
        tods = (fc >> 8) & 1
        fromds = (fc >> 9) & 1
        hl = 24 + (6 if (tods and fromds) else 0) + (2 if subtype & 8 else 0)
        eth = "other"
        if len(frame) >= hl + 8 and frame[hl:hl + 3] == b"\xaa\xaa\x03":
            eth = "%04x" % struct.unpack(">H", frame[hl + 6:hl + 8])[0]
        out.append((ts_s + ts_us / 1e6, eth, on_air))
    return out


def bucket(t: float) -> str:
    return "pre" if t < ROUND0 else "r%d" % int((t - ROUND0) // PERIOD)


def load_run(run_dir: Path) -> dict:
    native = run_dir / "native"
    rec = json.loads((native / "stage97_run_record.json").read_text(encoding="utf8"))
    strict = json.loads((native / "stage97_strict_summary.json").read_text(encoding="utf8"))
    nr = json.loads((native / "native_run.json").read_text(encoding="utf8"))
    decisions = list(csv.DictReader((native / "online_decisions.csv").open(encoding="utf8")))
    events = list(csv.DictReader((native / "online_events.csv").open(encoding="utf8")))
    study = json.loads((run_dir / "study_result.json").read_text(encoding="utf8"))
    return dict(native=native, record=rec, strict=strict, nr=nr, study=study,
                decisions=decisions, events=events)


def analyse(runs_root: Path) -> dict:
    build_rows, round_rows, run_rows, switch_rows = [], [], [], []
    for i in range(1, 6):
        for mode in MODES:
            name = "rng%03d_%s" % (i, mode)
            run_dir = runs_root / name
            if not run_dir.is_dir():
                continue
            d = load_run(run_dir)
            rec, strict, nr = d["record"], d["strict"], d["nr"]
            native = d["native"]

            build_rows.append(dict(
                run=name, mode=mode, rng_run=i,
                ns3_version=rec["ns3_version"], configure_version=rec["compile"]["version"],
                binary_sha256=rec["binary_sha256"], run_returncode=rec["run_returncode"],
                host=rec["host"], launch=" ".join(rec["compile"]["build_command"]),
                src_native=rec["source_sha256"]["native_cpp.cc"],
                src_core=rec["source_sha256"]["online_core97.hpp"],
                src_selector=rec["source_sha256"]["selector97.hpp"],
                src_transport=rec["source_sha256"]["transport96.hpp"]))

            # per-round air accounting straight from the pcaps
            frames = collections.defaultdict(lambda: collections.Counter())
            nbytes = collections.defaultdict(lambda: collections.Counter())
            for p in sorted(native.glob("*.pcap")):
                for t, eth, ln in pcap_frames(p):
                    b = bucket(t)
                    frames[b][eth] += 1
                    nbytes[b][eth] += ln

            c = collections.Counter((r["round"], r["event"]) for r in d["events"])
            for rd in strict["round_details"]:
                k = "r%d" % rd["round"]
                tot_f = sum(frames[k].values())
                tot_b = sum(nbytes[k].values())
                round_rows.append(dict(
                    run=name, mode=mode, rng_run=i, round=rd["round"],
                    leader=rd["leader"], leader_view=rd["leader_view"],
                    membership_epoch=rd["membership_epoch"],
                    certified=int(rd["timely_certified_ack"]),
                    latency_ms=("" if rd["latency_ms"] is None else "%.3f" % rd["latency_ms"]),
                    verified_states=rd["verified_timely_states"],
                    config_acks=c[(str(rd["round"]), "config_ack_received")],
                    activations=c[(str(rd["round"]), "config_activated_at_vehicle")],
                    frames=tot_f, air_bytes=tot_b,
                    arp_frames=frames[k]["0806"], arp_bytes=nbytes[k]["0806"],
                    ipv4_frames=frames[k]["0800"], ipv4_bytes=nbytes[k]["0800"]))

            tot_frames = sum(sum(v.values()) for v in frames.values())
            tot_air = sum(sum(v.values()) for v in nbytes.values())
            arp_frames = sum(v["0806"] for v in frames.values())
            arp_bytes = sum(v["0806"] for v in nbytes.values())
            ok = sum(1 for r in strict["round_details"] if r["timely_certified_ack"])
            states = sum(r["verified_timely_states"] for r in strict["round_details"])
            switches = int(nr["stage97_leader_switches"])
            # bytes/state uses the same denominator as results/stage97/stage97_matrix_summary.csv:
            # the leader's own self-state is not carried inside its own certificate,
            # and a round without a QC contributes no certified states at all.
            certified = sum(r["verified_timely_states"] - 1
                            for r in strict["round_details"] if r["timely_certified_ack"])
            socket_bytes = nr["app_fragment_tx_bytes"] + nr["stage94_probe_udp_tx_bytes"]
            run_rows.append(dict(
                run=name, mode=mode, rng_run=i,
                certified_rounds=ok, total_rounds=len(strict["round_details"]),
                verified_states=states, certified_states=certified,
                leader_switches=switches,
                socket_submission_bytes=socket_bytes,
                app_fragment_bytes=nr["app_fragment_tx_bytes"],
                air_bytes=tot_air, frames=tot_frames,
                arp_frames=arp_frames, arp_bytes=arp_bytes,
                bytes_per_certified_state=("%.2f" % (socket_bytes / certified) if certified else ""),
                invalid_messages=nr["invalid_signed_or_protocol_messages"],
                fail_closed_ignores=sum(v for (rd, e), v in c.items() if e == "proposal_without_config_ignored"),
                nacks=nr["stage96_nack_tx"]))

            # measured cost of each decision that did switch; a switch back to a
            # previously used leader keeps its ARP cache warm
            seen_leaders = {d["decisions"][0]["old_leader"]} if d["decisions"] else set()
            for dec in d["decisions"]:
                cold = dec["new_leader"] not in seen_leaders
                seen_leaders.add(dec["new_leader"])
                if dec["switched"] != "1":
                    continue
                k = "r%s" % dec["to_round"]
                switch_rows.append(dict(
                    run=name, mode=mode, rng_run=i,
                    from_round=dec["from_round"], to_round=dec["to_round"],
                    old_leader=dec["old_leader"], new_leader=dec["new_leader"],
                    cold_leader=int(cold),
                    old_score=dec["old_score"], new_score=dec["new_score"],
                    modelled_gain_bytes=dec["estimated_gain_bytes"],
                    modelled_switch_bytes=dec["estimated_switch_bytes"],
                    measured_arp_frames=frames[k]["0806"],
                    measured_arp_bytes=nbytes[k]["0806"],
                    measured_round_frames=sum(frames[k].values()),
                    measured_round_bytes=sum(nbytes[k].values())))
    return dict(build=build_rows, rounds=round_rows, runs=run_rows, switches=switch_rows)


def write_csv(path: Path, rows: list[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf8")
        return
    with path.open("w", newline="", encoding="utf8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def summary(data: dict) -> str:
    runs = data["runs"]
    by = collections.defaultdict(list)
    for r in runs:
        by[r["mode"]].append(r)
    lines = []
    lat = [float(r["latency_ms"]) for r in data["rounds"] if r["latency_ms"]]
    ok = sum(r["certified"] for r in data["rounds"])
    tot = len(data["rounds"])
    lines.append("ROUNDS certified %d/%d = %.2f%%" % (ok, tot, 100.0 * ok / tot))
    lines.append("LATENCY n=%d min=%.2f p50=%.2f max=%.2f budget=420 margin_max=%.2fx"
                 % (len(lat), min(lat), st.median(lat), max(lat), 420.0 / max(lat)))
    for mode in MODES:
        rs = by[mode]
        if not rs:
            continue
        lines.append(
            "%-6s rounds=%d/%d switches=%d socketB=%.0f airB=%.0f frames=%.0f arpF=%.0f B/state=%s"
            % (mode,
               sum(r["certified_rounds"] for r in rs), sum(r["total_rounds"] for r in rs),
               sum(r["leader_switches"] for r in rs),
               st.mean(r["socket_submission_bytes"] for r in rs),
               st.mean(r["air_bytes"] for r in rs),
               st.mean(r["frames"] for r in rs),
               st.mean(r["arp_frames"] for r in rs),
               ",".join(r["bytes_per_certified_state"] for r in rs)))
    sw = data["switches"]
    if sw:
        cold = [r for r in sw if r["cold_leader"]]
        warm = [r for r in sw if not r["cold_leader"]]
        lines.append("SWITCHES n=%d (cold=%d warm=%d)" % (len(sw), len(cold), len(warm)))
        if cold:
            lines.append("  cold: modelled=%0.fB measured_arp=%.0fB (%.1fx) arp_frames=%.0f"
                         % (st.mean(float(r["modelled_switch_bytes"]) for r in cold),
                            st.mean(r["measured_arp_bytes"] for r in cold),
                            st.mean(r["measured_arp_bytes"] for r in cold) / st.mean(float(r["modelled_switch_bytes"]) for r in cold),
                            st.mean(r["measured_arp_frames"] for r in cold)))
        if warm:
            lines.append("  warm: measured_arp=%.0fB arp_frames=%.0f"
                         % (st.mean(r["measured_arp_bytes"] for r in warm),
                            st.mean(r["measured_arp_frames"] for r in warm)))
        lines.append("  modelled gain per switch=%.0fB vs cold measured ARP cost=%.0fB"
                     % (st.mean(float(r["modelled_gain_bytes"]) for r in sw),
                        st.mean(r["measured_arp_bytes"] for r in cold) if cold else 0))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="results/stage97/matrix5")
    ap.add_argument("--out", default="results/stage97/verification")
    a = ap.parse_args()
    data = analyse(Path(a.runs))
    out = Path(a.out)
    write_csv(out / "build_provenance.csv", data["build"])
    write_csv(out / "per_round_metrics.csv", data["rounds"])
    write_csv(out / "per_run_overhead.csv", data["runs"])
    write_csv(out / "switch_cost_measured.csv", data["switches"])
    print(summary(data))


if __name__ == "__main__":
    main()
