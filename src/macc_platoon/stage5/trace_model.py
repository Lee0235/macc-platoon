"""Strict external-network trace profile, plus piecewise SUMO trajectory replay.

Network trace schema (normalized by an external simulator / field capture):
 time_ms,src,dst,loss_probability,rate_mbps,propagation_ms
Samples are link profiles, not observed packet successes; this adapter performs
model-driven simulation, it does not run ns-3. Link dst=BCAST sets PHY settings
for one group transmission; src->receiver samples control reception losses.

Mobility trace schema:
 time_ms,vehicle_id,x_m,speed_mps,active
It provides piecewise-linear mobility by scheduling position/speed updates.
"""
from __future__ import annotations

import bisect
import csv
import hashlib
import math
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class LinkSample:
    time_ms: float
    loss_probability: float
    rate_mbps: float
    propagation_ms: float


def _float(raw: str, what: str) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {what}") from exc
    if not math.isfinite(value):
        raise ValueError(f"nonfinite {what}")
    return value


class NetworkTrace:
    def __init__(self, path: str | Path):
        self.path = str(path)
        data = Path(path).read_bytes()
        self.sha256 = hashlib.sha256(data).hexdigest()
        self._by_link: dict[tuple[str, str], list[LinkSample]] = {}
        with Path(path).open(newline="", encoding="utf-8-sig") as stream:
            reader = csv.DictReader(stream)
            needed = {"time_ms", "src", "dst", "loss_probability",
                      "rate_mbps", "propagation_ms"}
            if not needed.issubset(reader.fieldnames or []):
                raise ValueError(f"network trace missing columns {sorted(needed)}")
            for row in reader:
                t = _float(row["time_ms"], "time_ms")
                p = _float(row["loss_probability"], "loss_probability")
                rate = _float(row["rate_mbps"], "rate_mbps")
                delay = _float(row["propagation_ms"], "propagation_ms")
                if t < 0 or not 0 <= p < 1 or rate <= 0 or delay < 0:
                    raise ValueError("network trace parameter outside allowed range")
                src, dst = row["src"].strip(), row["dst"].strip()
                if not src or not dst:
                    raise ValueError("empty link endpoint")
                bucket = self._by_link.setdefault((src, dst), [])
                if bucket and bucket[-1].time_ms >= t:
                    raise ValueError("network samples must strictly increase within each link")
                bucket.append(LinkSample(t, p, rate, delay))
        if not self._by_link:
            raise ValueError("empty network trace")

    def at(self, src: str, dst: str, time_ms: float) -> LinkSample:
        # The wildcard is an *explicit* configuration, never a silent default.
        for link in ((src, dst), (src, "*"), ("*", dst), ("*", "*")):
            samples = self._by_link.get(link)
            if samples:
                times = [s.time_ms for s in samples]
                index = bisect.bisect_right(times, time_ms) - 1
                if index >= 0:
                    return samples[index]
        raise ValueError(f"missing network sample at t={time_ms} for {src}->{dst}")


@dataclass(frozen=True)
class MobilitySample:
    time_ms: float
    vehicle_id: str
    x_m: float
    speed_mps: float
    active: bool


def load_mobility(path: str | Path) -> tuple[list[MobilitySample], str]:
    data = Path(path).read_bytes()
    out: list[MobilitySample] = []
    last: dict[str, float] = {}
    with Path(path).open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        needed = {"time_ms", "vehicle_id", "x_m", "speed_mps", "active"}
        if not needed.issubset(reader.fieldnames or []):
            raise ValueError("mobility trace missing columns")
        for row in reader:
            t = _float(row["time_ms"], "time_ms")
            uid = row["vehicle_id"].strip()
            x = _float(row["x_m"], "x_m")
            speed = _float(row["speed_mps"], "speed_mps")
            if not uid or t < 0 or uid in last and t <= last[uid]:
                raise ValueError("bad mobility sample order or vehicle ID")
            active = row["active"].strip().lower()
            if active not in ("true", "false", "1", "0"):
                raise ValueError("active must be boolean")
            out.append(MobilitySample(t, uid, x, speed, active in ("true", "1")))
            last[uid] = t
    if not out:
        raise ValueError("empty mobility trace")
    return sorted(out, key=lambda x: (x.time_ms, x.vehicle_id)), hashlib.sha256(data).hexdigest()
