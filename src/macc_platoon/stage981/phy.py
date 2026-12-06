"""Per-link PHY/MAC summaries derived from the per-frame trace.

The per-frame trace is the primary evidence but is large; the derived tables are
what every downstream analysis reads. Aggregating here (rather than in each
analysis) keeps a single definition of "the link was up".

A frame is attributed to a (receiver, sender) pair by the MAC transmitter
address that ns-3 hands to the PHY trace source. `per` is therefore a measured
PHY reception failure rate, not a protocol-level loss count: it includes
collisions, preamble failures and payload errors, and it is reported together
with the reason histogram so the two can be told apart.
"""
from __future__ import annotations
import csv
import hashlib
import statistics
from pathlib import Path

LINK_COLUMNS = ["receiver", "sender", "frames_begun", "frames_dropped",
                "frames_decoded", "per",
                "median_rx_power_dbm", "median_signal_dbm", "median_sinr_db"]
DROP_COLUMNS = ["reason", "count"]


def _rows(path: Path):
    with path.open(newline="", encoding="utf8") as handle:
        yield from csv.DictReader(handle)


def summarise(native: Path) -> dict:
    frames = Path(native) / "phy_frames.csv"
    if not frames.is_file():
        return {}
    begun: dict[tuple[str, str], int] = {}
    dropped: dict[tuple[str, str], int] = {}
    decoded: dict[tuple[str, str], int] = {}
    power: dict[tuple[str, str], list[float]] = {}
    signal: dict[tuple[str, str], list[float]] = {}
    sinr: dict[tuple[str, str], list[float]] = {}
    drops: dict[str, int] = {}
    for row in _rows(frames):
        key = (row["receiver"], row["sender"])
        event = row["event"]
        if event == "BEGIN":
            begun[key] = begun.get(key, 0) + 1
            if row["rx_power_dbm"]:
                power.setdefault(key, []).append(float(row["rx_power_dbm"]))
        elif event == "SINR":
            decoded[key] = decoded.get(key, 0) + 1
            if row["signal_dbm"]:
                signal.setdefault(key, []).append(float(row["signal_dbm"]))
            if row["sinr_db"]:
                sinr.setdefault(key, []).append(float(row["sinr_db"]))
        elif event == "DROP":
            dropped[key] = dropped.get(key, 0) + 1
            drops[row["reason"]] = drops.get(row["reason"], 0) + 1
    links = []
    for key in sorted(set(begun) | set(dropped)):
        # A frame the PHY dropped before the payload started never fires
        # RxBegin, so attempts must add both populations or every link would
        # report a zero failure rate.
        attempts = begun.get(key, 0) + dropped.get(key, 0)
        good = decoded.get(key, 0)
        links.append(dict(
            receiver=key[0], sender=key[1], frames_begun=attempts, frames_decoded=good,
            per=round(1.0 - good / attempts, 6) if attempts else None,
            frames_dropped=dropped.get(key, 0),
            median_rx_power_dbm=_median(power.get(key)),
            median_signal_dbm=_median(signal.get(key)),
            median_sinr_db=_median(sinr.get(key))))
    _write(Path(native) / "phy_links.csv", LINK_COLUMNS, links)
    drop_rows = [dict(reason=r, count=c) for r, c in sorted(drops.items())]
    _write(Path(native) / "phy_drops.csv", DROP_COLUMNS, drop_rows)
    return dict(links=links, drops=drop_rows,
                phy_frames_sha256=hashlib.sha256(frames.read_bytes()).hexdigest(),
                phy_frames_bytes=frames.stat().st_size,
                total_begun=sum(begun.values()), total_decoded=sum(decoded.values()),
                total_dropped=sum(drops.values()))


def _median(values):
    return round(statistics.median(values), 3) if values else None


def _write(path: Path, columns, rows):
    with path.open("w", newline="", encoding="utf8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def load_links(native: Path) -> list[dict]:
    path = Path(native) / "phy_links.csv"
    if not path.is_file():
        return []
    with path.open(newline="", encoding="utf8") as handle:
        return list(csv.DictReader(handle))
