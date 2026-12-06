"""Independent audit of a Stage 9.8.1 forced-leader arm.

A forced arm makes no adaptive decision, so the Stage 9.8 selector replay does
not apply. What must still be proven is that the counterfactual was genuinely
executed and genuinely measured:

  * the P98 PREPARE broadcast in round r commits to the forced leader of r,
  * every counted state is a signed state that ARRIVED over the air before the
    collection cutoff, recounted from rx_messages.csv rather than read back from
    the summary under audit,
  * every round's ACK instant is taken from the on-air ACK event,
  * every probe observation the analysis later uses is backed by a received
    signed probe event,
  * MAC-level deliveries have a matching PHY-level reception event for the same
    (receiver, sender) pair when PHY tracing is on.
"""
from __future__ import annotations
import csv
import json
from pathlib import Path
from macc_platoon.stage98.prepare import validate
from macc_platoon.stage98.verify import decode, require, strings, uid, name

EVENT_COLUMNS = ["time_s", "round", "event", "node", "detail"]
OUTCOME_COLUMNS = ["round", "leader", "round_start_s", "cutoff_s", "deadline_s",
                   "states_collected", "states_required", "votes_received", "proposed",
                   "report_sent", "ack_s", "ack_latency_ms", "acked", "timely", "config_hash"]
PROBE_COLUMNS = ["round", "candidate", "probes_transmitted", "probe_heard", "opportunities",
                 "probe_ratio", "feedback_received"]
PHY_COLUMNS = ["time_s", "event", "receiver", "sender", "frame_bytes", "rx_power_dbm",
               "signal_dbm", "noise_dbm", "sinr_db", "reason"]
TX_COLUMNS = ["time_s", "id", "round", "kind", "source", "target", "sha256", "bytes", "file"]
RX_COLUMNS = ["complete_s", "verified_s", "id", "round", "kind", "receiver", "source",
              "sha256", "bytes", "file"]
FRAG_TX = ["time_s", "id", "source", "target", "fragment", "total", "app_wire_bytes"]
FRAG_RX = ["time_s", "id", "receiver", "source", "fragment", "total", "app_wire_bytes"]
DECISION_COLUMNS = ["from_round", "to_round", "decision_s", "old_leader", "new_leader",
                    "old_score", "new_score", "estimated_gain_bytes",
                    "estimated_switch_bytes", "switched", "best_candidate",
                    "best_candidate_score", "best_gain_bytes", "gate_bytes", "blocked_by"]


def rows(path: Path, columns: list[str]) -> list[dict]:
    path = Path(path)
    require(path.is_file(), f"missing {path.name}")
    with path.open(newline="", encoding="utf8") as handle:
        reader = csv.DictReader(handle)
        require(reader.fieldnames == columns, f"bad header: {path.name}")
        return list(reader)


def prepare_leaders(native: Path, pubkeys: dict[str, bytes]) -> dict[int, dict]:
    """Decode the signed P98 PREPARE that was actually transmitted, per round."""
    found = {}
    for row in rows(native / "tx_messages.csv", TX_COLUMNS):
        if row["kind"] != "1" or row["source"] != "RSU":
            continue
        message = decode((native / row["file"]).read_bytes(), pubkeys)
        body = strings(message.body)
        require(body[0] == "P98", "not a P98 configuration")
        found[message.round] = dict(leader=uid(body[5]),
                                    members=tuple(uid(v) for v in body[6].split(";")),
                                    start=int(body[4]), view=int(body[3]),
                                    sha256=row["sha256"])
    return found


def audit_forced(inputs: Path, mobility: Path, native: Path, *, leader_plan: str) -> dict:
    inputs = Path(inputs).resolve(); native = Path(native).resolve()
    validate(inputs, mobility)
    summary = json.loads((native / "native_run.json").read_text())
    record = json.loads((native / "stage981_run_record.json").read_text())
    require(record.get("schema") == "macc_stage981_run_v1", "wrong run-record schema")
    require(summary.get("simulator") == "ns-3", "not a native ns-3 summary")
    require(summary.get("stage981_forced_leader") is True,
            "summary does not declare a forced-leader arm")
    require(summary.get("stage981_forced_leader_plan") == leader_plan,
            "summary plan differs from the requested plan")

    pubkeys = {row["node"]: bytes.fromhex(row["public_key_hex"])
               for row in rows(inputs / "public_keys.csv", ["node", "public_key_hex"])}
    require(len(pubkeys) == 21, "key population mismatch")
    plan = summary["stage981_forced_leader_plan"].split(",")
    require(len(plan) == 4, "forced plan is not four rounds")

    configs = prepare_leaders(native, pubkeys)
    require(set(configs) == {0, 1, 2, 3}, "missing a signed configuration round")
    members = configs[0]["members"]
    for round_id in range(4):
        require(configs[round_id]["leader"] == uid(plan[round_id]),
                f"round {round_id} PREPARE leader is not the forced leader")
        require(configs[round_id]["members"] == members, "committee changed between rounds")

    require(not rows(native / "online_decisions.csv", DECISION_COLUMNS),
            "forced arm contains selector decisions")

    outcomes = rows(native / "round_outcomes.csv", OUTCOME_COLUMNS)
    require(len(outcomes) == 4, "outcome table must have four rounds")
    log = []
    for row in rows(native / "online_events.csv", EVENT_COLUMNS):
        log.append((float(row["time_s"]), int(row["round"]), row["event"],
                    row["node"], row["detail"]))
    by_round: dict[int, list] = {}
    for item in log:
        by_round.setdefault(item[1], []).append(item)

    delivered_states: dict[int, list[dict]] = {}
    for row in rows(native / "rx_messages.csv", RX_COLUMNS):
        if row["kind"] == "2":
            delivered_states.setdefault(int(row["round"]), []).append(row)

    details = []
    for index, row in enumerate(outcomes):
        require(int(row["round"]) == index, "outcome rounds out of order")
        items = by_round.get(index, [])
        leader = row["leader"]
        require(leader == plan[index], "outcome leader is not the forced leader")
        start = float(row["round_start_s"]); cutoff = float(row["cutoff_s"])
        deadline = float(row["deadline_s"])
        require(abs(start - configs[index]["start"] / 1000.0) < 1e-9,
                "outcome start disagrees with the signed configuration")

        verified = {item[4] for item in items if item[2] == "state_verified"}
        local = {item[3] for item in items if item[2] == "local_state_verified"}
        recounted = verified | local
        require(int(row["states_collected"]) == len(recounted),
                "states_collected does not match the verified state events")
        require(leader in recounted, "leader's own local state is missing")

        arriving = [state for state in delivered_states.get(index, [])
                    if state["receiver"] == leader
                    and float(state["verified_s"]) <= cutoff + 1e-9]
        sources = {state["source"] for state in arriving}
        require(len(sources) == len(arriving), "duplicate delivered state frame")
        require(sources == recounted - {leader},
                "states counted are not the states that arrived over the air")

        votes = {item[4] for item in items if item[2] == "vote_verified"}
        # The leader contributes one locally signed ballot that never crosses
        # the air, and it only exists once a proposal was actually made. Every
        # other ballot must have arrived as a verified frame.
        proposed = row["proposed"] == "1"
        require(int(row["votes_received"]) == len(votes) + (1 if proposed else 0),
                "vote count mismatch (leader's local ballot + received votes)")
        require(leader not in votes, "leader ballot received over the air")
        if not proposed:
            require(not votes, "vote received without a proposal")
        require(int(row["states_required"]) == 13, "evidence floor changed")

        ack = [item for item in items
               if item[2] == "rsu_ack_verified_before_deadline" and item[3] == leader]
        latency = None
        if row["acked"] == "1":
            require(len(ack) == 1, "ACK claimed without exactly one ACK event")
            require(abs(float(ack[0][0]) - float(row["ack_s"])) < 1e-6,
                    "ack_s disagrees with the ACK event")
            require(float(row["ack_s"]) <= deadline + 1e-9, "ACK after deadline")
            require(float(row["ack_s"]) > start, "ACK precedes the round")
            latency = (float(row["ack_s"]) - start) * 1000.0
            require(abs(latency - float(row["ack_latency_ms"])) < 1e-3,
                    "ack_latency_ms disagrees with the ACK event")
        else:
            require(not ack, "ACK event present but acked=0")
            require(row["ack_s"] == "", "ack_s present without an ACK")
        details.append(dict(round=index, leader=leader, states=len(recounted),
                            votes=len(votes), timely=row["timely"] == "1",
                            missing=sorted({name(vehicle) for vehicle in range(1, 21)}
                                           - recounted),
                            ack_latency_ms=latency))

    probes = rows(native / "probe_observations.csv", PROBE_COLUMNS)
    require(len(probes) == 16, "expected four candidates in four rounds")
    for row in probes:
        round_id = int(row["round"]); candidate = row["candidate"]
        require(candidate in {name(member) for member in members},
                "probe row outside the fixed committee")
        heard = {item[4] for item in by_round.get(round_id, [])
                 if item[2] == "signed_candidate_probe_received" and item[3] == candidate}
        require(int(row["probe_heard"]) == len(heard),
                "probe_heard disagrees with received signed probes")
        require(int(row["opportunities"]) <= int(row["probes_transmitted"]),
                "more probe opportunities than transmissions")

    if summary.get("stage981_phy_trace"):
        # The per-frame trace is the primary evidence and is checked when it is
        # still on disk; the committed per-link table is the fallback so that a
        # fresh clone can still audit every delivery against a PHY reception.
        raw = native / "phy_frames.csv"
        if raw.is_file():
            phy = rows(raw, PHY_COLUMNS)
            require(bool(phy), "PHY trace declared but empty")
            seen = {(row["receiver"], row["sender"]) for row in phy
                    if row["event"] == "SINR"}
        else:
            links = rows(native / "phy_links.csv",
                         ["receiver", "sender", "frames_begun", "frames_dropped",
                          "frames_decoded", "per", "median_rx_power_dbm",
                          "median_signal_dbm", "median_sinr_db"])
            require(bool(links), "PHY trace declared but no link table")
            seen = {(row["receiver"], row["sender"]) for row in links
                    if int(row["frames_decoded"]) > 0}
        for row in rows(native / "rx_fragments.csv", FRAG_RX):
            require((row["receiver"], row["source"]) in seen,
                    "MAC delivery without a PHY reception for the same pair")

    fragments = rows(native / "tx_fragments.csv", FRAG_TX)
    require(sum(int(row["app_wire_bytes"]) for row in fragments)
            == int(summary["app_fragment_tx_bytes"]),
            "fragment bytes disagree with the reported application bytes")

    timely = sum(1 for row in details if row["timely"])
    return dict(status="NATIVE_STAGE981_FORCED_AUDITED", forced=True, plan=leader_plan,
                successful_rounds=timely, total_rounds=4,
                states_by_round=[row["states"] for row in details],
                ack_latency_ms=[row["ack_latency_ms"] for row in details],
                timely_by_round=[row["timely"] for row in details],
                app_fragment_tx_bytes=summary["app_fragment_tx_bytes"],
                preflight_probe_bytes=summary["stage94_probe_udp_tx_bytes"],
                socket_submission_bytes=(summary["app_fragment_tx_bytes"]
                                         + summary["stage94_probe_udp_tx_bytes"]),
                probe_tx=int(summary["stage98_probe_tx"]),
                probe_rx=int(summary["stage98_probe_rx"]),
                round_details=details, scope="OFFLINE_COUNTERFACTUAL_NOT_ADAPTIVE")
