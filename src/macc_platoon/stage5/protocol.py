"""End-to-end dynamic protocol simulator and reference comparison strategies.

Implemented protocols: direct, aggregation, fixed, adaptive.
This is NOT a complete asynchronous Byzantine agreement or production V2X stack.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Any
import statistics

from .core import (
    Config, EventQueue, IdentityRegistry, Vehicle, canonical, digest,
    merkle_root, percentile,
)
from .network import Network
from .evidence_transport import (
    EvidenceTransportError, decode, encode, for_recipient, restore,
    RECOVERY_MODES,
)
from .recovery import EvidenceRecovery
from .trace_model import load_mobility
from macc_platoon.quorum_policy import quorum_size, validate_signed_quorum


@dataclass
class RoundState:
    index: int
    start_ms: float
    members: list[str]
    collector: str | None = None
    backup: str | None = None
    committee: list[str] = field(default_factory=list)
    quorum: int = 0
    fault_budget: int = 0
    epoch: int = 0
    signed_config: dict | None = None
    seen_config: set[str] = field(default_factory=set)
    evidence: dict[str, dict] = field(default_factory=dict)
    report: dict | None = None
    votes: dict[str, dict] = field(default_factory=dict)
    certificate: dict | None = None
    backup_ready: bool = False
    proposal_mode: str = "raw"
    backup_used: bool = False
    forwarded: bool = False
    report_delivered_ms: float | None = None
    acked: bool = False
    direct_delivered: set[str] = field(default_factory=set)
    direct_ack_received: set[str] = field(default_factory=set)
    outcome: str = "pending"

    def public(self) -> dict:
        return {
            "round": self.index, "epoch": self.epoch, "expected": len(self.members),
            "collector": self.collector, "backup": self.backup,
            "committee": self.committee, "quorum": self.quorum,
            "fault_budget": self.fault_budget,
            "proposal_mode": self.proposal_mode,
            "received_evidence": len(self.evidence),
            "votes": len(self.votes), "certificate_created": self.certificate is not None,
            "backup_synced": self.backup_ready, "failover_used": self.backup_used,
            "report_delivered": self.report_delivered_ms is not None,
            "ack_received": self.acked, "direct_delivered": len(self.direct_delivered),
            "direct_ack_received": len(self.direct_ack_received),
            "delivery_latency_ms": None if self.report_delivered_ms is None else
                round(self.report_delivered_ms - self.start_ms, 4),
            "outcome": self.outcome,
        }


class DynamicPlatoonSimulator:
    def __init__(self, cfg: Config, strategy: str):
        if strategy not in ("direct", "aggregation", "fixed", "adaptive"):
            raise ValueError("unknown strategy")
        self.cfg, self.strategy = cfg, strategy
        self.events = EventQueue()
        self.vehicles = {
            f"V{i:03d}": Vehicle(f"V{i:03d}", -(i-1) * cfg.initial_spacing_m,
                                  0.0, cfg.initial_speed_mps + ((i % 5)-2)*0.12)
            for i in range(1, cfg.n_vehicles+1)
        }
        # Vehicles whose first scheduled membership action is a future 'join' start absent.
        first_actions: dict[str, tuple[float, str]] = {}
        for change in cfg.mobility_changes:
            prior = first_actions.get(change.vehicle_id)
            if prior is None or change.time_ms < prior[0]:
                first_actions[change.vehicle_id] = (change.time_ms, change.action)
            if change.vehicle_id not in self.vehicles:
                self.vehicles[change.vehicle_id] = Vehicle(
                    change.vehicle_id, -cfg.n_vehicles*cfg.initial_spacing_m,
                    0.0, cfg.initial_speed_mps, False)
        for uid, (t, action) in first_actions.items():
            if action == "join" and t > 0:
                self.vehicles[uid].active = False

        self.mobility_trace_sha256 = None
        trajectory = []
        if cfg.mobility_trace_path:
            trajectory, self.mobility_trace_sha256 = load_mobility(cfg.mobility_trace_path)
            for sample in trajectory:
                if sample.vehicle_id not in self.vehicles:
                    self.vehicles[sample.vehicle_id] = Vehicle(
                        sample.vehicle_id, sample.x_m, sample.time_ms,
                        sample.speed_mps, False)
        self.identities = IdentityRegistry(cfg.seed, list(self.vehicles))
        self.network = Network(self.events, cfg, self.vehicles)
        self.rounds: dict[int, RoundState] = {}
        self.epoch = 0
        self._prev_members: tuple[str, ...] = ()
        self._prev_committee: tuple[str, ...] = ()
        self.rsu_seen_reports: set[tuple[int, str]] = set()
        self.rsu_seen_messages: set[tuple[int, str]] = set()
        self.rsu_seen_emergencies: set[str] = set()
        self.emergencies_generated: set[str] = set()
        self.emergencies_delivered: set[str] = set()
        self.event_delays_ms: list[float] = []
        self.rejected_invalid_votes = 0
        self.rejected_invalid_certificates = 0
        self.rejected_replays = 0
        self.rejected_invalid_evidence = 0
        self.config_rejected = 0
        self.failovers_started = 0
        self.backup_validation_failures = 0
        self.membership_log: list[dict] = []
        self.vote_locks: dict[tuple[int, int, str], str] = {}
        self.local_signed_state: dict[tuple[int, str], dict] = {}
        self.transport_rejections = 0
        self.recovery_sessions: dict[int, EvidenceRecovery] = {}
        self.codec_encode_operations = 0
        self.codec_decode_operations = 0
        self.codec_encode_bytes_in = 0
        self.codec_decode_bytes_out = 0
        self.codec_compression_cpu_ms = 0.0
        self.codec_decompression_cpu_ms = 0.0
        self.collector_cpu_ready_ms = 0.0
        for sample in trajectory:
            self.events.at(sample.time_ms, self._trajectory_update, sample)

        for change in sorted(cfg.mobility_changes, key=lambda x: x.time_ms):
            self.events.at(change.time_ms, self._mobility, change)
        for r in range(cfg.rounds):
            self.events.at(r * cfg.round_period_ms, self._start_round, r)

    def _trajectory_update(self, sample):
        v = self.vehicles[sample.vehicle_id]
        v.reference_x_m = sample.x_m
        v.reference_time_ms = sample.time_ms
        v.speed_mps = sample.speed_mps
        v.active = sample.active
        self.membership_log.append({
            "time_ms": sample.time_ms, "action": "trajectory",
            "vehicle_id": sample.vehicle_id, "x_m": sample.x_m,
            "speed_mps": sample.speed_mps, "active": sample.active,
        })

    def _mobility(self, change):
        v = self.vehicles[change.vehicle_id]
        if change.action == "join":
            v.active = True
        elif change.action == "leave":
            v.active = False
        elif change.action == "speed":
            v.update_speed(self.events.now_ms, float(change.speed_mps))
        self.membership_log.append({
            "time_ms": round(self.events.now_ms, 4),
            "action": change.action, "vehicle_id": change.vehicle_id,
            "speed_mps": change.speed_mps,
        })

    def _quality_score(self, uid: str, members: list[str]) -> float:
        v = self.vehicles[uid]
        now = self.events.now_ms
        x = v.position(now)
        rsu_d = abs(x - self.cfg.rsu_x_m)
        local_d = sum(abs(x - self.vehicles[other].position(now)) for other in members) / len(members)
        mean_v = sum(self.vehicles[other].speed_mps for other in members) / len(members)
        stable = max(0, 1 - abs(v.speed_mps - mean_v)/12)
        return (.48 * (1 - min(1, rsu_d/self.cfg.v2i_range_m))
                + .30 * (1 - min(1, local_d/self.cfg.v2v_range_m))
                + .22 * stable)

    def _pick_roles(self, members: list[str]):
        order = sorted(members, key=lambda uid: (-self._quality_score(uid, members), uid))
        lead = order[0] if order else None
        backup = order[1] if len(order) > 1 else None
        if self.strategy == "fixed":
            committee = sorted(members)[:min(self.cfg.fixed_committee, len(members))]
            # Require a committee member as leader for local evidence verification.
            lead = committee[0] if committee else None
            backup = committee[1] if len(committee) > 1 else None
        elif self.strategy == "adaptive":
            risk = max(self.cfg.v2i_loss, self.cfg.v2v_loss)
            speeds = [self.vehicles[uid].speed_mps for uid in members]
            unstable = risk >= .15 or (max(speeds)-min(speeds) > 4)
            amount = self.cfg.committee_max if unstable else self.cfg.committee_min
            committee = order[:min(amount, len(order))]
        else:
            committee = []
        if self.strategy == "aggregation":
            backup = None
        return lead, backup, committee

    def _make_vehicle_message(self, uid: str, r: int) -> dict:
        v = self.vehicles[uid]
        body = {
            "type": "state", "platoon": "P01", "vehicle": uid,
            "round": r, "position_cm": round(v.position(self.events.now_ms)*100),
            "speed_cms": round(v.speed_mps*100),
            "emergency": (r, uid) in self.cfg.emergencies,
        }
        return self.identities.sign(uid, body)

    def _send_emergency(self, uid: str, r: int):
        key = f"{r}:{uid}:hard_braking"
        self.emergencies_generated.add(key)
        packet = self.identities.sign(uid, {
            "type": "emergency", "round": r, "vehicle": uid, "event_id": key,
            "kind": "hard_braking",
        })

        def deliver(ok):
            if ok:
                self._rsu_emergency(packet, r)
        self.network.send(uid, "RSU", "emergency", r, packet, deliver)

        if r in self.cfg.replay_emergency_rounds:
            # Adversarial replay of an otherwise valid packet, same event_id.
            self.events.after(100, self.network.send,
                              uid, "RSU", "emergency_replay", r, packet, deliver, 0)

    def _rsu_emergency(self, packet: dict, r: int):
        body = packet.get("body", {})
        uid = body.get("vehicle")
        key = body.get("event_id")
        if not self.identities.verify(uid, packet) or body.get("round") != r:
            self.rejected_invalid_evidence += 1
            return
        if key in self.rsu_seen_emergencies:
            self.rejected_replays += 1
            return
        self.rsu_seen_emergencies.add(key)
        self.emergencies_delivered.add(key)
        self.event_delays_ms.append(self.events.now_ms - r*self.cfg.round_period_ms)
        # Explicit ACK on reverse V2I; emergency delivery does not await this ACK.
        self.network.send("RSU", uid, "emergency_ack", r,
                          self.identities.sign("RSU", {
                              "type": "emergency_ack", "event_id": key,
                              "round": r, "recipient": uid,
                          }), lambda ok: None,
                          retries=0)

    def _start_round(self, r: int):
        members = sorted(uid for uid, v in self.vehicles.items() if v.active)
        state = RoundState(r, self.events.now_ms, members)
        state.proposal_mode = self.cfg.evidence_transport
        self.rounds[r] = state
        if not members:
            state.outcome = "empty_platoon"
            return

        if self.strategy != "direct":
            state.collector, state.backup, state.committee = self._pick_roles(members)

        for uid in members:
            message = self._make_vehicle_message(uid, r)
            self.local_signed_state[r, uid] = message
            if (r, uid) in self.cfg.emergencies and self.strategy == "direct":
                self.emergencies_generated.add(f"{r}:{uid}:hard_braking")
            if (r, uid) in self.cfg.emergencies and self.strategy != "direct":
                self._send_emergency(uid, r)
            if self.strategy == "direct":
                self.network.send(uid, "RSU", "direct_state", r, message,
                                  lambda ok, rr=r, msg=message: self._rsu_direct(ok, rr, msg))
            elif uid == state.collector:
                state.evidence[uid] = message
            else:
                collector = state.collector
                self.network.send(uid, collector, "state_upload", r, message,
                                  lambda ok, rr=r, msg=message:
                                      self._collect_evidence(ok, rr, msg))

        if self.strategy == "direct":
            state.outcome = "direct_pending"
            return
        if self.strategy in ("fixed", "adaptive"):
            if len(state.committee) < max(4, 3*self.cfg.fault_budget+1):
                state.outcome = "insufficient_committee"
                return
            state.fault_budget = self.cfg.fault_budget
            state.quorum = quorum_size(len(state.committee), state.fault_budget)
            selected = tuple(state.committee)
            if tuple(members) != self._prev_members or selected != self._prev_committee:
                self.epoch += 1
            self._prev_members, self._prev_committee = tuple(members), selected
            state.epoch = self.epoch
            config_body = {
                "platoon": "P01", "round": r, "epoch": state.epoch,
                "members": members, "committee": state.committee,
                "quorum": state.quorum, "fault_budget": state.fault_budget,
                "collector": state.collector,
                "backup": state.backup,
            }
            state.signed_config = self.identities.sign("RSU", config_body)
            for uid in state.committee:
                if uid == state.collector:
                    state.seen_config.add(uid)
                else:
                    self.network.send(
                        "RSU", uid, "committee_config", r, state.signed_config,
                        lambda ok, rr=r, u=uid:
                            self._config_delivery(ok, rr, u))
            self.events.at(state.start_ms + self.cfg.consensus_deadline_ms,
                           self._quorum_timeout, r)
        self.events.at(state.start_ms + self.cfg.collection_window_ms,
                       self._aggregate, r)

    def _config_delivery(self, ok: bool, r: int, uid: str):
        state = self.rounds[r]
        if ok and self.identities.verify("RSU", state.signed_config):
            state.seen_config.add(uid)
        else:
            self.config_rejected += 1

    def _collect_evidence(self, ok: bool, r: int, msg: dict):
        state = self.rounds[r]
        body = msg.get("body", {})
        uid = body.get("vehicle")
        if not ok or not self.identities.verify(uid, msg):
            return
        if (state.collector not in self.vehicles or
                not self.vehicles[state.collector].active):
            return
        if uid not in state.members or body.get("round") != r or uid in state.evidence:
            self.rejected_invalid_evidence += 1
            return
        # Never permit late arrivals to mutate a published report.
        if state.report is None and self.events.now_ms <= state.start_ms + self.cfg.collection_window_ms:
            state.evidence[uid] = msg

    def _make_report(self, state: RoundState, evidence: list[dict]) -> dict:
        items = sorted(evidence, key=lambda x: x["body"]["vehicle"])
        ids = [x["body"]["vehicle"] for x in items]
        speeds = [x["body"]["speed_cms"] for x in items]
        return {
            "platoon": "P01", "round": state.index, "epoch": state.epoch,
            "expected_members": state.members, "received_members": ids,
            "missing_members": sorted(set(state.members) - set(ids)),
            "mean_speed_cms": int(round(sum(speeds)/len(speeds))) if speeds else None,
            "emergency_ids": sorted(x["body"]["vehicle"] for x in items
                                    if x["body"]["emergency"]),
            "evidence_root": merkle_root(items),
        }

    def _validate_proposal(self, state: RoundState, report: dict,
                           evidence: list[dict]) -> bool:
        if (report.get("expected_members") != state.members
                or report.get("round") != state.index
                or report.get("epoch") != state.epoch):
            return False
        ids = [item.get("body", {}).get("vehicle") for item in evidence]
        if (len(set(ids)) != len(ids)
                or not set(ids).issubset(state.members)
                or len(ids) < max(1, int(len(state.members)*self.cfg.coverage_min + 0.9999))):
            return False
        for item in evidence:
            body = item.get("body", {})
            if (body.get("round") != state.index
                    or body.get("type") != "state"
                    or not self.identities.verify(body.get("vehicle"), item)):
                return False
        return self._make_report(state, evidence) == report

    def _aggregate(self, r: int):
        state = self.rounds[r]
        if state.outcome == "insufficient_committee":
            return
        if not self.vehicles[state.collector].active:
            state.outcome = "collector_offline"
            return
        evidence = sorted(state.evidence.values(), key=lambda x: x["body"]["vehicle"])
        report = self._make_report(state, evidence)
        if r in self.cfg.tamper_proposal_rounds:
            report["mean_speed_cms"] = (report["mean_speed_cms"] or 0) + 1000
        state.report = report
        if self.strategy == "aggregation":
            self._send_report(state, state.collector)
            return
        if not self._validate_proposal(state, report, evidence):
            # Still transmit invalid proposal; honest voters must reject.
            self.rejected_invalid_evidence += 1
        proposal = {"report": report, "evidence": evidence,
                    "config_hash": digest(state.signed_config["body"])}
        mode = self.cfg.evidence_transport
        # Collector votes locally and still checks every original signature.
        self._committee_receive(True, r, state.collector, proposal)
        peers = [uid for uid in state.committee if uid != state.collector]
        if mode in RECOVERY_MODES:
            wire = self._encode_costed(proposal, mode)
            self._dispatch_from_collector(
                state.collector, lambda data=wire, rr=r, members=peers:
                    self._start_recovery(rr, members, data))
        elif mode in ("broadcast_raw", "broadcast_zlib"):
            wire = self._encode_costed(proposal, mode)
            self._dispatch_from_collector(
                state.collector, lambda data=wire, rr=r, members=peers:
                    self.network.send_broadcast(
                        state.collector, members, "proposal", rr, data,
                        lambda uid, ok, rnd=rr, p=data:
                            self._committee_receive_wire(ok, rnd, uid, p)))
        else:
            for uid in peers:
                wire = self._encode_costed(for_recipient(proposal, uid, mode), mode)
                self._dispatch_from_collector(
                    state.collector, lambda who=uid, data=wire, rr=r:
                        self.network.send(
                            state.collector, who, "proposal", rr, data,
                            lambda ok, rnd=rr, u=who, p=data:
                                self._committee_receive_wire(ok, rnd, u, p)))

    def _codec_cost_ms(self, input_bytes: int, *, encode_side: bool) -> float:
        coeff = (self.cfg.compression_us_per_kb if encode_side else
                 self.cfg.decompression_us_per_kb)
        return (self.cfg.codec_fixed_us + input_bytes * coeff / 1024.0) / 1000.0

    def _encode_costed(self, proposal: dict, mode: str) -> dict | bytes:
        wire = encode(proposal, mode)
        if isinstance(wire, bytes):
            source_bytes = len(canonical(proposal))
            self.codec_encode_operations += 1
            self.codec_encode_bytes_in += source_bytes
            delay = self._codec_cost_ms(source_bytes, encode_side=True)
            self.codec_compression_cpu_ms += delay
            # One serialized CPU per collector; the _dispatch method advances
            # its availability by the just-computed service time.
            self.collector_cpu_ready_ms = max(
                self.collector_cpu_ready_ms, self.events.now_ms) + delay
        return wire

    def _dispatch_from_collector(self, collector: str, func):
        when = max(self.events.now_ms, self.collector_cpu_ready_ms)
        if when > self.events.now_ms:
            self.events.at(when, func)
        else:
            func()

    def _start_recovery(self, r: int, peers: list[str], wire: bytes):
        state = self.rounds[r]
        session = EvidenceRecovery(
            network=self.network, events=self.events, identities=self.identities,
            cfg=self.cfg, round_index=r, collector=state.collector,
            destinations=peers, wire=wire,
            on_complete=lambda uid, payload, rr=r:
                self._committee_receive_wire(True, rr, uid, payload),
            enable_fallback=self.cfg.evidence_transport == "broadcast_zlib_fallback",
        )
        self.recovery_sessions[r] = session
        session.start()

    def _committee_receive_wire(self, ok: bool, r: int, uid: str,
                                wire: dict | bytes):
        if not ok:
            return
        if isinstance(wire, bytes):
            self.codec_decode_operations += 1
            self.codec_decode_bytes_out += len(wire)
            delay = self._codec_cost_ms(len(wire), encode_side=False)
            self.codec_decompression_cpu_ms += delay
            if delay:
                self.events.after(delay, self._decode_received, r, uid, wire)
                return
        self._decode_received(r, uid, wire)

    def _decode_received(self, r: int, uid: str, wire: dict | bytes):
        try:
            proposal = decode(wire, self.cfg.evidence_transport)
            local = self.local_signed_state.get((r, uid))
            reconstructed = restore(proposal, uid, local)
        except (EvidenceTransportError, KeyError, TypeError):
            self.transport_rejections += 1
            return
        self._committee_receive(True, r, uid, reconstructed)

    def _committee_receive(self, ok: bool, r: int, uid: str, proposal: dict):
        state = self.rounds[r]
        if (not ok or uid not in state.seen_config
                or self.events.now_ms > state.start_ms+self.cfg.consensus_deadline_ms):
            return
        is_valid = self._validate_proposal(
            state, proposal["report"], proposal["evidence"]
        ) and proposal["config_hash"] == digest(state.signed_config["body"])
        if not is_valid and uid not in self.cfg.malicious_ids:
            self.rejected_invalid_evidence += 1
            return
        proposed_digest = digest(proposal["report"])
        if uid in self.cfg.malicious_ids and r in self.cfg.equivocate_rounds:
            proposed_digest = digest({"fake": proposed_digest})
        vote_body = {
            "platoon": "P01", "round": r, "epoch": state.epoch,
            "config_hash": digest(state.signed_config["body"]),
            "report_digest": proposed_digest, "voter": uid,
        }
        key = (r, state.epoch, uid)
        if key in self.vote_locks:
            return  # honest signer (and fixture malicious signer) issues at most one vote.
        self.vote_locks[key] = proposed_digest
        vote = self.identities.sign(uid, vote_body)
        if uid == state.collector:
            self._receive_vote(True, r, vote)
        else:
            self.network.send(uid, state.collector, "vote", r, vote,
                              lambda received, rr=r, v=vote: self._receive_vote(received, rr, v))

    def _receive_vote(self, ok: bool, r: int, vote: dict):
        state = self.rounds[r]
        if (not ok or state.certificate is not None
                or self.events.now_ms > state.start_ms+self.cfg.consensus_deadline_ms):
            return
        body = vote.get("body", {})
        uid = body.get("voter")
        correct = (
            uid in state.committee and uid not in state.votes
            and self.identities.verify(uid, vote)
            and body.get("round") == r
            and body.get("epoch") == state.epoch
            and body.get("report_digest") == digest(state.report)
            and body.get("config_hash") == digest(state.signed_config["body"])
        )
        if not correct:
            self.rejected_invalid_votes += 1
            return
        state.votes[uid] = vote
        if len(state.votes) >= state.quorum:
            self._certify(r)

    def _verify_certificate(self, report: dict, cert: dict) -> bool:
        """Verify Stage5 QC using the Stage4 shared quorum verifier/policy."""
        if not isinstance(report, dict) or not isinstance(cert, dict):
            return False
        config = cert.get("config")
        if not self.identities.verify("RSU", config):
            return False
        body = config["body"]
        if (body.get("platoon") != report.get("platoon")
                or body.get("round") != report.get("round")
                or body.get("epoch") != report.get("epoch")
                or cert.get("digest") != digest(report)):
            return False
        members = body.get("committee")
        all_members = body.get("members")
        f = body.get("fault_budget")
        if (not isinstance(members, list) or not isinstance(all_members, list)
                or len(set(members)) != len(members)
                or not set(members).issubset(all_members)
                or f != self.cfg.fault_budget):
            return False
        try:
            threshold = quorum_size(len(members), f)
        except (TypeError, ValueError):
            return False
        if body.get("quorum") != threshold:
            return False
        votes = cert.get("votes")
        if not isinstance(votes, list):
            return False

        def validate(vote: dict) -> bool:
            if not isinstance(vote, dict):
                return False
            v = vote.get("body", {})
            if not isinstance(v, dict):
                return False
            uid = v.get("voter")
            return (self.identities.verify(uid, vote)
                    and v.get("platoon") == body["platoon"]
                    and v.get("round") == body["round"]
                    and v.get("epoch") == body["epoch"]
                    and v.get("config_hash") == digest(body)
                    and v.get("report_digest") == digest(report))

        return validate_signed_quorum(
            votes, members, threshold,
            get_signer=lambda vote: vote.get("body", {}).get("voter"),
            validate_vote=validate,
        )

    def _certify(self, r: int):
        state = self.rounds[r]
        state.certificate = {
            "digest": digest(state.report),
            "config": state.signed_config,
            "votes": [state.votes[uid] for uid in sorted(state.votes)],
        }
        assert self._verify_certificate(state.report, state.certificate)
        state.outcome = "certified"
        if state.backup and state.backup != state.collector:
            sync_body = {
                "type": "backup_sync", "platoon": "P01", "round": r,
                "epoch": state.epoch, "sender": state.collector,
                "backup": state.backup, "report": state.report,
                "certificate": state.certificate,
                "config_hash": digest(state.signed_config["body"]),
            }
            payload = self.identities.sign(state.collector, sync_body)
            if r in self.cfg.fail_backup_sync_rounds:
                self.network.blocked.add((r, state.collector, "backup_sync"))
            self.network.send(
                state.collector, state.backup, "backup_sync", r, payload,
                lambda ok, rr=r, pkt=payload: self._backup_sync_result(ok, rr, pkt))
        else:
            self._send_primary(r)

    def _verify_backup_sync(self, r: int, packet: dict) -> bool:
        """Backup independently verifies leader's signed state and QC."""
        state = self.rounds[r]
        if not isinstance(packet, dict) or state.signed_config is None:
            return False
        body = packet.get("body")
        if not isinstance(body, dict):
            return False
        if not self.identities.verify(state.collector, packet):
            return False
        return bool(
            body.get("type") == "backup_sync"
            and body.get("platoon") == "P01"
            and body.get("round") == r and body.get("epoch") == state.epoch
            and body.get("sender") == state.collector
            and body.get("backup") == state.backup
            and body.get("config_hash") == digest(state.signed_config["body"])
            and body.get("report") == state.report
            and body.get("certificate") == state.certificate
            and self._verify_certificate(body["report"], body["certificate"])
            and body["certificate"]["config"] == state.signed_config
        )

    def _backup_sync_result(self, ok: bool, r: int, packet: dict | None = None):
        state = self.rounds[r]
        state.backup_ready = bool(
            ok and state.backup in self.vehicles
            and self.vehicles[state.backup].active
            and self._verify_backup_sync(r, packet))
        if ok and not state.backup_ready:
            self.backup_validation_failures += 1
        self._send_primary(r)

    def _send_primary(self, r: int):
        state = self.rounds[r]
        if r in self.cfg.fail_primary_rounds:
            self.network.blocked.add((r, state.collector, "report"))
        self._send_report(state, state.collector)
        self.events.after(self.cfg.ack_timeout_ms, self._maybe_failover, r)

    def _maybe_failover(self, r: int):
        state = self.rounds[r]
        if state.acked or state.backup_used:
            return
        if not state.backup_ready or not self.vehicles[state.backup].active:
            if state.report_delivered_ms is None:
                state.outcome = "failover_unavailable"
            return
        state.backup_used = True
        self.failovers_started += 1
        self._send_report(state, state.backup)

    def _send_report(self, state: RoundState, sender: str):
        if state.report is None:
            return
        is_certified = self.strategy in ("fixed", "adaptive")
        body = {
            "type": "platoon_report", "sender": sender, "round": state.index,
            "report": state.report, "certificate": state.certificate if is_certified else None,
        }
        signed = self.identities.sign(sender, body)
        self.network.send(sender, "RSU", "report", state.index, signed,
                          lambda ok, rr=state.index, pkt=signed:
                              self._rsu_receive_report(ok, rr, pkt))

    def _rsu_receive_report(self, ok: bool, r: int, packet: dict):
        if not ok:
            return
        state = self.rounds[r]
        body = packet.get("body", {})
        sender, report = body.get("sender"), body.get("report")
        if (not self.identities.verify(sender, packet)
                or not isinstance(report, dict)
                or body.get("round") != r
                or report.get("round") != r):
            self.rejected_invalid_certificates += 1
            return
        if self.strategy == "aggregation":
            valid = sender == state.collector
        else:
            config = state.signed_config["body"]
            valid = sender in (config["collector"], config["backup"]) and (
                sender == config["collector"] or state.backup_ready
            ) and self._verify_certificate(report, body.get("certificate"))
            if valid:
                valid = (body["certificate"]["config"] == state.signed_config)
        if not valid:
            self.rejected_invalid_certificates += 1
            return
        identifier = (r, digest(report))
        if identifier in self.rsu_seen_reports:
            self.rejected_replays += 1
        else:
            self.rsu_seen_reports.add(identifier)
            state.report_delivered_ms = self.events.now_ms
            state.outcome = "delivered"
        ack = self.identities.sign("RSU", {
            "type": "report_ack", "round": r,
            "report_digest": digest(report), "recipient": sender,
        })
        self.network.send("RSU", sender, "report_ack", r, ack,
                          lambda delivered, rr=r, pkt=ack, who=sender:
                              self._receive_report_ack(delivered, rr, pkt, who))

    def _receive_report_ack(self, ok: bool, r: int, ack: dict | None = None,
                            recipient: str | None = None):
        state = self.rounds[r]
        if not ok or not self.identities.verify("RSU", ack):
            return
        body = ack["body"]
        if (body.get("type") != "report_ack" or body.get("round") != r
                or body.get("recipient") != recipient
                or recipient not in (state.collector, state.backup)
                or state.report is None
                or body.get("report_digest") != digest(state.report)):
            return
        state.acked = True
        state.outcome = "acked"

    def _rsu_direct(self, ok: bool, r: int, msg: dict):
        if not ok:
            return
        body = msg.get("body", {})
        uid = body.get("vehicle")
        if (not self.identities.verify(uid, msg)
                or body.get("round") != r
                or body.get("type") != "state"):
            self.rejected_invalid_evidence += 1
            return
        key = (r, uid)
        if key in self.rsu_seen_messages:
            self.rejected_replays += 1
        else:
            self.rsu_seen_messages.add(key)
            state = self.rounds[r]
            state.direct_delivered.add(uid)
            if body.get("emergency"):
                event = f"{r}:{uid}:hard_braking"
                self.emergencies_generated.add(event)
                self.emergencies_delivered.add(event)
                self.event_delays_ms.append(self.events.now_ms-state.start_ms)
        ack = self.identities.sign("RSU", {
            "type": "direct_ack", "round": r, "uid": uid,
        })
        self.network.send("RSU", uid, "direct_ack", r, ack,
                          lambda delivered, rr=r, who=uid, pkt=ack:
                              self._receive_direct_ack(delivered, rr, who, pkt),
                          retries=0)

    def _receive_direct_ack(self, ok: bool, r: int, uid: str,
                            ack: dict | None = None):
        if (ok and self.identities.verify("RSU", ack)
                and ack["body"].get("type") == "direct_ack"
                and ack["body"].get("round") == r
                and ack["body"].get("uid") == uid
                and uid in self.rounds[r].direct_delivered):
            self.rounds[r].direct_ack_received.add(uid)

    def _quorum_timeout(self, r: int):
        state = self.rounds[r]
        if state.certificate is None and state.outcome not in (
                "collector_offline", "insufficient_committee"):
            state.outcome = "quorum_timeout"

    def run(self) -> dict:
        # Deadline mode measures a bounded observation window; drain mode
        # resolves queued traffic up to an explicit (configurable) safety bound.
        cutoff = self.cfg.rounds*self.cfg.round_period_ms + 2500
        self.events.run(cutoff)
        settled = True
        if self.cfg.simulation_end_mode == "drain":
            settled = self.events.drain(cutoff + self.cfg.max_extra_drain_ms)
        pending_events = self.events.pending_events
        for state in self.rounds.values():
            if state.outcome == "direct_pending":
                state.outcome = "direct_completed" if state.direct_delivered else "direct_failed"
            if state.outcome == "pending":
                state.outcome = "report_failed"
            if state.outcome == "certified" and state.report_delivered_ms is None:
                state.outcome = "report_not_delivered"
        reports = [state.public() for _, state in sorted(self.rounds.items())]
        source_count = sum(x["expected"] for x in reports)
        visible_count = (sum(x["direct_delivered"] for x in reports)
                         if self.strategy == "direct" else
                         sum(x["received_evidence"] for x in reports if x["report_delivered"]))
        latencies = [x["delivery_latency_ms"] for x in reports
                     if x["delivery_latency_ms"] is not None]
        net = self.network.summary()
        return {
            "strategy": self.strategy, "seed": self.cfg.seed,
            "evidence_transport": self.cfg.evidence_transport,
            "declared_fault_budget": self.cfg.fault_budget,
            "mobility_trace_sha256": self.mobility_trace_sha256,
            "codec_encode_operations": self.codec_encode_operations,
            "codec_decode_operations": self.codec_decode_operations,
            "codec_encode_bytes_in": self.codec_encode_bytes_in,
            "codec_decode_wire_bytes": self.codec_decode_bytes_out,
            "codec_compression_cpu_ms": round(self.codec_compression_cpu_ms, 6),
            "codec_decompression_cpu_ms": round(self.codec_decompression_cpu_ms, 6),
            "codec_total_cpu_ms": round(self.codec_compression_cpu_ms +
                                        self.codec_decompression_cpu_ms, 6),
            **{field: sum(session.summary()[field] for session in self.recovery_sessions.values())
               for field in ("recovery_nacks_sent", "recovery_nacks_received",
                             "recovery_repair_packets", "recovery_fallback_packets",
                             "recovery_completed_receivers", "recovery_recovered_receivers",
                             "recovery_invalid_fragments", "recovery_invalid_controls",
                             "recovery_acknowledged_receivers")},
            "scenario_parameters": self.cfg.public(), "rounds": self.cfg.rounds,
            "simulation_end_mode": self.cfg.simulation_end_mode,
            "simulation_end_ms": round(self.events.now_ms, 6),
            "simulation_complete": bool(settled and pending_events == 0
                                        and not self.network.outstanding),
            "pending_events": pending_events,
            **net,
            "report_delivered_rounds": sum(x["report_delivered"] for x in reports),
            "report_ack_rounds": sum(x["ack_received"] for x in reports),
            "direct_delivered_messages": sum(x["direct_delivered"] for x in reports),
            "direct_expected_messages": sum(x["expected"] for x in reports),
            "direct_ack_messages": sum(x["direct_ack_received"] for x in reports),
            "source_coverage_rate": round(visible_count/source_count, 5) if source_count else None,
            "emergency_generated": len(self.emergencies_generated),
            "emergency_delivered": len(self.emergencies_delivered),
            "emergency_delivery_p95_ms": percentile(self.event_delays_ms, .95),
            "report_latency_p50_ms": percentile(latencies, .50),
            "report_latency_p95_ms": percentile(latencies, .95),
            "report_latency_p99_ms": percentile(latencies, .99),
            "invalid_votes_rejected": self.rejected_invalid_votes,
            "invalid_certificates_rejected": self.rejected_invalid_certificates,
            "invalid_evidence_rejected": self.rejected_invalid_evidence,
            "transport_rejections": self.transport_rejections,
            "replays_rejected": self.rejected_replays,
            "committee_config_failures": self.config_rejected,
            "failover_count": self.failovers_started,
            "backup_validation_failures": self.backup_validation_failures,
            "membership_log": self.membership_log,
            "per_round": reports,
        }
