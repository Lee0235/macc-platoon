"""Reproducible one-round platoon simulation.

Strategies:
  direct      : every vehicle sends one authenticated status directly to RSU;
  aggregation : members send authenticated reports to one trusted leader, which
                sends one aggregate without quorum (legacy alias: ``leader``);
  quorum      : aggregate + full-evidence committee validation + quorum
                certificate + primary/backup forwarding.

This is a discrete-event application-byte model, not a radio PHY/MAC simulator.
"""
from __future__ import annotations

import random
from dataclasses import asdict, dataclass
from typing import Any

from .aggregation import AggregationError, build_report
from .adaptive_committee import select_adaptive_committee
from .mobility import MobilityLinkModel, synthetic_observations
from .baselines import DirectReportingBaseline, LeaderAggregationBaseline
from .codec import wire_size
from .committee_selection import generate_static_profiles, select_committee
from .consensus_v1 import ConsensusV1
from .crypto import DemoKeyStore, PublicDirectory
from .forwarding import (RSU, make_forward_packet, build_backup_state,
                         verify_backup_state)
from .models import (BackupState, Candidate, CommitteeConfig, EMERGENCY_EVENTS,
                     ForwardPacket, QuorumCertificate, SignedMessage,
                     VehicleMessage, Vote)
from .network import Channel, EventLoop, Network


@dataclass(frozen=True)
class Scenario:
    strategy: str = "quorum"
    seed: int = 42
    n_vehicles: int = 20
    committee_size: int = 7
    platoon_id: str = "P-01"
    epoch: int = 1
    round_id: int = 1
    collection_window_ms: float = 70.0
    vote_deadline_ms: float = 1500.0
    ack_timeout_ms: float = 100.0
    horizon_ms: float = 6000.0
    min_coverage: float = 0.70
    v2v_bitrate_mbps: float = 12.0
    v2i_bitrate_mbps: float = 6.0
    propagation_ms: float = 1.5
    v2v_loss: float = 0.0
    v2i_loss: float = 0.0
    emergency_count: int = 1
    primary_failure: bool = False
    backup_sync_failure: bool = False
    speed_dispersion_mps: float = 1.2
    mobility_link_weight: float = 0.0
    rsu_x_m: float = 0.0
    v2v_range_m: float = 250.0
    rsu_range_m: float = 350.0
    prediction_horizon_s: float = 1.0
    emergency_retry_ms: float = 20.0
    emergency_max_retries: int = 2

    def __post_init__(self) -> None:
        # Backward compatibility with v0.1 command/config names.
        if self.strategy == "leader":
            object.__setattr__(self, "strategy", "aggregation")
        if self.strategy not in ("direct", "aggregation", "quorum", "adaptive"):
            raise ValueError("strategy must be direct, aggregation, quorum, or adaptive")
        if self.n_vehicles < 4 or self.committee_size < 4:
            raise ValueError("Need at least 4 vehicles and 4 committee members")
        if self.committee_size > self.n_vehicles:
            raise ValueError("Committee cannot exceed platoon")
        if not 0 <= self.emergency_count <= self.n_vehicles:
            raise ValueError("Invalid emergency count")
        if not 0 < self.min_coverage <= 1:
            raise ValueError("Invalid minimum coverage")
        if (self.collection_window_ms <= 0 or self.vote_deadline_ms <= 0
                or self.ack_timeout_ms <= 0 or self.horizon_ms <= 0
                or self.emergency_retry_ms <= 0
                or self.v2v_range_m <= 0 or self.rsu_range_m <= 0
                or self.prediction_horizon_s <= 0):
            raise ValueError("Timeouts and ranges must be positive")
        if not isinstance(self.emergency_max_retries, int) or self.emergency_max_retries < 0:
            raise ValueError("emergency_max_retries must be nonnegative")
        if not 0 <= self.mobility_link_weight <= 1:
            raise ValueError("mobility_link_weight must be in [0,1]")
        if self.speed_dispersion_mps < 0:
            raise ValueError("speed_dispersion_mps must be nonnegative")


class Trial:
    def __init__(self, cfg: Scenario):
        self.cfg = cfg
        self.loop = EventLoop()
        self.directory = PublicDirectory()
        self.keys = DemoKeyStore(cfg.seed + 100000)
        self.roster = tuple(f"v{i:03d}" for i in range(cfg.n_vehicles))
        self.emergency_events = EMERGENCY_EVENTS
        for vehicle in self.roster:
            self.keys.enroll(vehicle, self.directory)

        # Stage 3: reproducible static committee selection from pre-provisioned
        # synthetic profiles. Mobility-aware adaptation is intentionally later.
        self.member_profiles = generate_static_profiles(
            self.roster, seed=cfg.seed + 505
        )
        # Simulated previous-period observations: fixed and reproducible per
        # seed across Direct, Aggregation, Quorum and Adaptive strategies.
        self.mobility_observations = synthetic_observations(
            self.roster, self.member_profiles, seed=cfg.seed + 783,
            speed_dispersion_mps=cfg.speed_dispersion_mps,
        )
        self.mobility_link_model = MobilityLinkModel(
            self.mobility_observations,
            v2v_range_m=cfg.v2v_range_m,
            rsu_range_m=cfg.rsu_range_m,
            rsu_x_m=cfg.rsu_x_m,
            prediction_horizon_s=cfg.prediction_horizon_s,
        )
        self.adaptive_decision = None
        if cfg.strategy == "adaptive":
            self.adaptive_decision = select_adaptive_committee(
                self.roster, self.member_profiles, self.mobility_link_model,
                cfg.committee_size, seed=cfg.seed + 907,
                platoon_id=cfg.platoon_id, epoch=cfg.epoch, round_id=cfg.round_id,
            )
            self.selection = self.adaptive_decision.selection
        else:
            self.selection = select_committee(
                self.roster, self.member_profiles, cfg.committee_size,
                seed=cfg.seed + 907, platoon_id=cfg.platoon_id,
                epoch=cfg.epoch, round_id=cfg.round_id,
            )
        self.config = self.selection.config
        self.consensus = ConsensusV1(
            config=self.config,
            roster=self.roster,
            keys=self.keys,
            directory=self.directory,
            min_coverage=cfg.min_coverage,
        )
        self.rsu = RSU(self.directory, self.roster,
                       require_certificate=(cfg.strategy in ("quorum", "adaptive")))
        self.rsu.provision(self.config)
        self.network = Network(
            self.loop, seed=cfg.seed + 31,
            v2v=Channel(cfg.v2v_bitrate_mbps, cfg.propagation_ms, cfg.v2v_loss),
            v2i=Channel(cfg.v2i_bitrate_mbps, cfg.propagation_ms, cfg.v2i_loss),
            link_predictor=self.mobility_link_model.success_probability,
            link_weight=cfg.mobility_link_weight,
        )
        self.messages = self._create_messages()
        self.received_at_leader: list[SignedMessage] = []
        self.proposal: Candidate | None = None
        self.votes = self.consensus.votes
        self.cert: QuorumCertificate | None = None
        self.acknowledged = False
        self.first_report_receipt_ms: float | None = None
        self.e2e_ack_ms: float | None = None
        self.emergency_first_ms: float | None = None
        self.emergency_acks = 0
        self.direct_emergency_ids: set[str] = set()
        self.direct_ack_count = 0
        self.direct_all_acknowledged = False
        self.direct_first_receive_ms: float | None = None
        self.direct_last_receive_ms: float | None = None
        self.direct_last_ack_ms: float | None = None
        self.direct_e2e_ack_ms: float | None = None
        self.backup_sent = False
        self.backup_state: BackupState | None = None
        self.backup_sync_attempted = False
        self.backup_sync_validated = False
        self.backup_sync_rejected = 0
        self.backup_timeout_expired = False
        self.primary_attempted = False
        self.emergency_attempts: dict[str, int] = {}
        self.emergency_acknowledged: set[str] = set()
        self.emergency_pending: dict[str, SignedMessage] = {}
        self.dropped_invalid_votes = 0
        self.failure_reason = ""

    def _create_messages(self) -> list[SignedMessage]:
        rng = random.Random(self.cfg.seed)
        result: list[SignedMessage] = []
        for idx, vehicle in enumerate(self.roster):
            urgent = idx >= self.cfg.n_vehicles - self.cfg.emergency_count
            speed = max(0.0, round(rng.gauss(24.0, 1.7), 5))
            event = "emergency_brake" if urgent else "normal"
            acceleration = -7.0 if urgent else round(rng.gauss(0.0, .4), 5)
            msg = VehicleMessage(
                vehicle_id=vehicle, platoon_id=self.cfg.platoon_id,
                epoch=self.cfg.epoch, round_id=self.cfg.round_id,
                timestamp_ms=0, x_m=round(idx*10.0 + rng.random(), 5),
                speed_mps=speed, acceleration_mps2=acceleration,
                event_type=event, nonce=f"{self.cfg.seed}-{self.cfg.round_id}-{idx}"
            )
            result.append(SignedMessage(
                msg, self.keys.sign(vehicle, "VEHICLE", msg.payload())
            ))
        return result

    def _ack_from_rsu(self, ack, destination: str, kind: str) -> None:
        self.network.send(
            sender="RSU", receiver=destination, medium="V2I",
            kind=kind, payload=ack.to_wire(),
            on_receive=lambda: self._on_ack(ack, kind)
        )

    def _on_ack(self, ack, kind: str) -> None:
        if not ack.accepted:
            self.failure_reason = f"RSU rejected packet: {ack.reason}"
            return
        if kind == "REPORT_ACK" and not self.acknowledged:
            self.acknowledged = True
            self.e2e_ack_ms = self.loop.now_ms
            self.failure_reason = ""
        elif kind == "DIRECT_ACK":
            self.direct_ack_count += 1
            self.direct_last_ack_ms = self.loop.now_ms
            if ack.report_id in self.direct_emergency_ids:
                self.emergency_acks += 1
            if self.direct_ack_count >= self.cfg.n_vehicles:
                self.direct_all_acknowledged = True
                if self.direct_e2e_ack_ms is None:
                    self.direct_e2e_ack_ms = self.loop.now_ms
        elif kind == "EMERGENCY_ACK":
            if ack.report_id not in self.emergency_acknowledged:
                self.emergency_acknowledged.add(ack.report_id)
                self.emergency_acks += 1

    def _emergency_channel(self, signed: SignedMessage) -> None:
        if signed.message.event_type not in EMERGENCY_EVENTS:
            return
        self.emergency_pending[signed.id()] = signed
        self._emergency_attempt(signed)

    def _emergency_attempt(self, signed: SignedMessage) -> None:
        event_id = signed.id()
        if event_id in self.emergency_acknowledged:
            return
        sent = self.emergency_attempts.get(event_id, 0)
        if sent >= self.cfg.emergency_max_retries + 1:
            return
        self.emergency_attempts[event_id] = sent + 1
        self.network.send(
            sender=signed.message.vehicle_id, receiver="RSU", medium="V2I",
            kind="EMERGENCY" if sent == 0 else "EMERGENCY_RETRY",
            payload=signed.to_wire(),
            on_receive=lambda s=signed: self._on_emergency_receive(s)
        )
        self.loop.call_later(
            self.cfg.emergency_retry_ms,
            lambda eid=event_id: self._emergency_retry(eid)
        )

    def _emergency_retry(self, event_id: str) -> None:
        if event_id not in self.emergency_acknowledged:
            self._emergency_attempt(self.emergency_pending[event_id])

    def _on_emergency_receive(self, signed: SignedMessage) -> None:
        ack = self.rsu.receive_emergency(signed, self.config)
        if ack.accepted and self.emergency_first_ms is None:
            self.emergency_first_ms = self.loop.now_ms
        self._ack_from_rsu(ack, signed.message.vehicle_id, "EMERGENCY_ACK")

    def _direct_receive(self, signed: SignedMessage) -> None:
        ack = self.rsu.receive_direct(signed, self.config)
        if ack.accepted:
            if self.direct_first_receive_ms is None:
                self.direct_first_receive_ms = self.loop.now_ms
            self.direct_last_receive_ms = self.loop.now_ms
            if signed.message.event_type in EMERGENCY_EVENTS:
                self.direct_emergency_ids.add(signed.id())
                if self.emergency_first_ms is None:
                    self.emergency_first_ms = self.loop.now_ms
        self._ack_from_rsu(ack, signed.message.vehicle_id, "DIRECT_ACK")

    def _start(self) -> None:
        if self.cfg.strategy == "direct":
            # The urgent source message is itself the direct status report.
            # DirectReportingBaseline prioritizes it; no duplicate emergency copy.
            DirectReportingBaseline().start(self)
            return

        # Aggregation, Quorum and Adaptive preserve an independent fast path.
        for signed in self.messages:
            if signed.message.event_type in EMERGENCY_EVENTS:
                self._emergency_channel(signed)

        if self.cfg.strategy == "aggregation":
            LeaderAggregationBaseline().start(self)
            return

        self._collect_to_leader()

    def _collect_to_leader(self) -> None:
        kind = "AGGREGATION_INPUT" if self.cfg.strategy == "aggregation" else "VEHICLE_STATUS"
        for signed in self.messages:
            if signed.message.vehicle_id == self.config.leader_id:
                # Leader's own reading is local, not a fake V2V transmission.
                self.received_at_leader.append(signed)
            else:
                self.network.send(
                    sender=signed.message.vehicle_id,
                    receiver=self.config.leader_id,
                    medium="V2V", kind=kind,
                    payload=signed.to_wire(),
                    on_receive=lambda s=signed: self.received_at_leader.append(s)
                )
        self.loop.call_later(self.cfg.collection_window_ms, self._aggregate)

    def _aggregate(self) -> None:
        try:
            report = build_report(
                self.received_at_leader, self.directory,
                self.roster, self.cfg.platoon_id, self.cfg.epoch,
                self.cfg.round_id, self.cfg.min_coverage
            )
        except AggregationError as exc:
            self.failure_reason = "aggregation_failed: " + str(exc)
            return
        self.proposal = Candidate(
            report=report, config_id=self.config.id(),
            evidence=tuple(sorted(self.received_at_leader,
                                  key=lambda s: s.message.vehicle_id))
        )
        if self.cfg.strategy == "aggregation":
            LeaderAggregationBaseline().forward(self)
            return

        if not self.consensus.propose(self.proposal):
            self.failure_reason = "consensus_proposal_rejected"
            return

        # Committee members receive the full evidence set and independently
        # recompute the report. All such proposal bytes are charged to V2V.
        for voter in self.config.members:
            if voter == self.config.leader_id:
                self._proposal_receive(voter, self.proposal)
            else:
                self.network.send(
                    sender=self.config.leader_id, receiver=voter,
                    medium="V2V", kind="PROPOSAL_WITH_EVIDENCE",
                    payload=self.proposal.to_wire(),
                    on_receive=lambda v=voter, p=self.proposal:
                        self._proposal_receive(v, p)
                )
        self.loop.call_later(self.cfg.vote_deadline_ms, self._vote_timeout)

    def _proposal_receive(self, voter: str, candidate: Candidate) -> None:
        if self.loop.now_ms > (
                self.cfg.collection_window_ms + self.cfg.vote_deadline_ms):
            return
        vote = self.consensus.cast_vote(voter, candidate)
        if vote is None:
            return
        if voter == self.config.leader_id:
            self._vote_receive(vote)
        else:
            self.network.send(
                sender=voter, receiver=self.config.leader_id,
                medium="V2V", kind="SIGNED_VOTE", payload=vote.to_wire(),
                on_receive=lambda v=vote: self._vote_receive(v)
            )

    def _vote_receive(self, vote: Vote) -> None:
        if self.proposal is None or self.cert is not None:
            return
        if not self.consensus.receive_vote(vote):
            self.dropped_invalid_votes += 1
            return
        self.cert = self.consensus.build_certificate()
        if self.cert is not None:
            self._attempt_primary(self.cert)

    def _vote_timeout(self) -> None:
        if self.cert is None and not self.acknowledged:
            self.failure_reason = "quorum_unreached_before_deadline"

    def _attempt_primary(self, certificate: QuorumCertificate | None) -> None:
        if self.proposal is None or self.primary_attempted:
            return
        self.primary_attempted = True
        if certificate is not None:
            self._send_backup_state(certificate)
        if not self.cfg.primary_failure:
            self._send_forward(self.config.primary_id, certificate)
        # Failure injection affects the outbound report, *after* certificate
        # issuance and backup synchronization have been attempted.
        self.loop.call_later(self.cfg.ack_timeout_ms, self._attempt_backup)

    def _send_backup_state(self, certificate: QuorumCertificate) -> None:
        assert self.proposal is not None
        if self.backup_sync_attempted:
            return
        self.backup_sync_attempted = True
        if self.cfg.backup_sync_failure:
            return
        backup_state = build_backup_state(
            self.proposal.report, self.config, certificate,
            self.keys, self.directory,
        )
        self.network.send(
            sender=self.config.leader_id, receiver=self.config.backup_id,
            medium="V2V", kind="BACKUP_SYNC", payload=backup_state.to_wire(),
            on_receive=lambda state=backup_state: self._on_backup_state(state)
        )

    def _on_backup_state(self, state: BackupState) -> None:
        if not verify_backup_state(state, self.config, self.directory):
            self.backup_sync_rejected += 1
            return
        self.backup_state = state
        self.backup_sync_validated = True
        if self.backup_timeout_expired and not self.acknowledged:
            self._attempt_backup()

    def _attempt_backup(self) -> None:
        self.backup_timeout_expired = True
        if self.acknowledged or self.backup_sent:
            return
        if not self.backup_sync_validated or self.backup_state is None:
            self.failure_reason = "backup_state_unavailable"
            return
        self.backup_sent = True
        self.failure_reason = ""
        # Only the explicitly received authenticated state is forwarded.
        self._send_forward(
            self.config.backup_id, self.backup_state.certificate,
            report=self.backup_state.report,
        )

    def _send_forward(self, sender: str,
                      certificate: QuorumCertificate | None,
                      report=None) -> None:
        assert self.proposal is not None
        selected_report = report if report is not None else self.proposal.report
        packet: ForwardPacket = make_forward_packet(
            selected_report, self.config, certificate, sender, self.keys
        )
        self.network.send(
            sender=sender, receiver="RSU", medium="V2I",
            kind="CERTIFIED_REPORT" if certificate is not None else "LEADER_REPORT",
            payload=packet.to_wire(),
            on_receive=lambda p=packet: self._on_forward_receive(p)
        )

    def _on_forward_receive(self, packet: ForwardPacket) -> None:
        ack = self.rsu.receive_forward(packet)
        if ack.accepted and self.first_report_receipt_ms is None:
            self.first_report_receipt_ms = self.loop.now_ms
        self._ack_from_rsu(ack, packet.forwarder_id, "REPORT_ACK")

    def execute(self, with_packets: bool = False) -> dict[str, Any]:
        self.loop.call_later(0.0, self._start)
        self.loop.run(self.cfg.horizon_ms)
        network_summary = self.network.summary()
        input_bytes = sum(wire_size(message.to_wire()) for message in self.messages)
        report_payload_bytes = (
            wire_size(self.proposal.report.payload()) if self.proposal else None
        )
        report_kinds = {"AGGREGATED_REPORT", "CERTIFIED_REPORT", "LEADER_REPORT"}
        report_wire_bytes = sum(
            row.bytes for row in self.network.log if row.kind in report_kinds
        )
        reporting_count = (
            len(self.proposal.report.reporting_members) if self.proposal else 0
        )
        report_delivered = bool(self.rsu.accepted_reports)
        if self.cfg.strategy == "direct":
            source_delivered = len(self.rsu.accepted_direct)
        else:
            source_delivered = reporting_count if report_delivered else 0
        source_delivery_ratio = source_delivered / self.cfg.n_vehicles
        compression_ratio = None
        if report_payload_bytes is not None and input_bytes:
            compression_ratio = round(1.0 - report_payload_bytes / input_bytes, 6)

        summary: dict[str, Any] = {
            **network_summary,
            "strategy": self.cfg.strategy,
            "seed": self.cfg.seed,
            "n_vehicles": self.cfg.n_vehicles,
            "committee_size": len(self.config.members),
            "committee_members": list(self.config.members),
            "committee_ranked_members": list(self.selection.ranked_members),
            "committee_selection_policy": self.selection.policy,
            "committee_selection_adaptive": self.cfg.strategy == "adaptive",
            "mobility_observation_source": "synthetic_previous_beacon",
            "mobility_speed_dispersion_mps": self.cfg.speed_dispersion_mps,
            "mobility_link_weight": self.cfg.mobility_link_weight,
            "committee_profile_scores": {
                member: round(score, 8)
                for member, score in self.selection.profile_scores
            },
            "leader_id": self.config.leader_id,
            "primary_id": self.config.primary_id,
            "backup_id": self.config.backup_id,
            "fault_bound_f": self.config.f,
            "quorum": self.config.quorum,
            "report_delivered": report_delivered,
            "report_acknowledged": self.acknowledged,
            "direct_delivered_count": len(self.rsu.accepted_direct),
            "direct_delivery_ratio": round(
                len(self.rsu.accepted_direct) / self.cfg.n_vehicles, 6),
            "direct_ack_count": self.direct_ack_count,
            "direct_all_acknowledged": self.direct_all_acknowledged,
            "direct_first_receive_ms": (
                round(self.direct_first_receive_ms, 5)
                if self.direct_first_receive_ms is not None else None),
            "direct_last_receive_ms": (
                round(self.direct_last_receive_ms, 5)
                if self.direct_last_receive_ms is not None else None),
            "direct_last_ack_ms": (
                round(self.direct_last_ack_ms, 5)
                if self.direct_last_ack_ms is not None else None),
            "direct_e2e_ack_ms": (
                round(self.direct_e2e_ack_ms, 5)
                if self.direct_e2e_ack_ms is not None else None),
            "source_messages_delivered_count": source_delivered,
            "source_message_delivery_ratio": round(source_delivery_ratio, 6),
            "input_signed_message_bytes": input_bytes,
            "aggregate_report_payload_bytes": report_payload_bytes,
            "aggregate_report_wire_bytes": report_wire_bytes,
            "aggregate_payload_reduction_ratio": compression_ratio,
            "aggregation_input_bytes": sum(
                row.bytes for row in self.network.log
                if row.kind == "AGGREGATION_INPUT"),
            "aggregation_input_packets": sum(
                1 for row in self.network.log if row.kind == "AGGREGATION_INPUT"),
            "committee_proposal_bytes": sum(
                row.bytes for row in self.network.log
                if row.kind == "PROPOSAL_WITH_EVIDENCE"),
            "signed_vote_bytes": sum(
                row.bytes for row in self.network.log if row.kind == "SIGNED_VOTE"),
            "emergency_delivered_count": len(self.rsu.accepted_emergencies),
            "emergency_ack_count": self.emergency_acks,
            "emergency_first_receive_ms": (
                round(self.emergency_first_ms, 5)
                if self.emergency_first_ms is not None else None),
            "report_first_receive_ms": (
                round(self.first_report_receipt_ms, 5)
                if self.first_report_receipt_ms is not None else None),
            "report_e2e_ack_ms": (
                round(self.e2e_ack_ms, 5)
                if self.e2e_ack_ms is not None else None),
            "reporting_member_count": reporting_count,
            "missing_member_count": (
                len(self.proposal.report.missing_members) if self.proposal else 0),
            "certified_vote_count": len(self.cert.votes) if self.cert else 0,
            "backup_sync_attempted": self.backup_sync_attempted,
            "backup_sync_validated": self.backup_sync_validated,
            "backup_sync_rejected": self.backup_sync_rejected,
            "backup_sync_bytes": sum(
                row.bytes for row in self.network.log if row.kind == "BACKUP_SYNC"
            ),
            "emergency_attempt_count": sum(self.emergency_attempts.values()),
            "emergency_unique_ack_count": len(self.emergency_acknowledged),
            "certificate_issued": self.cert is not None,
            "certificate_verified_by_rsu": (
                bool(self.rsu.accepted_reports)
                if self.cfg.strategy in ("quorum", "adaptive") else None
            ),
            "consensus_rejected_vote_count": self.consensus.rejected_votes,
            "simulation_rejected_vote_count": self.dropped_invalid_votes,
            "backup_triggered": self.backup_sent,
            "primary_failure_injected": self.cfg.primary_failure,
            "failure_reason": self.failure_reason,
            "measurement_status": "SYNTHETIC_DISCRETE_EVENT_MODEL",
            "measurement_notes": (
                "Application JSON bytes only; not real RF/MAC airtime. "
                "Ed25519 operations are real, but their CPU time is NOT "
                "included in simulated latency. The aggregate payload reduction "
                "compares report JSON against source-message JSON only; it is "
                "not total network communication savings.")
        }
        result = {"config": asdict(self.cfg), "summary": summary}
        if with_packets:
            result["packets"] = [row.to_wire() for row in self.network.log]
            result["report"] = self.proposal.report.payload() if self.proposal else None
            result["certificate"] = self.cert.to_wire() if self.cert else None
            result["committee_selection"] = (
                self.adaptive_decision.to_wire()
                if self.adaptive_decision is not None
                else self.selection.to_wire()
            )
            result["mobility_observations"] = [
                obs.to_wire() for obs in self.mobility_observations.values()
            ]
        return result


def run_trial(config: Scenario, with_packets: bool = False) -> dict[str, Any]:
    return Trial(config).execute(with_packets=with_packets)
