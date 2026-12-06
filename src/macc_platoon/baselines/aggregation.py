"""Single-leader aggregation baseline (no committee quorum).

Members send authenticated source messages to one aggregator over V2V. The
aggregator validates each message and computes the same aggregate report used
by the proposed protocol, but forwards it without a consensus certificate.
The RSU therefore trusts the authorized aggregator for the correctness of
the aggregate computation. This trust difference must be disclosed in papers.
"""
from __future__ import annotations

from ..forwarding import make_forward_packet

class LeaderAggregationBaseline:
    name = "aggregation"

    def start(self, trial) -> None:
        trial._collect_to_leader()

    def forward(self, trial) -> None:
        if trial.proposal is None:
            raise RuntimeError("Cannot forward before a report is built")
        # This baseline intentionally has no backup failover. The separate
        # Dual-Deputy / proposed protocol experiments isolate that mechanism.
        if trial.cfg.primary_failure:
            trial.failure_reason = "aggregation_leader_failure_injected"
            return
        packet = make_forward_packet(
            report=trial.proposal.report,
            config=trial.config,
            certificate=None,
            forwarder=trial.config.leader_id,
            keys=trial.keys,
        )
        trial.network.send(
            sender=trial.config.leader_id,
            receiver="RSU",
            medium="V2I",
            kind="AGGREGATED_REPORT",
            payload=packet.to_wire(),
            on_receive=lambda p=packet: trial._on_forward_receive(p),
        )
