"""Direct-reporting baseline.

Every vehicle transmits its own signed status directly to the RSU. Emergency
reports are prioritized in the same direct stream; they are not duplicated
through a second emergency packet.
"""
from __future__ import annotations

class DirectReportingBaseline:
    name = "direct"

    def start(self, trial) -> None:
        # Prioritize emergency reports without creating duplicate copies.
        # The direct status itself is the authenticated emergency message.
        ordered = sorted(
            trial.messages,
            key=lambda item: (
                item.message.event_type not in trial.emergency_events,
                item.message.vehicle_id,
            ),
        )
        for signed in ordered:
            trial.network.send(
                sender=signed.message.vehicle_id,
                receiver="RSU",
                medium="V2I",
                kind="DIRECT_STATUS",
                payload=signed.to_wire(),
                on_receive=lambda s=signed: trial._direct_receive(s),
            )
