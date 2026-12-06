"""Authenticated forwarders and RSU report verification."""
from __future__ import annotations
from dataclasses import dataclass, field
from .aggregation import validate_message
from .consensus import verify_certificate
from .crypto import DemoKeyStore, PublicDirectory
from .models import (Ack, BackupState, CommitteeConfig, EMERGENCY_EVENTS,
                     ForwardPacket, QuorumCertificate, Report, SignedMessage)

def build_backup_state(report: Report, config: CommitteeConfig,
                       certificate: QuorumCertificate, keys: DemoKeyStore,
                       directory: PublicDirectory) -> BackupState:
    if not verify_certificate(certificate, config, report.id(), directory):
        raise ValueError("Backup synchronization requires a valid certificate")
    unsigned = BackupState(
        report=report, config_id=config.id(), certificate=certificate,
        sender_id=config.leader_id, backup_id=config.backup_id, signature=""
    )
    signed = keys.sign(config.leader_id, "BACKUP_STATE", unsigned.payload())
    return BackupState(
        report=report, config_id=config.id(), certificate=certificate,
        sender_id=config.leader_id, backup_id=config.backup_id, signature=signed
    )


def verify_backup_state(state: BackupState, config: CommitteeConfig,
                        directory: PublicDirectory) -> bool:
    if not isinstance(state, BackupState):
        return False
    if (state.config_id != config.id()
            or state.sender_id != config.leader_id
            or state.backup_id != config.backup_id
            or state.report.platoon_id != config.platoon_id
            or state.report.epoch != config.epoch
            or state.report.round_id != config.round_id):
        return False
    return (
        directory.verify(
            state.sender_id, "BACKUP_STATE", state.payload(), state.signature
        )
        and verify_certificate(
            state.certificate, config, state.report.id(), directory
        )
    )


def make_forward_packet(report: Report, config: CommitteeConfig,
                        certificate: QuorumCertificate | None, forwarder: str,
                        keys: DemoKeyStore) -> ForwardPacket:
    if forwarder == config.primary_id:
        role = "primary"
    elif forwarder == config.backup_id:
        role = "backup"
    else:
        raise ValueError("Non-deputy cannot forward a report")
    provisional = ForwardPacket(report, config.id(), certificate, forwarder, role, "")
    return ForwardPacket(report, config.id(), certificate, forwarder, role,
                         keys.sign(forwarder, "FORWARD", provisional.payload()))

@dataclass
class RSU:
    directory: PublicDirectory
    roster: tuple[str, ...]
    require_certificate: bool = True
    # This configuration is assumed provisioned to the RSU by a trusted authority.
    known_configs: dict[str, CommitteeConfig] = field(default_factory=dict)
    accepted_reports: dict[str, str] = field(default_factory=dict)
    accepted_direct: set[str] = field(default_factory=set)
    accepted_emergencies: set[str] = field(default_factory=set)

    def provision(self, config: CommitteeConfig) -> None:
        if not set(config.members).issubset(self.roster):
            raise ValueError("Committee members must belong to roster")
        self.known_configs[config.id()] = config

    def receive_forward(self, packet: ForwardPacket) -> Ack:
        report_id = packet.report.id()
        config = self.known_configs.get(packet.config_id)
        if config is None:
            return Ack(False, "unknown_config", report_id)
        if (packet.config_id != config.id()
                or packet.report.platoon_id != config.platoon_id
                or packet.report.epoch != config.epoch
                or packet.report.round_id != config.round_id):
            return Ack(False, "wrong_round_or_platoon", report_id)
        role = "primary" if packet.forwarder_id == config.primary_id else (
            "backup" if packet.forwarder_id == config.backup_id else "invalid"
        )
        if role != packet.role or role == "invalid":
            return Ack(False, "unassigned_forwarder", report_id)
        if not self.directory.verify(packet.forwarder_id, "FORWARD",
                                     packet.payload(), packet.signature):
            return Ack(False, "forwarder_signature_invalid", report_id)
        expected = tuple(packet.report.expected_members)
        reporting = tuple(packet.report.reporting_members)
        missing = tuple(packet.report.missing_members)
        expected_set, reporting_set, missing_set = set(expected), set(reporting), set(missing)
        if (
            tuple(sorted(expected)) != tuple(sorted(self.roster))
            or len(expected_set) != len(expected)
            or len(reporting_set) != len(reporting)
            or len(missing_set) != len(missing)
            or not reporting_set.issubset(expected_set)
            or reporting_set & missing_set
            or reporting_set | missing_set != expected_set
        ):
            return Ack(False, "invalid_report_membership", report_id)
        if self.require_certificate:
            if packet.certificate is None or not verify_certificate(
                    packet.certificate, config, report_id, self.directory):
                return Ack(False, "certificate_invalid", report_id)
        elif packet.certificate is not None and not verify_certificate(
                packet.certificate, config, report_id, self.directory):
            return Ack(False, "certificate_invalid", report_id)
        if report_id in self.accepted_reports:
            return Ack(True, "duplicate_ignored", report_id)
        self.accepted_reports[report_id] = packet.forwarder_id
        return Ack(True, "accepted", report_id)

    def receive_direct(self, signed: SignedMessage, config: CommitteeConfig) -> Ack:
        report_id = signed.id()
        if not validate_message(signed, self.directory, config.platoon_id,
                                config.epoch, config.round_id, self.roster):
            return Ack(False, "invalid_direct_message", report_id)
        if report_id in self.accepted_direct:
            return Ack(True, "duplicate_ignored", report_id)
        self.accepted_direct.add(report_id)
        # A direct emergency status is already the urgent delivery; do not
        # require or count a second, duplicate emergency packet.
        if signed.message.event_type in EMERGENCY_EVENTS:
            self.accepted_emergencies.add(report_id)
        return Ack(True, "accepted", report_id)

    def receive_emergency(self, signed: SignedMessage, config: CommitteeConfig) -> Ack:
        msg = signed.message
        event_id = signed.id()
        if msg.event_type not in EMERGENCY_EVENTS:
            return Ack(False, "not_an_emergency", event_id)
        if not validate_message(signed, self.directory, config.platoon_id,
                                config.epoch, config.round_id, self.roster):
            return Ack(False, "invalid_emergency_signature", event_id)
        if event_id in self.accepted_emergencies:
            return Ack(True, "duplicate_ignored", event_id)
        self.accepted_emergencies.add(event_id)
        return Ack(True, "accepted", event_id)
