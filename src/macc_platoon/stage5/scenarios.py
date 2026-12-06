"""Scenario presets, equivalent across comparison strategies and seeds."""
from __future__ import annotations
from dataclasses import replace, fields
from .core import Config, MobilityChange

PRESETS = ("nominal", "mobility", "loss", "failover", "backup_outage",
           "byzantine", "tamper", "replay", "stress")


def scenario(name: str, seed: int = 42, rounds: int = 4,
             n_vehicles: int = 20) -> Config:
    if name not in PRESETS:
        raise ValueError(f"scenario must be one of {PRESETS}")
    cfg = Config(seed=seed, rounds=rounds, n_vehicles=n_vehicles)
    if name == "nominal":
        return cfg
    if name == "mobility":
        return replace(cfg, mobility_changes=(
            MobilityChange(cfg.round_period_ms * 1.01, "V020", "leave"),
            MobilityChange(cfg.round_period_ms * 2.02, "V020", "join"),
            MobilityChange(cfg.round_period_ms * 1.36, "V005", "speed", 34.0),
        ), emergencies=((1, "V005"),))
    if name == "loss":
        return replace(cfg, v2v_loss=.18, v2i_loss=.14)
    if name == "failover":
        return replace(cfg, fail_primary_rounds=(1,))
    if name == "backup_outage":
        return replace(cfg, fail_primary_rounds=(1,), fail_backup_sync_rounds=(1,))
    if name == "byzantine":
        return replace(cfg, malicious_ids=("V001", "V002", "V003"),
                       equivocate_rounds=(1,))
    if name == "tamper":
        return replace(cfg, tamper_proposal_rounds=(1,),
                       emergencies=((1, "V003"),))
    if name == "replay":
        return replace(cfg, emergencies=((1, "V003"),),
                       replay_emergency_rounds=(1,))
    return replace(cfg, v2v_mbps=3.0, v2i_mbps=3.0,
                   v2v_loss=.25, v2i_loss=.20,
                   retry_limit=2, emergencies=((1, "V003"),),
                   mobility_changes=(MobilityChange(
                       cfg.round_period_ms*1.02, "V008", "leave"),))


def config_from_json(data: dict) -> Config:
    allowed = {f.name for f in fields(Config)}
    unexpected = set(data) - allowed
    if unexpected:
        raise ValueError(f"unknown config keys: {sorted(unexpected)}")
    raw = dict(data)
    if "mobility_changes" in raw:
        raw["mobility_changes"] = tuple(
            item if isinstance(item, MobilityChange) else MobilityChange(**item)
            for item in raw["mobility_changes"]
        )
    for key in ("emergencies",):
        if key in raw:
            raw[key] = tuple(tuple(x) for x in raw[key])
    for key in ("fail_primary_rounds", "fail_backup_sync_rounds",
                "tamper_proposal_rounds", "malicious_ids", "equivocate_rounds",
                "replay_emergency_rounds"):
        if key in raw:
            raw[key] = tuple(raw[key])
    return Config(**raw)
