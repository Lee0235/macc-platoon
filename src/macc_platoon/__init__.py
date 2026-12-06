"""MACC-Platoon 0.6.0+stage92native: quorum forwarding, recovery, native bridge.

v0.6.0 keeps the Stage 4 single-round API and the v0.4.1/v0.5.0 Stage 5/6
simulator layout, and adds Stage 7: lossless broadcast evidence fragmentation
with a full-payload SHA-256 check, signed selective NACK plus authenticated
completion ACK, bounded repair rounds, compressor/decompressor service times,
carrier-sensing MAC/PHY airtime accounting, a Gilbert-Elliott loss model, and
strict ingestion of external mobility/link traces (SUMO FCD, ns-3 windows).

The `+stage8bridge` local version adds Stage 8 (macc_platoon.stage8): real SUMO
FCD conversion, export of authentic signed/compressed protocol traffic, an
independent signature/QC audit, receiver-side byte verification, and a native
ns-3 802.11p program. Stage 8 has NOT been executed inside ns-3, so nothing in
this tree constitutes a wireless measurement.

The `+stage9`/`+stage91p0` local versions add Stage 9 (macc_platoon.stage9): real
SUMO state ingestion (x/y/speed/active with `observed_at_ms`), a receive-driven
four-round causal loop, and two audited P0 fixes in 9.1 — a single RSU geometry
shared by scoring, signing and the ns-3 node, plus two explicitly separated
deadline profiles (`paper_420ms` matching the Stage 5 700/80/420 ms and 65%
coverage thresholds, and `demo_4s` for functional demos only). Stage 9 has also
NOT been executed inside ns-3 here, so it produces no PDR or delivery latency.

The `+stage92native` local version adds Stage 9.2 (macc_platoon.stage9.stage92):
strict native ns-3 evidence — real `ns3 configure`/`build`/`run` logs, a run
token, copied C++ inputs and SHA-256 provenance for every binary and output,
plus a per-fragment `rx_fragments.csv` audit that verifies sender/receiver
identity, fragment sizes, TX->RX causality, the 420 ms TX deadline, all-fragments
delivery for each complete message, native completion events, RSU report and ACK,
Ed25519 votes and the QC certificate. An incomplete round is recorded as a
failure; it is never topped up to 4/4. This toolchain itself still produced no
native wireless number in this tree — ns-3 was not installed here.

Signature verification is never replaced by a digest-only check; compression,
fragmentation and repair only change how the same signed evidence reaches a
committee member.
"""
__version__ = "0.6.7+stage983evidence"
