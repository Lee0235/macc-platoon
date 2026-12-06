# Recorded SUMO FCD derivative

`sumo_1.27.0_20vehicles_mobility.csv` is copied byte-for-byte from the experiment
results ZIP that the user uploaded for the previous Stage8 verification round:
`results/stage8/sumo/mobility.csv`.

This is not a synthetic mobility approximation and was not rerun inside this
container. It has 375 0.2-second timesteps, 20 `Vnnn` vehicle identities, and
explicit nonactive records. The Stage9 signer uses only its actual recorded
positions, speeds and active flags. To regenerate with a different SUMO version,
run `python -m macc_platoon.stage9 run-all --ns3-dir ... --out-dir ...` on Linux.
