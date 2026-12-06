# MACC-Platoon: Leader Reconfiguration for Deadline-Constrained Vehicular Certification

This research prototype simulates vehicular certification. It includes Python protocol and analysis code, a native ns-3.38 simulator, tests, and scenario inputs. No archived experiment runs, paper figures, or precomputed certification results are bundled. CSV files under `examples/` are mobility or synthetic link inputs, not certification outputs. This is a simulation artifact, not a production protocol or a field measurement.

## Environment and quick verification

Use Linux or WSL2. Verification used Ubuntu 24.04, Python 3.12, and ns-3.38. For native runs, install a C++ toolchain, CMake, OpenSSL development headers, and zlib development headers. For example, on Ubuntu:

```sh
sudo apt install build-essential cmake python3-venv libssl-dev zlib1g-dev
```

Obtain an ns-3.38 source tree separately. Use a dedicated tree: the experiment build places the project's scratch sources in it and refuses to overwrite conflicting sources unless explicitly instructed. Set `NS3_DIR` to the actual path to the source tree. SUMO is not required when using the supplied mobility CSVs.

From the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test,plots]'
python -m pytest -q -rs
export NS3_DIR="$HOME/ns-3.38"  # adjust to your installation
python scripts/check_repro.py --ns3-dir "$NS3_DIR"
```

The editable-install commands above require pip and access to the package dependencies. On a machine that already has Python, `cryptography`, and `pytest`, the source-tree route used for verification is `PYTHONPATH=src python3 -m pytest -q -rs` and `PYTHONPATH=src python3 scripts/check_repro.py --ns3-dir "$NS3_DIR"`.

The final check runs the same four-round scenario twice in independent run directories, compares all four audited round records, and removes the temporary experiment outputs. The test suite includes optional archive-dependent cases that are skipped in a source-only checkout. Do not set `STAGE982_NS3_DIR` for the legacy switch-budget test without its development fixture; use `check_repro.py` for a standalone native check.

## Regenerate experiment inputs and runs

Run from the repository root with the same environment. The plan command writes a new configuration and mobility windows; it does not read stored outcomes.

```sh
python experiments/tmc_generalization_dense.py plan \
  --out results/dense --phase pilot --profile core --seeds 1
python experiments/tmc_trace_replication.py \
  --ns3-dir "$NS3_DIR" --dense-plan results/dense/plan.json \
  --manifest examples/traces/manifest.json --only F01
```

The second command calibrates and runs one mobility family. Omit `--only F01` to run all nine families. Results are written to `results/tmc_trace_replication/`. Use a new output directory for repeat runs; do not use `--replace` unless you intend to remove that experiment's existing output.

```sh
python experiments/tmc_committee_span.py \
  --ns3-dir "$NS3_DIR" --dense-plan results/dense/plan.json
python experiments/tmc_generalization_dense.py run \
  --ns3-dir "$NS3_DIR" --plan results/dense/plan.json
python experiments/tmc_generalization_dense.py summarize \
  --plan results/dense/plan.json
```

All outputs under `results/` are excluded from Git by default. A successful smoke check or single-family run does not verify every paper figure and table. Some historical analysis scripts still expect particular archived inputs or intermediate layouts; those historical figure paths are not part of the standalone check.
