"""Build ns-3.38 and compare audited round outcomes from independent runs."""
import argparse
import json
from pathlib import Path
import tempfile
from macc_platoon.stage982 import cli
from macc_platoon.stage982.eval_inputs import prepare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ns3-dir', required=True, type=Path)
    parser.add_argument('--mobility', type=Path, default=Path(__file__).resolve().parents[1] / 'examples/sumo_1.27.0_20vehicles_mobility.csv')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='macc-repro-') as directory:
        root = Path(directory)
        build = cli.build(args.ns3_dir, root / 'build_logs')
        outcomes = []
        for name in ('first', 'second'):
            inputs, output = root / (name + '-inputs'), root / name
            prepare(args.mobility.resolve(), inputs, start_s=25.8, seed=1, n=20,
                    state_quorum=13, collection_ms=80, deadline_ms=420, layout='center')
            cli.run(args.ns3_dir, inputs, args.mobility.resolve(), output,
                    channel_model='baseline', path_loss_exponent=2.70,
                    mode='cost', radio_seed=1, rng_run=1, shadow_seed=1, build_info=build)
            audit = json.loads((output / 'native/stage982_strict_summary.json').read_text(encoding='utf-8'))
            outcomes.append(audit['round_details'])
        if len(outcomes[0]) != 4 or outcomes[0] != outcomes[1]:
            raise SystemExit('Reproducibility check failed: audited round outcomes differ')
        print('PASS: four audited round records match across two independent runs')


if __name__ == '__main__':
    main()
