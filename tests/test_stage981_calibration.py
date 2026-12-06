"""Stage 9.8.1 unit tests: the pre-registered rule and the statistics.

The calibration rule is a scientific commitment, so it is tested against
synthetic measurements rather than against whatever the real scan happens to
produce. If someone later relaxes the rule to make a work point appear, these
tests fail.
"""
from __future__ import annotations
import pytest
from macc_platoon.stage981.calibrate import classify
from macc_platoon.stage981.predict import auc, permutation
from macc_platoon.stage981.report import _predictability_reading


def rows(level: float, timely: int, states: float = 20.0) -> dict:
    return dict(level=level, timely_rounds=timely, states_min=int(states),
                states_mean=states, per_mean=0.01, sinr_p10_db=10.0)


def test_w0_takes_the_highest_level_that_still_certifies_every_round():
    verdict = classify([rows(2.0, 4), rows(2.5, 4), rows(2.8, 2), rows(3.1, 0)])
    assert verdict["frozen"]["W0"] == 2.5
    assert verdict["frozen"]["W1"] == 2.8
    assert verdict["frozen"]["W2"] == 3.1


def test_w1_takes_the_level_closest_to_half_when_several_are_interior():
    verdict = classify([rows(2.0, 4), rows(2.4, 3), rows(2.6, 2), rows(3.0, 1)])
    assert verdict["frozen"]["W0"] == 2.0
    assert verdict["frozen"]["W1"] == 2.6
    assert verdict["frozen"]["W2"] is None


def test_w2_requires_a_level_that_certifies_nothing():
    verdict = classify([rows(2.0, 4), rows(2.5, 3), rows(2.8, 1)])
    assert verdict["frozen"]["W2"] is None
    assert verdict["frozen"]["W1"] == 2.5


def test_an_all_or_nothing_grid_reports_a_missing_work_point():
    verdict = classify([rows(2.0, 4), rows(2.5, 4)])
    assert verdict["frozen"]["W1"] is None
    assert verdict["frozen"]["W2"] is None


def test_auc_is_one_for_perfect_separation_and_half_for_ties():
    assert auc([0.9, 0.8, 0.2, 0.1], [1, 1, 0, 0]) == 1.0
    assert auc([0.5, 0.5, 0.5, 0.5], [1, 0, 1, 0]) == 0.5
    assert auc([0.9, 0.8], [1, 1]) is None


def test_permutation_keeps_a_strong_signal_and_destroys_a_null():
    strong = permutation([0.9, 0.8, 0.7, 0.1, 0.2, 0.05], [1, 1, 1, 0, 0, 0],
                         ["W1"] * 6, draws=200)
    assert strong is not None and strong < 0.15
    null = permutation([0.1, 0.9, 0.1, 0.9], [1, 0, 1, 0], ["W1"] * 4, draws=200)
    assert null is not None and null > 0.05


def test_permutation_returns_none_without_both_labels():
    assert permutation([0.1, 0.2], [1, 1], ["W1", "W1"], draws=10) is None


def predictability(**per) -> dict:
    """Synthetic AUC table shaped like the one predict.analyse() writes."""
    return dict(pairs=sum(item["pairs"] for item in per.values()),
                auc_probe=0.61, auc_distance=0.55, auc_coverage_radius=0.50,
                per_work_point=per)


def point(positives: int, probe: float, distance: float, radius: float,
          low: float = 0.59) -> dict:
    return dict(pairs=60, positives=positives, auc_probe=probe, auc_distance=distance,
                auc_coverage_radius=radius, auc_probe_ci=[low, 0.94])


def test_a_lone_work_point_where_distance_wins_is_called_out_as_thin():
    """W0 really does show AUC(distance)=0.92 > AUC(probe)=0.78, on 2 negatives.

    The report must not turn that into "distance is the better predictor": two
    negatives cannot separate two AUCs, and the probe interval covers the
    distance value.
    """
    text = _predictability_reading(predictability(
        W0=point(58, 0.7759, 0.9224, 0.4138, low=0.5932),
        W1=point(11, 0.7764, 0.6772, 0.5213, low=0.6630)))
    assert "W0" in text and "2 个负例" in text and "不足以支持" in text
    assert "单侧饱和" in text


def test_the_saturation_explanation_needs_a_radius_feature_near_one_half():
    text = _predictability_reading(predictability(
        W1=point(11, 0.7764, 0.5000, 0.8000)))
    assert "单侧饱和" not in text
    assert "区分度随工作点变化" in text


def test_an_unidentifiable_work_point_never_produces_a_ranking_claim():
    text = _predictability_reading(predictability(
        W2=dict(pairs=60, positives=0, auc_probe=None, auc_distance=None,
                auc_coverage_radius=None, auc_probe_ci=[None, None])))
    assert "不可辨识" in text
    assert "单侧饱和" not in text
