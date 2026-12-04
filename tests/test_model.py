"""Unit and consistency tests for bitcoin-pq-migration-model v2.1."""

from dataclasses import asdict
from pathlib import Path

import pytest

from src.block_weight_model import (
    SCHEMES,
    evaluate_all_schemes,
)
from src.fee_market_model import evaluate_fee_market
from src.mempool_risk import evaluate_mempool_risk


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_eight_schemes_present():
    keys = [s.key for s in SCHEMES]
    assert len(keys) == 8
    expected = {
        "p2tr_schnorr",
        "pq_commit_stark_60kb",
        "shrincs_stateful",
        "falcon_512",
        "ml_dsa_44",
        "ml_dsa_65",
        "shrincs_stateless",
        "slh_dsa_128s",
    }
    assert set(keys) == expected


def test_migration_days_ordering_and_bounds():
    results = {r.key: asdict(r) for r in evaluate_all_schemes()}
    assert results["pq_commit_stark_60kb"]["days_100pct_30m"] == pytest.approx(11.7, abs=0.1)
    assert results["pq_commit_stark_60kb"]["days_25pct_30m"] == pytest.approx(46.7, abs=0.1)
    assert results["p2tr_schnorr"]["days_100pct_30m"] == pytest.approx(13.0, abs=0.1)
    assert results["shrincs_stateful"]["days_100pct_30m"] == pytest.approx(28.4, abs=0.1)
    assert results["falcon_512"]["days_100pct_30m"] == pytest.approx(91.4, abs=0.1)
    assert results["falcon_512"]["days_25pct_30m"] == pytest.approx(365.5, abs=0.1)
    assert results["ml_dsa_44"]["days_100pct_30m"] == pytest.approx(204.2, abs=0.1)
    assert results["ml_dsa_65"]["days_100pct_30m"] == pytest.approx(285.4, abs=0.1)
    assert results["shrincs_stateless"]["days_100pct_30m"] == pytest.approx(315.7, abs=0.1)
    assert results["slh_dsa_128s"]["days_100pct_30m"] == pytest.approx(425.2, abs=0.1)

    for row in results.values():
        assert row["days_25pct_30m"] == pytest.approx(row["days_100pct_30m"] * 4.0, rel=0.01)
        assert row["tx_per_block"] > 0
        assert row["tps"] > 0


def test_fee_market_model_monotonic():
    fees = {r.key: asdict(r) for r in evaluate_fee_market()}
    assert len(fees) == 8
    for row in fees.values():
        assert row["cost_btc_10_sat_vb"] < row["cost_btc_50_sat_vb"] < row["cost_btc_200_sat_vb"]
        assert row["cost_btc_50_sat_vb"] == pytest.approx(row["cost_btc_10_sat_vb"] * 5.0, rel=1e-3)
        assert row["cost_btc_200_sat_vb"] == pytest.approx(row["cost_btc_10_sat_vb"] * 20.0, rel=1e-3)

    assert fees["pq_commit_stark_60kb"]["cost_btc_50_sat_vb"] < fees["falcon_512"]["cost_btc_50_sat_vb"]
    assert fees["shrincs_stateful"]["cost_btc_50_sat_vb"] < fees["shrincs_stateless"]["cost_btc_50_sat_vb"]


def test_mempool_risk_google_breaches_mean_block():
    risk = [asdict(r) for r in evaluate_mempool_risk()]
    google = next(r for r in risk if "Google" in r["label"])
    assert google["t_shor_minutes"] == pytest.approx(9.0)
    assert google["breaches_mean_block"] is True
    assert 0.40 <= google["prob_exposed_before_confirm"] <= 0.41


def test_readme_numerical_consistency():
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    results = {r.key: asdict(r) for r in evaluate_all_schemes()}
    for key in [
        "pq_commit_stark_60kb",
        "shrincs_stateful",
        "falcon_512",
        "ml_dsa_44",
        "ml_dsa_65",
        "shrincs_stateless",
        "slh_dsa_128s",
    ]:
        days_100 = f"{results[key]['days_100pct_30m']:.1f}"
        assert days_100 in readme_text, f"Expected {days_100} days for {key} in README.md"
    assert "~11.7 days @ 100%" in readme_text


def test_charts_exist_and_non_empty():
    charts_dir = REPO_ROOT / "docs" / "charts"
    for filename in [
        "throughput_comparison.png",
        "migration_timeline.png",
        "mempool_risk.png",
    ]:
        path = charts_dir / filename
        assert path.exists(), f"Missing chart: {path}"
        assert path.stat().st_size > 10_000, f"Chart looks empty: {path}"
