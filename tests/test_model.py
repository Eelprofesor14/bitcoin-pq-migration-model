"""Unit and integration tests for src.block_weight_model."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

# Ensure repository root is importable when pytest runs directly
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.block_weight_model import (  # noqa: E402
    DEFAULT_BLOCK_OVERHEAD_WU,
    MAX_BLOCK_WEIGHT,
    SCHEMES,
    calculate_tx_bytes,
    calculate_tx_metrics,
    compact_size_bytes,
    main,
    simulate_mixed_block,
    simulate_utxo_migration,
)


def test_compact_size_bytes_boundaries() -> None:
    assert compact_size_bytes(0) == 1
    assert compact_size_bytes(252) == 1
    assert compact_size_bytes(253) == 3
    assert compact_size_bytes(65_535) == 3
    assert compact_size_bytes(65_536) == 5
    assert compact_size_bytes(0xFFFFFFFF) == 5
    assert compact_size_bytes(0x1_0000_0000) == 9

    with pytest.raises(ValueError):
        compact_size_bytes(-1)


def test_bip141_p2wpkh_exact_reference_weight() -> None:
    # 1-in, 2-out P2WPKH: base = 113 B (452 WU), witness = 110 B (110 WU) -> 562 WU (140.5 vB)
    base_b, wit_b = calculate_tx_bytes(SCHEMES["ecdsa_p2wpkh"], inputs=1, outputs=2)
    assert base_b == 113
    assert wit_b == 110

    metrics = calculate_tx_metrics(SCHEMES["ecdsa_p2wpkh"], inputs=1, outputs=2)
    assert metrics.weight_units == 562
    assert metrics.vbytes == pytest.approx(140.5)
    assert metrics.total_bytes == 223


def test_bip341_p2tr_exact_reference_weight() -> None:
    # 1-in, 2-out P2TR key-path: base = 137 B (548 WU), witness = 68 B (68 WU) -> 616 WU (154.0 vB)
    base_b, wit_b = calculate_tx_bytes(SCHEMES["schnorr_p2tr"], inputs=1, outputs=2)
    assert base_b == 137
    assert wit_b == 68

    metrics = calculate_tx_metrics(SCHEMES["schnorr_p2tr"], inputs=1, outputs=2)
    assert metrics.weight_units == 616
    assert metrics.vbytes == pytest.approx(154.0)
    assert metrics.throughput_ratio_vs_baseline == pytest.approx(1.0)
    assert metrics.fee_multiplier_vs_baseline == pytest.approx(1.0)


def test_monotonic_weight_and_tps_across_pq_schemes() -> None:
    ordered_keys = [
        "schnorr_p2tr",
        "fn_dsa_512",
        "ml_dsa_44",
        "ml_dsa_65",
        "slh_dsa_128s",
    ]
    metrics_list = [calculate_tx_metrics(SCHEMES[k]) for k in ordered_keys]

    for earlier, later in zip(metrics_list, metrics_list[1:]):
        assert earlier.weight_units < later.weight_units
        assert earlier.max_tx_per_block > later.max_tx_per_block
        assert earlier.effective_tps > later.effective_tps
        assert earlier.fee_multiplier_vs_baseline < later.fee_multiplier_vs_baseline


def test_raw_block_size_stays_under_bip141_ceiling() -> None:
    for key in ("fn_dsa_512", "ml_dsa_44", "ml_dsa_65", "slh_dsa_128s"):
        m = calculate_tx_metrics(SCHEMES[key])
        assert m.raw_block_size_mb <= 4.0
        if key != "fn_dsa_512":
            assert m.raw_block_size_mb > 3.0


def test_protocol_scaling_levers() -> None:
    base_mldsa = calculate_tx_metrics(SCHEMES["ml_dsa_44"])
    doubled_block = calculate_tx_metrics(
        SCHEMES["ml_dsa_44"], block_weight_limit=2 * MAX_BLOCK_WEIGHT
    )
    discounted_witness = calculate_tx_metrics(
        SCHEMES["ml_dsa_44"], witness_wu_per_byte=0.5
    )

    assert doubled_block.weight_units == base_mldsa.weight_units
    assert doubled_block.max_tx_per_block >= 2 * base_mldsa.max_tx_per_block
    assert doubled_block.effective_tps > 1.9 * base_mldsa.effective_tps

    assert discounted_witness.weight_units < base_mldsa.weight_units
    assert discounted_witness.effective_tps > base_mldsa.effective_tps
    assert discounted_witness.raw_block_size_mb > base_mldsa.raw_block_size_mb


def test_mixed_adoption_curve_bounds_and_midpoint() -> None:
    classical = calculate_tx_metrics(SCHEMES["schnorr_p2tr"])
    pq = calculate_tx_metrics(SCHEMES["ml_dsa_44"])

    mix_0 = simulate_mixed_block(SCHEMES["ml_dsa_44"], pq_adoption_ratio=0.0)
    mix_50 = simulate_mixed_block(SCHEMES["ml_dsa_44"], pq_adoption_ratio=0.5)
    mix_100 = simulate_mixed_block(SCHEMES["ml_dsa_44"], pq_adoption_ratio=1.0)

    assert mix_0.max_tx_per_block == classical.max_tx_per_block
    assert mix_100.max_tx_per_block == pq.max_tx_per_block
    assert pq.max_tx_per_block < mix_50.max_tx_per_block < classical.max_tx_per_block
    assert pq.effective_tps < mix_50.effective_tps < classical.effective_tps
    assert mix_50.pq_fee_multiplier == pytest.approx(
        pq.weight_units / classical.weight_units
    )


def test_utxo_migration_math_and_consolidation() -> None:
    single = simulate_utxo_migration(
        vulnerable_utxos=10_000_000,
        source_scheme=SCHEMES["ecdsa_p2wpkh"],
        target_scheme=SCHEMES["ml_dsa_44"],
        inputs_per_tx=1,
        outputs_per_tx=1,
        block_space_share=0.5,
    )
    consolidated = simulate_utxo_migration(
        vulnerable_utxos=10_000_000,
        source_scheme=SCHEMES["ecdsa_p2wpkh"],
        target_scheme=SCHEMES["ml_dsa_44"],
        inputs_per_tx=10,
        outputs_per_tx=1,
        block_space_share=0.5,
    )
    full_block = simulate_utxo_migration(
        vulnerable_utxos=10_000_000,
        source_scheme=SCHEMES["ecdsa_p2wpkh"],
        target_scheme=SCHEMES["ml_dsa_44"],
        inputs_per_tx=1,
        outputs_per_tx=1,
        block_space_share=1.0,
    )

    assert single.utxos_per_block == single.migration_txs_per_block
    assert consolidated.utxos_per_block == consolidated.migration_txs_per_block * 10
    assert consolidated.days_required < single.days_required
    assert full_block.total_blocks <= single.total_blocks // 2 + 1
    assert single.years_required == pytest.approx(single.days_required / 365.25)


def test_input_validation_errors() -> None:
    with pytest.raises(ValueError):
        calculate_tx_bytes(SCHEMES["schnorr_p2tr"], inputs=0, outputs=2)
    with pytest.raises(ValueError):
        calculate_tx_bytes(SCHEMES["schnorr_p2tr"], inputs=1, outputs=0)
    with pytest.raises(ValueError):
        calculate_tx_metrics(
            SCHEMES["schnorr_p2tr"],
            block_overhead_wu=MAX_BLOCK_WEIGHT,
        )
    with pytest.raises(ValueError):
        calculate_tx_metrics(
            SCHEMES["schnorr_p2tr"],
            witness_wu_per_byte=0.0,
        )
    with pytest.raises(ValueError):
        simulate_mixed_block(SCHEMES["ml_dsa_44"], pq_adoption_ratio=1.2)
    with pytest.raises(ValueError):
        simulate_utxo_migration(vulnerable_utxos=1000, block_space_share=0.0)
    with pytest.raises(ValueError):
        simulate_utxo_migration(
            vulnerable_utxos=1000,
            inputs_per_tx=200,
            block_space_share=0.01,
            block_overhead_wu=DEFAULT_BLOCK_OVERHEAD_WU,
        )


def test_cli_text_and_json_modes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    text_out = capsys.readouterr().out
    assert "ML-DSA-44" in text_out
    assert "Schnorr (P2TR)" in text_out

    assert main(["--json", "--pq-scheme", "fn_dsa_512", "--utxos", "1000000"]) == 0
    json_out = capsys.readouterr().out
    payload = json.loads(json_out)
    assert payload["parameters"]["pq_scheme_key"] == "fn_dsa_512"
    assert payload["parameters"]["vulnerable_utxos"] == 1_000_000
    assert len(payload["scheme_metrics"]) == len(SCHEMES)
    assert len(payload["mixed_adoption"]) == 6
    assert len(payload["migration_scenarios"]) == 4
