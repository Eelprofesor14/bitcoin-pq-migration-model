"""Bitcoin Post-Quantum Migration Fee Market Cost Model (v2.1).

MIT License - Copyright (c) 2026 Santiago Zazo

Computes total on-chain migration fee expenditure in BTC for migrating
exposed UTXOs across all 8 signature/aggregation schemes at 10, 50, and
200 sat/vB fee regimes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json

from src.block_weight_model import (
    DEFAULT_EXPOSED_UTXOS,
    SCHEMES,
    SignatureScheme,
    compute_scheme_metrics,
)

SATOSHIS_PER_BTC: int = 100_000_000
DEFAULT_FEE_RATES_SAT_VB: tuple[int, ...] = (10, 50, 200)


@dataclass(frozen=True)
class FeeCostRow:
    key: str
    name: str
    total_vbytes_30m: float
    cost_btc_10_sat_vb: float
    cost_btc_50_sat_vb: float
    cost_btc_200_sat_vb: float


def compute_migration_fee_btc(
    scheme: SignatureScheme,
    sat_per_vb: float,
    exposed_utxos: int = DEFAULT_EXPOSED_UTXOS,
) -> float:
    """Compute total migration fee in BTC, including amortized per-block proof vBytes."""
    metrics = compute_scheme_metrics(scheme, exposed_utxos=exposed_utxos)
    # Effective vbytes per UTXO including any fixed per-block STARK overhead amortized over blocks needed
    total_tx_wu = exposed_utxos * metrics.consol_wu_per_utxo
    blocks_needed = total_tx_wu / (4_000_000 - scheme.block_fixed_wu)
    total_wu = total_tx_wu + (blocks_needed * scheme.block_fixed_wu)
    total_vb = total_wu / 4.0
    total_sats = total_vb * sat_per_vb
    return round(total_sats / SATOSHIS_PER_BTC, 2)


def evaluate_fee_market(exposed_utxos: int = DEFAULT_EXPOSED_UTXOS) -> list[FeeCostRow]:
    rows: list[FeeCostRow] = []
    for scheme in SCHEMES:
        metrics = compute_scheme_metrics(scheme, exposed_utxos=exposed_utxos)
        total_tx_wu = exposed_utxos * metrics.consol_wu_per_utxo
        blocks_needed = total_tx_wu / (4_000_000 - scheme.block_fixed_wu)
        total_vb = (total_tx_wu + blocks_needed * scheme.block_fixed_wu) / 4.0
        rows.append(
            FeeCostRow(
                key=scheme.key,
                name=scheme.name,
                total_vbytes_30m=round(total_vb, 0),
                cost_btc_10_sat_vb=compute_migration_fee_btc(scheme, 10, exposed_utxos),
                cost_btc_50_sat_vb=compute_migration_fee_btc(scheme, 50, exposed_utxos),
                cost_btc_200_sat_vb=compute_migration_fee_btc(scheme, 200, exposed_utxos),
            )
        )
    return rows


def main() -> None:
    print(json.dumps([asdict(r) for r in evaluate_fee_market()], indent=2))


if __name__ == "__main__":
    main()
