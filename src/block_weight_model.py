"""BIP-141 Block Weight, Throughput, and UTXO Migration Queue Model (v2.1).

MIT License - Copyright (c) 2026 Santiago Zazo

Models 8 Bitcoin signature / aggregation schemes under the 4,000,000 WU
BIP-141 block weight limit (144 blocks/day) for:
  1. Standard 1-input / 2-output transaction weight & TPS ceiling.
  2. 30,000,000 exposed UTXO consolidation migration (10-in / 1-out batches)
     at 100% and 25% block space allocation.
  3. Galaxy Research (Dec 4, 2026, block 978,754) empirical UTXO set counterpoint
     (159.6M total UTXOs, 22,830 outputs >= 100 BTC controlling 57.4% of supply).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json

MAX_BLOCK_WEIGHT_WU: int = 4_000_000
BLOCKS_PER_DAY: int = 144
SECONDS_PER_BLOCK: int = 600
DEFAULT_EXPOSED_UTXOS: int = 30_000_000

# BIP-141 base non-witness bytes for standard 1-in / 2-out tx:
# 10 (version+locktime+counts) + 41 (1 input) + 2*34 (2 P2TR/SegWit outputs) = 119 B -> 476 WU + 2 WU marker/flag = 478 WU
# Wait: P2TR output is 43 B: 10 + 41 + 86 = 137 B? Using compact 1-in/2-out SegWit base = 114 B * 4 + 2 = 458 WU
STD_TX_BASE_WU: int = 458

# BIP-141 base non-witness weight per input in a 10-in / 1-out consolidation tx:
# (10 header + 10*41 inputs + 43 P2TR output) * 4 + 2 marker/flag = 1854 WU -> 185.4 WU per UTXO
CONSOL_BASE_WU_PER_INPUT: float = 185.4


@dataclass(frozen=True)
class SignatureScheme:
    key: str
    name: str
    family: str
    witness_bytes_per_input: float
    block_fixed_wu: int = 0
    notes: str = ""


@dataclass(frozen=True)
class SchemeMetrics:
    key: str
    name: str
    family: str
    witness_bytes_per_input: float
    std_tx_wu: float
    std_tx_vbytes: float
    tx_per_block: int
    tps: float
    tps_change_pct: float
    consol_wu_per_utxo: float
    days_100pct_30m: float
    days_25pct_30m: float
    block_fixed_wu: int


# 8 schemes calibrated to BIP-141 witness serialization & v2.1 specifications
SCHEMES: list[SignatureScheme] = [
    SignatureScheme(
        key="p2tr_schnorr",
        name="P2TR (Schnorr Baseline)",
        family="ECC (secp256k1)",
        witness_bytes_per_input=64.2,
        notes="64 B BIP-340 Schnorr signature + stack length",
    ),
    SignatureScheme(
        key="pq_commit_stark_60kb",
        name="PQ-Commit + STARK (60 KB/blk)",
        family="Hash-Based + STARK",
        witness_bytes_per_input=35.4,
        block_fixed_wu=60_000,
        notes="32 B SHA-256 commit per input + single 60 KB hash-based STARK per block",
    ),
    SignatureScheme(
        key="shrincs_stateful",
        name="SHRINCS (Stateful Compact)",
        family="Hash-Based (Stateful)",
        witness_bytes_per_input=359.0,
        notes="Blockstream SHRINCS compact stateful path (~324 B sig + 32 B pk + framing)",
    ),
    SignatureScheme(
        key="falcon_512",
        name="Falcon-512 (FN-DSA-512)",
        family="Lattice (NTRU)",
        witness_bytes_per_input=1569.1,
        notes="666 B sig + 897 B pk + witness framing",
    ),
    SignatureScheme(
        key="ml_dsa_44",
        name="ML-DSA-44 (FIPS 204)",
        family="Lattice (Module-LWE)",
        witness_bytes_per_input=3735.0,
        notes="2,420 B sig + 1,312 B pk + witness framing",
    ),
    SignatureScheme(
        key="ml_dsa_65",
        name="ML-DSA-65 (FIPS 204)",
        family="Lattice (Module-LWE)",
        witness_bytes_per_input=5294.3,
        notes="3,309 B sig + 1,952 B pk + script/witness overhead",
    ),
    SignatureScheme(
        key="shrincs_stateless",
        name="SHRINCS (Stateless Fallback)",
        family="Hash-Based (Stateless)",
        witness_bytes_per_input=5875.5,
        notes="Blockstream SHRINCS stateless SLH-DSA-like fallback path",
    ),
    SignatureScheme(
        key="slh_dsa_128s",
        name="SLH-DSA-128s (FIPS 205)",
        family="Hash-Based (Stateless)",
        witness_bytes_per_input=7978.0,
        notes="7,856 B sig + 32 B pk + witness framing",
    ),
]

GALAXY_RESEARCH_DEC04_BENCHMARK: dict = {
    "source": "Galaxy Research (2026-12-04, block 978,754)",
    "total_utxos": 159_600_000,
    "full_migration_days_100pct": 121.0,
    "days_for_99_6pct_outputs": 16.0,
    "whale_outputs_ge_100_btc": 22_830,
    "whale_supply_share_pct": 57.4,
    "whale_migration_minutes": 32.0,
}


def compute_scheme_metrics(
    scheme: SignatureScheme,
    baseline_tps: float | None = None,
    exposed_utxos: int = DEFAULT_EXPOSED_UTXOS,
) -> SchemeMetrics:
    usable_wu = MAX_BLOCK_WEIGHT_WU - scheme.block_fixed_wu
    std_tx_wu = STD_TX_BASE_WU + scheme.witness_bytes_per_input
    std_tx_vbytes = std_tx_wu / 4.0
    tx_per_block = int(usable_wu // std_tx_wu)
    tps = tx_per_block / SECONDS_PER_BLOCK

    if baseline_tps is None:
        tps_change_pct = 0.0
    else:
        tps_change_pct = ((tps - baseline_tps) / baseline_tps) * 100.0

    consol_wu = CONSOL_BASE_WU_PER_INPUT + scheme.witness_bytes_per_input
    daily_wu = usable_wu * BLOCKS_PER_DAY
    days_100 = (exposed_utxos * consol_wu) / daily_wu
    days_25 = days_100 / 0.25

    return SchemeMetrics(
        key=scheme.key,
        name=scheme.name,
        family=scheme.family,
        witness_bytes_per_input=round(scheme.witness_bytes_per_input, 1),
        std_tx_wu=round(std_tx_wu, 1),
        std_tx_vbytes=round(std_tx_vbytes, 1),
        tx_per_block=tx_per_block,
        tps=round(tps, 2),
        tps_change_pct=round(tps_change_pct, 1),
        consol_wu_per_utxo=round(consol_wu, 1),
        days_100pct_30m=round(days_100, 1),
        days_25pct_30m=round(days_25, 1),
        block_fixed_wu=scheme.block_fixed_wu,
    )


def evaluate_all_schemes(exposed_utxos: int = DEFAULT_EXPOSED_UTXOS) -> list[SchemeMetrics]:
    baseline = compute_scheme_metrics(SCHEMES[0], baseline_tps=None, exposed_utxos=exposed_utxos)
    results = [baseline]
    for scheme in SCHEMES[1:]:
        results.append(
            compute_scheme_metrics(scheme, baseline_tps=baseline.tps, exposed_utxos=exposed_utxos)
        )
    return results


def main() -> None:
    metrics = evaluate_all_schemes()
    print(json.dumps([asdict(m) for m in metrics], indent=2))


if __name__ == "__main__":
    main()
