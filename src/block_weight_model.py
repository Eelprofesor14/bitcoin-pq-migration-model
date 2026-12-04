"""Bitcoin post-quantum block weight, throughput, and UTXO migration simulator.

Models BIP 141 transaction weight units (WU), raw serialized block sizes,
effective transactions per second (TPS), mixed-adoption fee pressure, and
Phase-1 UTXO migration timelines across classical (ECDSA/Schnorr) and NIST
post-quantum signature schemes (FN-DSA, ML-DSA, SLH-DSA).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import math
from typing import Sequence

MAX_BLOCK_WEIGHT = 4_000_000
WITNESS_SCALE_FACTOR = 4
TARGET_BLOCK_INTERVAL_SECONDS = 600
BLOCKS_PER_DAY = 144
DEFAULT_BLOCK_OVERHEAD_WU = 1_200  # 80 B header * 4 (320 WU) + ~220 vB coinbase tx
HEADER_AND_COINBASE_RAW_BYTES = 300  # 80 B header + ~220 B coinbase serialization


@dataclass(frozen=True)
class SignatureScheme:
    """Cryptographic signature and script sizing parameters for a Bitcoin spending path."""

    key: str
    name: str
    standard: str
    security_level: str
    sig_bytes: int
    witness_pubkey_bytes: int
    output_script_bytes: int
    notes: str = ""


@dataclass(frozen=True)
class TransactionMetrics:
    """Serialized size, BIP 141 weight, and block-level throughput for a scheme."""

    scheme_key: str
    scheme_name: str
    inputs: int
    outputs: int
    base_bytes: int
    witness_bytes: int
    total_bytes: int
    weight_units: int
    vbytes: float
    max_tx_per_block: int
    effective_tps: float
    raw_block_size_mb: float
    throughput_ratio_vs_baseline: float
    fee_multiplier_vs_baseline: float


@dataclass(frozen=True)
class MixedBlockMetrics:
    """Average block metrics under partial post-quantum adoption."""

    pq_scheme_key: str
    classical_scheme_key: str
    pq_adoption_ratio: float
    avg_weight_units: float
    avg_total_bytes: float
    max_tx_per_block: int
    effective_tps: float
    raw_block_size_mb: float
    pq_fee_multiplier: float


@dataclass(frozen=True)
class MigrationResult:
    """Timeline metrics for sweeping vulnerable classical UTXOs into PQ outputs."""

    source_scheme_key: str
    target_scheme_key: str
    vulnerable_utxos: int
    inputs_per_tx: int
    outputs_per_tx: int
    block_space_share: float
    migration_tx_weight_wu: int
    migration_tx_vbytes: float
    migration_txs_per_block: int
    utxos_per_block: int
    total_blocks: int
    days_required: float
    years_required: float


SCHEMES: dict[str, SignatureScheme] = {
    "ecdsa_p2wpkh": SignatureScheme(
        key="ecdsa_p2wpkh",
        name="ECDSA (P2WPKH)",
        standard="BIP 141 / secp256k1",
        security_level="128-bit classical (broken by CRQC)",
        sig_bytes=72,
        witness_pubkey_bytes=33,
        output_script_bytes=22,
        notes="Native SegWit v0 pay-to-witness-public-key-hash.",
    ),
    "schnorr_p2tr": SignatureScheme(
        key="schnorr_p2tr",
        name="Schnorr (P2TR)",
        standard="BIP 340 / BIP 341",
        security_level="128-bit classical (broken by CRQC)",
        sig_bytes=64,
        witness_pubkey_bytes=0,
        output_script_bytes=34,
        notes="Taproot key-path spend; 32-byte x-only pubkey sits in scriptPubKey.",
    ),
    "fn_dsa_512": SignatureScheme(
        key="fn_dsa_512",
        name="FN-DSA-512 (Falcon-512)",
        standard="NIST draft FIPS 206",
        security_level="NIST Level 1 (128-bit PQ)",
        sig_bytes=666,
        witness_pubkey_bytes=897,
        output_script_bytes=34,
        notes="Compact lattice signatures; requires complex floating-point signing.",
    ),
    "ml_dsa_44": SignatureScheme(
        key="ml_dsa_44",
        name="ML-DSA-44 (Dilithium2)",
        standard="NIST FIPS 204",
        security_level="NIST Level 2 (128-bit PQ)",
        sig_bytes=2420,
        witness_pubkey_bytes=1312,
        output_script_bytes=34,
        notes="Primary module-lattice NIST standard with straightforward integer arithmetic.",
    ),
    "ml_dsa_65": SignatureScheme(
        key="ml_dsa_65",
        name="ML-DSA-65 (Dilithium3)",
        standard="NIST FIPS 204",
        security_level="NIST Level 3 (192-bit PQ)",
        sig_bytes=3309,
        witness_pubkey_bytes=1952,
        output_script_bytes=34,
        notes="Higher-margin module-lattice parameter set.",
    ),
    "slh_dsa_128s": SignatureScheme(
        key="slh_dsa_128s",
        name="SLH-DSA-SHA2-128s (SPHINCS+)",
        standard="NIST FIPS 205",
        security_level="NIST Level 1 (128-bit PQ)",
        sig_bytes=7856,
        witness_pubkey_bytes=32,
        output_script_bytes=34,
        notes="Conservative stateless hash-based signatures; minimal cryptographic assumptions.",
    ),
}


def compact_size_bytes(n: int) -> int:
    """Return the byte length of a Bitcoin CompactSize unsigned integer."""
    if n < 0:
        raise ValueError(f"CompactSize integer must be non-negative, got {n}")
    if n < 253:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def _witness_bytes_for_inputs(
    sig_bytes: int,
    witness_pubkey_bytes: int,
    inputs: int,
) -> int:
    """Calculate total SegWit witness bytes (including 2-byte marker+flag) for N inputs."""
    if sig_bytes <= 0:
        raise ValueError(f"sig_bytes must be positive, got {sig_bytes}")
    if witness_pubkey_bytes < 0:
        raise ValueError(
            f"witness_pubkey_bytes must be non-negative, got {witness_pubkey_bytes}"
        )
    if inputs <= 0:
        raise ValueError(f"inputs must be positive, got {inputs}")

    if witness_pubkey_bytes > 0:
        per_input_witness = (
            1
            + compact_size_bytes(sig_bytes)
            + sig_bytes
            + compact_size_bytes(witness_pubkey_bytes)
            + witness_pubkey_bytes
        )
    else:
        per_input_witness = 1 + compact_size_bytes(sig_bytes) + sig_bytes

    # 2 bytes for SegWit marker (0x00) and flag (0x01)
    return 2 + inputs * per_input_witness


def _validate_block_params(
    block_weight_limit: int,
    witness_wu_per_byte: float,
    block_overhead_wu: int,
) -> int:
    """Validate block-level policy parameters and return usable weight units."""
    if block_weight_limit <= 0:
        raise ValueError(f"block_weight_limit must be positive, got {block_weight_limit}")
    if witness_wu_per_byte <= 0:
        raise ValueError(
            f"witness_wu_per_byte must be positive, got {witness_wu_per_byte}"
        )
    if block_overhead_wu < 0 or block_overhead_wu >= block_weight_limit:
        raise ValueError(
            "block_overhead_wu must be >= 0 and < block_weight_limit, "
            f"got {block_overhead_wu} vs {block_weight_limit}"
        )
    return block_weight_limit - block_overhead_wu


def calculate_tx_bytes(
    scheme: SignatureScheme,
    inputs: int = 1,
    outputs: int = 2,
) -> tuple[int, int]:
    """Calculate (base_bytes, witness_bytes) for a transaction under the given scheme."""
    if inputs <= 0:
        raise ValueError(f"inputs must be positive, got {inputs}")
    if outputs <= 0:
        raise ValueError(f"outputs must be positive, got {outputs}")

    # 4B nVersion + CompactSize(inputs) + CompactSize(outputs) + 4B nLockTime = 10B when < 253
    tx_header_and_locktime = 8 + compact_size_bytes(inputs) + compact_size_bytes(outputs)
    # Each input (non-witness): 32B txid + 4B vout + 1B empty scriptSig + 4B sequence = 41B
    # Each output: 8B nValue + CompactSize(scriptPubKey) + scriptPubKey bytes
    output_len_prefix = compact_size_bytes(scheme.output_script_bytes)
    base_bytes = (
        tx_header_and_locktime
        + inputs * 41
        + outputs * (8 + output_len_prefix + scheme.output_script_bytes)
    )
    witness_bytes = _witness_bytes_for_inputs(
        sig_bytes=scheme.sig_bytes,
        witness_pubkey_bytes=scheme.witness_pubkey_bytes,
        inputs=inputs,
    )
    return base_bytes, witness_bytes


def calculate_tx_metrics(
    scheme: SignatureScheme,
    inputs: int = 1,
    outputs: int = 2,
    block_weight_limit: int = MAX_BLOCK_WEIGHT,
    witness_wu_per_byte: float = 1.0,
    block_overhead_wu: int = DEFAULT_BLOCK_OVERHEAD_WU,
    baseline_scheme: SignatureScheme | None = None,
) -> TransactionMetrics:
    """Compute BIP 141 weight, vbytes, block capacity, TPS, and baseline fee ratio."""
    usable_wu = _validate_block_params(
        block_weight_limit=block_weight_limit,
        witness_wu_per_byte=witness_wu_per_byte,
        block_overhead_wu=block_overhead_wu,
    )

    base_bytes, witness_bytes = calculate_tx_bytes(
        scheme=scheme,
        inputs=inputs,
        outputs=outputs,
    )
    total_bytes = base_bytes + witness_bytes
    weight_units = base_bytes * WITNESS_SCALE_FACTOR + math.ceil(
        witness_bytes * witness_wu_per_byte
    )
    vbytes = weight_units / WITNESS_SCALE_FACTOR
    max_tx_per_block = usable_wu // weight_units
    effective_tps = max_tx_per_block / TARGET_BLOCK_INTERVAL_SECONDS
    raw_block_size_mb = (
        HEADER_AND_COINBASE_RAW_BYTES + max_tx_per_block * total_bytes
    ) / 1_000_000

    baseline = baseline_scheme or SCHEMES["schnorr_p2tr"]
    if baseline.key == scheme.key:
        throughput_ratio = 1.0
        fee_multiplier = 1.0
    else:
        base_b, base_w = calculate_tx_bytes(
            scheme=baseline,
            inputs=inputs,
            outputs=outputs,
        )
        baseline_wu = base_b * WITNESS_SCALE_FACTOR + math.ceil(
            base_w * witness_wu_per_byte
        )
        baseline_max_tx = usable_wu // baseline_wu
        throughput_ratio = (
            max_tx_per_block / baseline_max_tx if baseline_max_tx > 0 else 0.0
        )
        fee_multiplier = weight_units / baseline_wu

    return TransactionMetrics(
        scheme_key=scheme.key,
        scheme_name=scheme.name,
        inputs=inputs,
        outputs=outputs,
        base_bytes=base_bytes,
        witness_bytes=witness_bytes,
        total_bytes=total_bytes,
        weight_units=weight_units,
        vbytes=vbytes,
        max_tx_per_block=max_tx_per_block,
        effective_tps=effective_tps,
        raw_block_size_mb=raw_block_size_mb,
        throughput_ratio_vs_baseline=throughput_ratio,
        fee_multiplier_vs_baseline=fee_multiplier,
    )


def simulate_mixed_block(
    pq_scheme: SignatureScheme,
    pq_adoption_ratio: float,
    classical_scheme: SignatureScheme | None = None,
    inputs: int = 1,
    outputs: int = 2,
    block_weight_limit: int = MAX_BLOCK_WEIGHT,
    witness_wu_per_byte: float = 1.0,
    block_overhead_wu: int = DEFAULT_BLOCK_OVERHEAD_WU,
) -> MixedBlockMetrics:
    """Simulate a block containing a mix of classical and PQ transactions."""
    if not 0.0 <= pq_adoption_ratio <= 1.0:
        raise ValueError(
            f"pq_adoption_ratio must be in [0.0, 1.0], got {pq_adoption_ratio}"
        )

    usable_wu = _validate_block_params(
        block_weight_limit=block_weight_limit,
        witness_wu_per_byte=witness_wu_per_byte,
        block_overhead_wu=block_overhead_wu,
    )
    classical = classical_scheme or SCHEMES["schnorr_p2tr"]

    classical_metrics = calculate_tx_metrics(
        scheme=classical,
        inputs=inputs,
        outputs=outputs,
        block_weight_limit=block_weight_limit,
        witness_wu_per_byte=witness_wu_per_byte,
        block_overhead_wu=block_overhead_wu,
        baseline_scheme=classical,
    )
    pq_metrics = calculate_tx_metrics(
        scheme=pq_scheme,
        inputs=inputs,
        outputs=outputs,
        block_weight_limit=block_weight_limit,
        witness_wu_per_byte=witness_wu_per_byte,
        block_overhead_wu=block_overhead_wu,
        baseline_scheme=classical,
    )

    classical_share = 1.0 - pq_adoption_ratio
    avg_wu = (
        classical_share * classical_metrics.weight_units
        + pq_adoption_ratio * pq_metrics.weight_units
    )
    avg_bytes = (
        classical_share * classical_metrics.total_bytes
        + pq_adoption_ratio * pq_metrics.total_bytes
    )

    max_tx_per_block = int(usable_wu // avg_wu)
    effective_tps = max_tx_per_block / TARGET_BLOCK_INTERVAL_SECONDS
    raw_block_size_mb = (
        HEADER_AND_COINBASE_RAW_BYTES + max_tx_per_block * avg_bytes
    ) / 1_000_000

    return MixedBlockMetrics(
        pq_scheme_key=pq_scheme.key,
        classical_scheme_key=classical.key,
        pq_adoption_ratio=pq_adoption_ratio,
        avg_weight_units=avg_wu,
        avg_total_bytes=avg_bytes,
        max_tx_per_block=max_tx_per_block,
        effective_tps=effective_tps,
        raw_block_size_mb=raw_block_size_mb,
        pq_fee_multiplier=pq_metrics.weight_units / classical_metrics.weight_units,
    )


def simulate_utxo_migration(
    vulnerable_utxos: int,
    source_scheme: SignatureScheme | None = None,
    target_scheme: SignatureScheme | None = None,
    inputs_per_tx: int = 1,
    outputs_per_tx: int = 1,
    block_space_share: float = 0.5,
    block_weight_limit: int = MAX_BLOCK_WEIGHT,
    witness_wu_per_byte: float = 1.0,
    block_overhead_wu: int = DEFAULT_BLOCK_OVERHEAD_WU,
) -> MigrationResult:
    """Estimate blocks, days, and years to sweep classical UTXOs into PQ outputs."""
    if vulnerable_utxos <= 0:
        raise ValueError(
            f"vulnerable_utxos must be positive, got {vulnerable_utxos}"
        )
    if inputs_per_tx <= 0:
        raise ValueError(f"inputs_per_tx must be positive, got {inputs_per_tx}")
    if outputs_per_tx <= 0:
        raise ValueError(f"outputs_per_tx must be positive, got {outputs_per_tx}")
    if not 0.0 < block_space_share <= 1.0:
        raise ValueError(
            f"block_space_share must be in (0.0, 1.0], got {block_space_share}"
        )

    usable_wu = _validate_block_params(
        block_weight_limit=block_weight_limit,
        witness_wu_per_byte=witness_wu_per_byte,
        block_overhead_wu=block_overhead_wu,
    )

    source = source_scheme or SCHEMES["ecdsa_p2wpkh"]
    target = target_scheme or SCHEMES["ml_dsa_44"]

    # Phase 1 migration spends classical UTXOs (source witness) into PQ scriptPubKeys (target output).
    tx_header_and_locktime = (
        8 + compact_size_bytes(inputs_per_tx) + compact_size_bytes(outputs_per_tx)
    )
    output_len_prefix = compact_size_bytes(target.output_script_bytes)
    base_bytes = (
        tx_header_and_locktime
        + inputs_per_tx * 41
        + outputs_per_tx * (8 + output_len_prefix + target.output_script_bytes)
    )
    witness_bytes = _witness_bytes_for_inputs(
        sig_bytes=source.sig_bytes,
        witness_pubkey_bytes=source.witness_pubkey_bytes,
        inputs=inputs_per_tx,
    )

    migration_tx_weight_wu = base_bytes * WITNESS_SCALE_FACTOR + math.ceil(
        witness_bytes * witness_wu_per_byte
    )
    migration_tx_vbytes = migration_tx_weight_wu / WITNESS_SCALE_FACTOR

    allocated_wu = usable_wu * block_space_share
    migration_txs_per_block = int(allocated_wu // migration_tx_weight_wu)
    if migration_txs_per_block <= 0:
        raise ValueError(
            "Migration transaction weight exceeds allocated block space "
            f"({migration_tx_weight_wu} WU > {allocated_wu:.0f} WU)"
        )

    utxos_per_block = migration_txs_per_block * inputs_per_tx
    total_blocks = math.ceil(vulnerable_utxos / utxos_per_block)
    days_required = total_blocks / BLOCKS_PER_DAY
    years_required = days_required / 365.25

    return MigrationResult(
        source_scheme_key=source.key,
        target_scheme_key=target.key,
        vulnerable_utxos=vulnerable_utxos,
        inputs_per_tx=inputs_per_tx,
        outputs_per_tx=outputs_per_tx,
        block_space_share=block_space_share,
        migration_tx_weight_wu=migration_tx_weight_wu,
        migration_tx_vbytes=migration_tx_vbytes,
        migration_txs_per_block=migration_txs_per_block,
        utxos_per_block=utxos_per_block,
        total_blocks=total_blocks,
        days_required=days_required,
        years_required=years_required,
    )


def run_full_simulation(
    inputs: int = 1,
    outputs: int = 2,
    block_weight_limit: int = MAX_BLOCK_WEIGHT,
    witness_wu_per_byte: float = 1.0,
    vulnerable_utxos: int = 180_000_000,
    consolidation_inputs: int = 10,
    block_space_share: float = 0.5,
    pq_scheme_key: str = "ml_dsa_44",
) -> dict[str, object]:
    """Run scheme comparisons, mixed-adoption curves, scaling levers, and migrations."""
    if pq_scheme_key not in SCHEMES:
        raise ValueError(
            f"Unknown pq_scheme_key '{pq_scheme_key}'. Valid keys: {list(SCHEMES)}"
        )

    pq_scheme = SCHEMES[pq_scheme_key]
    scheme_metrics = [
        calculate_tx_metrics(
            scheme=scheme,
            inputs=inputs,
            outputs=outputs,
            block_weight_limit=block_weight_limit,
            witness_wu_per_byte=witness_wu_per_byte,
        )
        for scheme in SCHEMES.values()
    ]

    adoption_ratios = (0.0, 0.10, 0.25, 0.50, 0.75, 1.0)
    mixed_adoption = [
        simulate_mixed_block(
            pq_scheme=pq_scheme,
            pq_adoption_ratio=ratio,
            inputs=inputs,
            outputs=outputs,
            block_weight_limit=block_weight_limit,
            witness_wu_per_byte=witness_wu_per_byte,
        )
        for ratio in adoption_ratios
    ]

    policy_levers = [
        {
            "label": "Current Rules (4 MWU, 1.0 WU/witness B)",
            "metrics": calculate_tx_metrics(
                scheme=pq_scheme,
                inputs=inputs,
                outputs=outputs,
                block_weight_limit=4_000_000,
                witness_wu_per_byte=1.0,
            ),
        },
        {
            "label": "2x Block Weight (8 MWU, 1.0 WU/witness B)",
            "metrics": calculate_tx_metrics(
                scheme=pq_scheme,
                inputs=inputs,
                outputs=outputs,
                block_weight_limit=8_000_000,
                witness_wu_per_byte=1.0,
            ),
        },
        {
            "label": "8x Witness Discount (4 MWU, 0.5 WU/witness B)",
            "metrics": calculate_tx_metrics(
                scheme=pq_scheme,
                inputs=inputs,
                outputs=outputs,
                block_weight_limit=4_000_000,
                witness_wu_per_byte=0.5,
            ),
        },
        {
            "label": "Combined (8 MWU, 0.5 WU/witness B)",
            "metrics": calculate_tx_metrics(
                scheme=pq_scheme,
                inputs=inputs,
                outputs=outputs,
                block_weight_limit=8_000_000,
                witness_wu_per_byte=0.5,
            ),
        },
    ]

    migration_scenarios = [
        simulate_utxo_migration(
            vulnerable_utxos=vulnerable_utxos,
            source_scheme=SCHEMES["ecdsa_p2wpkh"],
            target_scheme=pq_scheme,
            inputs_per_tx=1,
            outputs_per_tx=1,
            block_space_share=0.25,
            block_weight_limit=block_weight_limit,
            witness_wu_per_byte=witness_wu_per_byte,
        ),
        simulate_utxo_migration(
            vulnerable_utxos=vulnerable_utxos,
            source_scheme=SCHEMES["ecdsa_p2wpkh"],
            target_scheme=pq_scheme,
            inputs_per_tx=1,
            outputs_per_tx=1,
            block_space_share=block_space_share,
            block_weight_limit=block_weight_limit,
            witness_wu_per_byte=witness_wu_per_byte,
        ),
        simulate_utxo_migration(
            vulnerable_utxos=vulnerable_utxos,
            source_scheme=SCHEMES["ecdsa_p2wpkh"],
            target_scheme=pq_scheme,
            inputs_per_tx=consolidation_inputs,
            outputs_per_tx=1,
            block_space_share=block_space_share,
            block_weight_limit=block_weight_limit,
            witness_wu_per_byte=witness_wu_per_byte,
        ),
        simulate_utxo_migration(
            vulnerable_utxos=vulnerable_utxos,
            source_scheme=SCHEMES["ecdsa_p2wpkh"],
            target_scheme=pq_scheme,
            inputs_per_tx=consolidation_inputs,
            outputs_per_tx=1,
            block_space_share=1.0,
            block_weight_limit=block_weight_limit,
            witness_wu_per_byte=witness_wu_per_byte,
        ),
    ]

    return {
        "parameters": {
            "inputs": inputs,
            "outputs": outputs,
            "block_weight_limit": block_weight_limit,
            "witness_wu_per_byte": witness_wu_per_byte,
            "vulnerable_utxos": vulnerable_utxos,
            "consolidation_inputs": consolidation_inputs,
            "block_space_share": block_space_share,
            "pq_scheme_key": pq_scheme_key,
        },
        "scheme_metrics": scheme_metrics,
        "mixed_adoption": mixed_adoption,
        "policy_levers": policy_levers,
        "migration_scenarios": migration_scenarios,
    }


def format_text_report(results: dict[str, object]) -> str:
    """Format simulation results into human-readable CLI tables."""
    params = results["parameters"]
    scheme_metrics: Sequence[TransactionMetrics] = results["scheme_metrics"]  # type: ignore[assignment]
    mixed_adoption: Sequence[MixedBlockMetrics] = results["mixed_adoption"]  # type: ignore[assignment]
    policy_levers: Sequence[dict[str, object]] = results["policy_levers"]  # type: ignore[assignment]
    migration_scenarios: Sequence[MigrationResult] = results["migration_scenarios"]  # type: ignore[assignment]

    lines: list[str] = []
    lines.append("=" * 96)
    lines.append(
        "BITCOIN POST-QUANTUM BLOCK WEIGHT & MIGRATION SIMULATOR "
        f"({params['inputs']}-in / {params['outputs']}-out, "  # type: ignore[index]
        f"{params['block_weight_limit']:,} WU limit, "  # type: ignore[index]
        f"{params['witness_wu_per_byte']} WU/witness byte)"  # type: ignore[index]
    )
    lines.append("=" * 96)
    lines.append("")
    lines.append("1. Steady-State Transaction & Block Capacity (Phase 2: PQ-to-PQ Spending)")
    lines.append(
        f"{'Scheme':<30} {'Base(B)':>7} {'Wit(B)':>7} {'Raw(B)':>7} "
        f"{'Weight':>7} {'vBytes':>8} {'Tx/Blk':>7} {'TPS':>6} {'Blk(MB)':>8} {'Fee x':>6}"
    )
    lines.append("-" * 96)
    for m in scheme_metrics:
        lines.append(
            f"{m.scheme_name:<30} {m.base_bytes:>7,} {m.witness_bytes:>7,} "
            f"{m.total_bytes:>7,} {m.weight_units:>7,} {m.vbytes:>8.2f} "
            f"{m.max_tx_per_block:>7,} {m.effective_tps:>6.2f} "
            f"{m.raw_block_size_mb:>8.2f} {m.fee_multiplier_vs_baseline:>5.2f}x"
        )

    lines.append("")
    lines.append(
        f"2. Mixed-Adoption Curve ({SCHEMES[params['pq_scheme_key']].name} vs Schnorr P2TR)"  # type: ignore[index]
    )
    lines.append(
        f"{'PQ Share':>9} {'Avg Weight (WU)':>16} {'Avg Raw (B)':>13} "
        f"{'Tx/Blk':>8} {'TPS':>7} {'Blk Size (MB)':>14}"
    )
    lines.append("-" * 74)
    for mix in mixed_adoption:
        lines.append(
            f"{mix.pq_adoption_ratio * 100:>8.0f}% {mix.avg_weight_units:>16.1f} "
            f"{mix.avg_total_bytes:>13.1f} {mix.max_tx_per_block:>8,} "
            f"{mix.effective_tps:>7.2f} {mix.raw_block_size_mb:>14.2f}"
        )

    lines.append("")
    lines.append(
        f"3. Protocol Scaling Levers ({SCHEMES[params['pq_scheme_key']].name})"  # type: ignore[index]
    )
    lines.append(
        f"{'Policy Regime':<45} {'Weight':>8} {'Tx/Blk':>8} {'TPS':>7} {'Raw Blk (MB)':>13}"
    )
    lines.append("-" * 86)
    for item in policy_levers:
        label = str(item["label"])
        m = item["metrics"]
        assert isinstance(m, TransactionMetrics)
        lines.append(
            f"{label:<45} {m.weight_units:>8,} {m.max_tx_per_block:>8,} "
            f"{m.effective_tps:>7.2f} {m.raw_block_size_mb:>13.2f}"
        )

    lines.append("")
    lines.append(
        "4. Phase-1 UTXO Migration Timelines "
        f"({params['vulnerable_utxos']:,} vulnerable UTXOs -> {SCHEMES[params['pq_scheme_key']].name})"  # type: ignore[index]
    )
    lines.append(
        f"{'In/Tx':>6} {'Blk Share':>10} {'Tx vB':>8} {'UTXOs/Blk':>10} "
        f"{'Blocks':>9} {'Days':>8} {'Years':>7}"
    )
    lines.append("-" * 65)
    for mig in migration_scenarios:
        lines.append(
            f"{mig.inputs_per_tx:>6} {mig.block_space_share * 100:>9.0f}% "
            f"{mig.migration_tx_vbytes:>8.2f} {mig.utxos_per_block:>10,} "
            f"{mig.total_blocks:>9,} {mig.days_required:>8.1f} {mig.years_required:>7.2f}"
        )

    return "\n".join(lines)


def _to_json_serializable(results: dict[str, object]) -> dict[str, object]:
    """Convert dataclass results to plain dicts for JSON output."""
    return {
        "parameters": results["parameters"],
        "scheme_metrics": [asdict(m) for m in results["scheme_metrics"]],  # type: ignore[arg-type]
        "mixed_adoption": [asdict(m) for m in results["mixed_adoption"]],  # type: ignore[arg-type]
        "policy_levers": [
            {"label": item["label"], "metrics": asdict(item["metrics"])}  # type: ignore[index]
            for item in results["policy_levers"]  # type: ignore[attr-defined]
        ],
        "migration_scenarios": [asdict(m) for m in results["migration_scenarios"]],  # type: ignore[arg-type]
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Simulate Bitcoin post-quantum block weight, TPS, and UTXO migration."
    )
    parser.add_argument("--inputs", type=int, default=1, help="Inputs per transaction (default: 1)")
    parser.add_argument("--outputs", type=int, default=2, help="Outputs per transaction (default: 2)")
    parser.add_argument(
        "--block-weight",
        type=int,
        default=MAX_BLOCK_WEIGHT,
        help=f"Block weight limit in WU (default: {MAX_BLOCK_WEIGHT})",
    )
    parser.add_argument(
        "--witness-wu",
        type=float,
        default=1.0,
        help="Weight units charged per witness byte (default: 1.0)",
    )
    parser.add_argument(
        "--utxos",
        type=int,
        default=180_000_000,
        help="Number of vulnerable UTXOs to migrate (default: 180000000)",
    )
    parser.add_argument(
        "--consolidation",
        type=int,
        default=10,
        help="Inputs per consolidated migration transaction (default: 10)",
    )
    parser.add_argument(
        "--allocation",
        type=float,
        default=0.5,
        help="Share of block space devoted to migration (0-1, default: 0.5)",
    )
    parser.add_argument(
        "--pq-scheme",
        choices=sorted(SCHEMES.keys()),
        default="ml_dsa_44",
        help="Target PQ scheme for mixed-block and migration runs (default: ml_dsa_44)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit simulation output as formatted JSON",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    results = run_full_simulation(
        inputs=args.inputs,
        outputs=args.outputs,
        block_weight_limit=args.block_weight,
        witness_wu_per_byte=args.witness_wu,
        vulnerable_utxos=args.utxos,
        consolidation_inputs=args.consolidation,
        block_space_share=args.allocation,
        pq_scheme_key=args.pq_scheme,
    )
    if args.json:
        print(json.dumps(_to_json_serializable(results), indent=2))
    else:
        print(format_text_report(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
