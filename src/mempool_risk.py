"""Mempool Front-Running Inequality Model: T_confirm vs T_Shor (2022-2026).

MIT License - Copyright (c) 2026 Santiago Zazo

Evaluates the condition T_Shor(secp256k1) < T_confirm (~10 min mean block interval)
across verified 2022-2026 quantum resource estimates.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math

MEAN_BLOCK_TIME_MIN: float = 10.0


@dataclass(frozen=True)
class QuantumEstimate:
    label: str
    date: str
    logical_qubits: int
    physical_qubits_est: str
    t_shor_minutes: float
    source: str


@dataclass(frozen=True)
class MempoolRiskResult:
    label: str
    date: str
    t_shor_minutes: float
    prob_exposed_before_confirm: float
    breaches_mean_block: bool


# Verified 2022-2026 published estimates
QUANTUM_ESTIMATES: list[QuantumEstimate] = [
    QuantumEstimate(
        label="Webber et al. (2022) - Fast",
        date="2022-01",
        logical_qubits=2330,
        physical_qubits_est="13M-317M",
        t_shor_minutes=60.0,
        source="qBitTensor Labs / Webber et al. (2022)",
    ),
    QuantumEstimate(
        label="IonQ Walking Cat",
        date="2026-09",
        logical_qubits=1457,
        physical_qubits_est="19,397",
        t_shor_minutes=25.7 * 24.0 * 60.0,  # 25.7 days
        source="The Quantum Insider (2026-09-08)",
    ),
    QuantumEstimate(
        label="Alice & Bob Cat Qubits",
        date="2026-10",
        logical_qubits=1200,
        physical_qubits_est="~30,000",
        t_shor_minutes=65.0,
        source="CryptoBriefing (2026-10-29)",
    ),
    QuantumEstimate(
        label="Google Quantum AI (Fast Clock)",
        date="2026-03",
        logical_qubits=1450,
        physical_qubits_est="<500,000",
        t_shor_minutes=9.0,
        source="PostQuantum / Google Quantum AI ZK-verified bound (2026-03-31)",
    ),
]


def prob_block_slower_than(t_minutes: float, mean_block_min: float = MEAN_BLOCK_TIME_MIN) -> float:
    """Poisson block-arrival tail probability P(T_confirm > t) = exp(-t / mean_block_min)."""
    if t_minutes <= 0:
        return 1.0
    return math.exp(-t_minutes / mean_block_min)


def evaluate_mempool_risk(mean_block_min: float = MEAN_BLOCK_TIME_MIN) -> list[MempoolRiskResult]:
    results: list[MempoolRiskResult] = []
    for est in QUANTUM_ESTIMATES:
        prob = prob_block_slower_than(est.t_shor_minutes, mean_block_min)
        results.append(
            MempoolRiskResult(
                label=est.label,
                date=est.date,
                t_shor_minutes=round(est.t_shor_minutes, 2),
                prob_exposed_before_confirm=round(prob, 4),
                breaches_mean_block=est.t_shor_minutes < mean_block_min,
            )
        )
    return results


def main() -> None:
    print(json.dumps([asdict(r) for r in evaluate_mempool_risk()], indent=2))


if __name__ == "__main__":
    main()
