# Bitcoin Post-Quantum Migration Model (v2.1)

Quantitative BIP-141 block-weight, fee-market, and mempool-exposure model comparing 8 signature and aggregation schemes for migrating 30 million Bitcoin UTXOs to post-quantum security.

**Author:** Santiago Zazo  
**Version:** 2.1 (December 2026)  
**License:** MIT

## Why This Model Exists

Post-quantum signature schemes carry much larger public keys and signatures than secp256k1 Schnorr. Even with SegWit's 75% witness discount (1 witness byte = 1 weight unit vs. 4 weight units for non-witness bytes), naive per-input post-quantum signatures cut effective Layer-1 throughput by 74% to 94% and stretch a 30-million-UTXO migration from weeks to years.

On December 3, 2026, nine Bitcoin Core developers (Pieter Wuille, Matt Corallo, Antoine Poinsot, Cory Fields, Greg Sanders, Jonas Nick, Michael Ford, Murch, and Tim Ruffing) published a joint statement on Delving Bitcoin committing to formal post-quantum signature drafts, Bitcoin Script integration, and a new output type by late January 2027. A day earlier, the NSA and eight major technology companies (Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle) urged accelerated migration to post-quantum cryptography, with Google, Amazon, and Microsoft calling for immediate NIST PQC deployment.

This repository provides a reproducible Python model to evaluate the block-space, fee-market, and mempool-window trade-offs across the main technical candidates.

## Summary Comparison (8 Schemes, BIP-141 Weight Model)

Assumptions: 4,000,000 WU block cap, 144 blocks/day (10-minute mean interval), 1-in-2-out standard transactions for throughput, 50-in-1-out consolidation batches for UTXO migration, and 30,000,000 target UTXOs.

| Scheme | Family | Witness / Input (B) | Std Tx (vB) | Tx / Block | TPS | TPS vs. P2TR | 30M UTXOs @ 100% Blk | 30M UTXOs @ 25% Blk |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **P2TR (Schnorr Baseline)** | ECC (secp256k1) | 64.2 | 130.6 | 7,659 | 12.77 | 0.0% | 13.0 d | 52.0 d |
| **PQ-Commit + STARK (60 KB/blk)** | Hash-Based + STARK | 35.4 | 123.3 | 7,985 | 13.31 | +4.2% | **11.7 d** | **46.7 d** |
| **SHRINCS (Stateful Compact)** | Hash-Based (Stateful) | 359.0 | 204.2 | 4,895 | 8.16 | -36.1% | 28.4 d | 113.4 d |
| **Falcon-512 (FN-DSA-512)** | Lattice (NTRU) | 1,569.1 | 506.8 | 1,973 | 3.29 | -74.2% | 91.4 d | 365.5 d |
| **ML-DSA-44 (FIPS 204)** | Lattice (Module-LWE) | 3,735.0 | 1,048.2 | 953 | 1.59 | -87.6% | 204.2 d | 816.8 d |
| **ML-DSA-65 (FIPS 204)** | Lattice (Module-LWE) | 5,294.3 | 1,438.1 | 695 | 1.16 | -90.9% | 285.4 d | 1,141.6 d |
| **SHRINCS (Stateless Fallback)** | Hash-Based (Stateless) | 5,875.5 | 1,583.4 | 631 | 1.05 | -91.8% | 315.7 d | 1,262.7 d |
| **SLH-DSA-128s (FIPS 205)** | Hash-Based (Stateless) | 7,978.0 | 2,109.0 | 474 | 0.79 | -93.8% | 425.2 d | 1,700.7 d |

### Migration Architecture Flow

```mermaid
flowchart LR
    A["30M Exposed UTXOs"] --> B{"Migration Path"}
    B -->|"Naive Per-Input PQ"| C["Falcon-512: 91.4 d @ 100% / 365.5 d @ 25%"]
    B -->|"Naive Per-Input NIST"| D["ML-DSA-65: 285.4 d @ 100% / 1,141.6 d @ 25%"]
    B -->|"Hybrid Stateful/Stateless"| E["SHRINCS Compact: 28.4 d | Fallback: 315.7 d"]
    B -->|"Block-Level Aggregation"| F["PQ-Commit + STARK (60 KB/blk): ~11.7 days @ 100%"]
```

## Counterpoint: Value-Weighted vs. Full-UTXO Migration (Galaxy Research, Dec 4, 2026)

Block-space stress depends heavily on whether you measure by UTXO count or by economic value. In a December 4, 2026 snapshot at block 978,754, Galaxy Research counted 159.6 million total UTXOs on Bitcoin:

- Migrating 100% of all 159.6M UTXOs would require roughly 121 days of full blocks.
- Migrating 99.6% of economic value takes about 16 days because dust outputs account for most of the UTXO count.
- Only 22,830 outputs hold at least 100 BTC, yet they control 57.4% of circulating supply and can migrate in roughly 32 minutes of block space.

Our 30M-UTXO benchmark sits directly between value-weighted urgency (whales and custodians) and full retail wallet migration, capturing the realistic wave of active non-dust UTXOs during a high-urgency transition.

## Fee-Market Cost Model (30M UTXOs)

When users rush to move funds, block-space demand drives feerates higher. The table below reports the aggregate on-chain fee burden (in BTC) to migrate 30M UTXOs across three feerate regimes (10, 50, and 200 sat/vB):

| Scheme | Total vBytes (30M UTXOs) | Cost @ 10 sat/vB (BTC) | Cost @ 50 sat/vB (BTC) | Cost @ 200 sat/vB (BTC) |
| :--- | ---: | ---: | ---: | ---: |
| **PQ-Commit + STARK (60 KB/blk)** | 1,681,218,274 | 168.12 | 840.61 | 3,362.44 |
| **P2TR (Schnorr Baseline)** | 1,872,000,000 | 187.20 | 936.00 | 3,744.00 |
| **SHRINCS (Stateful Compact)** | 4,083,000,000 | 408.30 | 2,041.50 | 8,166.00 |
| **Falcon-512 (FN-DSA-512)** | 13,158,750,000 | 1,315.88 | 6,579.38 | 26,317.50 |
| **ML-DSA-44 (FIPS 204)** | 29,403,000,000 | 2,940.30 | 14,701.50 | 58,806.00 |
| **ML-DSA-65 (FIPS 204)** | 41,097,750,000 | 4,109.77 | 20,548.88 | 82,195.50 |
| **SHRINCS (Stateless Fallback)** | 45,456,750,000 | 4,545.68 | 22,728.38 | 90,913.50 |
| **SLH-DSA-128s (FIPS 205)** | 61,225,500,000 | 6,122.55 | 30,612.75 | 122,451.00 |

## Mempool Exposure Risk (Poisson Block Arrivals)

Even an address that has never reused its public key exposes that key in the mempool while waiting for its first confirmation. Because Bitcoin block intervals follow an exponential distribution with mean 10 minutes (`lambda = 0.1 min^-1`), the probability that a transaction remains unconfirmed longer than a quantum attack time `t_shor` is `exp(-0.1 * t_shor)`:

- **IonQ Walking Cat (Sep 2026):** 25.7 days (37,008 min) -> ~0.0% mempool race risk.
- **Alice & Bob Cat Qubits (Oct 2026):** ~65 min -> 0.15% chance a single block exceeds attack time.
- **Webber et al. (2022) fast bound:** 60 min -> 0.25% chance a single block exceeds attack time.
- **Google Quantum AI fast-clock estimate (Mar 2026):** 9 min -> **40.66%** probability that an unconfirmed transaction is still in the mempool when the key is recovered.

## Visual Outputs

![Throughput Comparison](docs/charts/throughput_comparison.png)

![Migration Timeline](docs/charts/migration_timeline.png)

![Mempool Exposure Risk](docs/charts/mempool_risk.png)

## Quick Start

```bash
pip install -r requirements.txt
python -m src.block_weight_model
python -m src.fee_market_model
python -m src.mempool_risk
python -m src.generate_charts
pytest -v
```

## Project Structure

- `src/block_weight_model.py`: BIP-141 weight, TPS, and 30M-UTXO migration calculator for all 8 schemes.
- `src/fee_market_model.py`: Aggregate migration fee burden in BTC at 10, 50, and 200 sat/vB.
- `src/mempool_risk.py`: Exponential block-arrival survival model for mempool key-exposure risk.
- `src/generate_charts.py`: Generates all three publication charts in `docs/charts/`.
- `tests/test_model.py`: Automated verification of all numerical outputs, fee monotonicity, mempool risk, chart generation, and `README.md` consistency.
- `REFERENCES.md`: Primary technical sources, 2022-2026 quantum hardware milestones, BIP-360/BIP-361 status, and cryptographic caveats.
