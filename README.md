# Bitcoin Post-Quantum Migration & Block Weight Model

[![CI](https://github.com/Eelprofesor14/bitcoin-pq-migration-model/actions/workflows/ci.yml/badge.svg)](https://github.com/Eelprofesor14/bitcoin-pq-migration-model/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Quantitative simulator for evaluating Bitcoin's **BIP 141 block weight**, **effective transaction throughput (TPS)**, **raw serialized block sizes**, **mixed-adoption fee pressure**, and **UTXO migration timelines** under NIST post-quantum signature standards (**FN-DSA**, **ML-DSA**, and **SLH-DSA**).

## The Two-Phase Post-Quantum Bottleneck

Migrating Bitcoin to post-quantum (PQ) cryptography creates two distinct block-space regimes:

1. **Phase 1 — Sweeping Classical UTXOs to PQ Commitments:**
   Spending vulnerable ECDSA/Schnorr UTXOs into post-quantum `scriptPubKey` commitments (32-byte witness program / Taproot-like P2TR output) still uses compact classical witnesses (~68–110 B) on the input side. With batch consolidation (e.g., 10-in / 1-out), hundreds of millions of UTXOs can be migrated relatively quickly.
2. **Phase 2 — Steady-State PQ-to-PQ Spending:**
   Once coins live in post-quantum outputs, *every* future spend must place the full PQ signature and public key inside the witness stack. Even with BIP 141's 4x witness discount (`1 WU` per witness byte vs. `4 WU` per base byte), kilobyte-scale PQ signatures dominate transaction weight, compressing block capacity and inflating raw serialized block sizes toward the `4 MB` ceiling.

## BIP 141 Weight & Throughput Formulation

For a transaction with $I$ inputs and $O$ outputs:

$$
\text{base\_bytes} = 8 + \text{cs}(I) + \text{cs}(O) + 41 I + O \cdot \bigl(8 + \text{cs}(|S_{\text{out}}|) + |S_{\text{out}}|\bigr)
$$

$$
\text{witness\_bytes} = 2 + I \cdot \bigl(1 + \text{cs}(|sig|) + |sig| + \mathbb{1}_{|pk|>0} \cdot (\text{cs}(|pk|) + |pk|)\bigr)
$$

$$
\text{weight\_units} = 4 \cdot \text{base\_bytes} + \lceil w_{\text{wit}} \cdot \text{witness\_bytes} \rceil
$$

where $\text{cs}(\cdot)$ is Bitcoin's `CompactSize` integer encoding and $w_{\text{wit}} = 1.0\ \text{WU/byte}$ under current consensus rules. Effective throughput assumes the standard $600\text{ s}$ target block interval and `1,200 WU` coinbase/header overhead out of the `4,000,000 WU` block limit.

## Supported Cryptographic Schemes

| Key | Scheme | Standard | Signature (B) | Witness PubKey (B) | Output Script (B) |
| --- | --- | --- | ---: | ---: | ---: |
| `ecdsa_p2wpkh` | ECDSA (P2WPKH) | BIP 141 / secp256k1 | 72 | 33 | 22 |
| `schnorr_p2tr` | Schnorr (P2TR) | BIP 340 / BIP 341 | 64 | 0 | 34 |
| `fn_dsa_512` | FN-DSA-512 (Falcon-512) | NIST draft FIPS 206 | 666 | 897 | 34 |
| `ml_dsa_44` | ML-DSA-44 (Dilithium2) | NIST FIPS 204 | 2,420 | 1,312 | 34 |
| `ml_dsa_65` | ML-DSA-65 (Dilithium3) | NIST FIPS 204 | 3,309 | 1,952 | 34 |
| `slh_dsa_128s` | SLH-DSA-SHA2-128s (SPHINCS+) | NIST FIPS 205 | 7,856 | 32 | 34 |

## Reference Simulation Output (1-in / 2-out, 4 MWU Block Limit)

| Scheme | Weight (WU) | vBytes | Max Tx / Block | Effective TPS | Raw Block Size (MB) | Fee Multiplier vs. P2TR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ECDSA (P2WPKH) | 562 | 140.50 | 7,115 | 11.86 | 1.59 | 0.91x |
| Schnorr (P2TR) | 616 | 154.00 | 6,491 | 10.82 | 1.33 | 1.00x |
| FN-DSA-512 (Falcon-512) | 2,120 | 530.00 | 1,886 | 3.14 | 3.22 | 3.44x |
| ML-DSA-44 (Dilithium2) | 4,289 | 1,072.25 | 932 | 1.55 | 3.61 | 6.96x |
| ML-DSA-65 (Dilithium3) | 5,818 | 1,454.50 | 687 | 1.15 | 3.71 | 9.44x |
| SLH-DSA-SHA2-128s (SPHINCS+) | 8,443 | 2,110.75 | 473 | 0.79 | 3.80 | 13.71x |

Sweeping **180,000,000 vulnerable ECDSA P2WPKH UTXOs** into `ML-DSA-44` commitments at **50% block space allocation** takes **303.9 days** (`1-in / 1-out`, `4,113 UTXOs/block`) or **183.6 days** with `10-in / 1-out` batch consolidation (`6,810 UTXOs/block`).

## Quickstart

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1

pip install -r requirements.txt
pytest -v
python src/block_weight_model.py
```

## CLI Options

```bash
python src/block_weight_model.py --help
```

| Flag | Default | Description |
| --- | --- | --- |
| `--inputs` | `1` | Inputs per transaction |
| `--outputs` | `2` | Outputs per transaction |
| `--block-weight` | `4000000` | Block weight limit in WU |
| `--witness-wu` | `1.0` | Weight units charged per witness byte |
| `--utxos` | `180000000` | Vulnerable classical UTXOs to sweep in Phase 1 |
| `--consolidation` | `10` | Inputs per consolidated migration transaction |
| `--allocation` | `0.5` | Share of usable block space devoted to migration |
| `--pq-scheme` | `ml_dsa_44` | Target PQ scheme for mixed-block & migration curves |
| `--json` | `false` | Emit full structured simulation output as JSON |

Example JSON export for `fn_dsa_512` under an 8 MWU block weight limit:

```bash
python src/block_weight_model.py --pq-scheme fn_dsa_512 --block-weight 8000000 --json
```

## Project Structure

```text
bitcoin-pq-migration-model/
├── .github/workflows/ci.yml    # GitHub Actions CI (Python 3.11–3.13)
├── src/
│   ├── __init__.py
│   └── block_weight_model.py   # BIP 141 weight, TPS, mixed-block & migration simulator
├── tests/
│   └── test_model.py           # Pytest suite verifying reference weights & invariants
├── LICENSE                     # MIT License
├── README.md
└── requirements.txt
```

## License

Released under the [MIT License](LICENSE).
