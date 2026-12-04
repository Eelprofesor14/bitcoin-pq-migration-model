# Technical References & 2022-2026 Intelligence Log

All citations below were verified against primary publications, protocol repositories, and public engineering statements through December 4, 2026.

## 1. Bitcoin Protocol & Post-Quantum Engineering Milestones

1. **Bitcoin Core Developers Joint Statement (December 3, 2026)**  
   *Joint Statement on Post-Quantum Signature Prioritization*, Delving Bitcoin.  
   URL: https://delvingbitcoin.org/t/joint-statement-on-post-quantum-signature-prioritization/3166  
   Signatories (9): Pieter Wuille, Matt Corallo, Antoine Poinsot, Cory Fields, Greg Sanders, Jonas Nick, Michael Ford, Murch, and Tim Ruffing.  
   Key target: Publish formal post-quantum signature specifications, Bitcoin Script integration details, and a new output type by late January 2027.

2. **Galaxy Research UTXO Migration Analysis (December 4, 2026)**  
   On-chain snapshot at Bitcoin block 978,754 counting 159.6 million total UTXOs. Estimates ~121 days of full blocks for 100% UTXO migration, ~16 days for 99.6% of economic value, and ~32 minutes for the 22,830 outputs holding >= 100 BTC (57.4% of circulating supply).

3. **BIP-360 (Pay-to-Merkle-Root / P2MR)**  
   Introduces `bc1z` outputs committing directly to a Tapscript Merkle root without an exposed key-path internal public key. Removes direct quantum exposure of unspent key-path outputs but does not itself add post-quantum signature opcodes.

4. **BIP-361 (Post-Quantum Migration & Exposure Accounting)**  
   Documents on-chain quantum exposure exceeding 34% of circulating supply (~6.7M BTC in legacy P2PK, reused P2PKH/P2WPKH, and exposed Taproot outputs).

5. **Blockstream SHRINCS (March 2026 Liquid Milestone)**  
   Hybrid hash-based signature scheme combining a compact stateful fast path (~359 B witness) with a stateless fallback (~5.8 KB witness) for recovery when wallet state is lost. First post-quantum transaction demonstrated on the Liquid sidechain in March 2026.

6. **StarkWare Quantum-Safe Bitcoin (QSB, August 26, 2026)**  
   Led by Avihu Levy; first quantum-safe transaction mined on Bitcoin mainnet on August 26, 2026 without requiring a consensus soft fork, illustrating hash/STARK-based verification paths.

7. **Fireblocks Post-Quantum Vault Benchmark (December 1, 2026)**  
   Reports a 4,696-byte locking script for a post-quantum vault construction; migrating 1 million vaults consumes 4,696 MB (~32.6 days at 100% block capacity / 144 MB per day, or ~326 days at 10% capacity).  
   URL: https://www.bitkub.com/en/blog/bitcoin-quantum-security-upgrade-could-take-up-to-326-days-T6LWPK3wBbJJPZIeIe1pIC

## 2. Quantum Resource Estimates for secp256k1 ECDLP (2022-2026)

1. **Webber et al. (2022)**  
   Baseline fault-tolerant surface-code estimate: ~2,330 logical qubits, 13M to 317M physical qubits depending on attack window (1 hour to 1 day).

2. **Google Quantum AI (March 31, 2026)**  
   Groth16 ZK-verified resource compilation on SP1 zkVM: 1,200 to 1,450 logical qubits, 70M to 90M Toffoli gates, under 500,000 physical qubits, and ~9 minutes on fast superconducting clock assumptions.  
   URL: https://postquantum.com/security-pqc/google-quantum-bitcoin-ecdlp/  
   On-chain exposure context (~6.9M BTC exposed, ~2.3M BTC inactive including ~1M Satoshi-era coins):  
   URL: https://www.fool.com/investing/2026/12/03/bitcoin-dips-below-usd52-000-on-quantum-computing-fears-here-s-why-investors-should-be-concerned/

3. **IonQ Walking Cat Architecture (September 8, 2026)**  
   1,457 logical qubits, 19,397 physical qubits, 39M Toffoli gates, estimated runtime 25.7 days.  
   URL: https://thequantuminsider.com/2026/09/08/ionq-estimates-20000-qubit-machine-could-break-bitcoin-secp256k1-26-days/

4. **ECDSA.Fail AI Coding Agents Benchmark (October 13-14, 2026)**  
   Demonstrated reversible elliptic-curve point addition circuits compressed down to 874-893 logical qubits.  
   URL: https://postquantum.com/security-pqc/ecdsa-fail-low-qubit-circuit/

5. **Alice & Bob Cat Qubits Model (October 29, 2026)**  
   Estimated ~30,000 physical cat qubits capable of breaking secp256k1 keys in slightly over 1 hour (~17x hardware reduction versus prior estimates).  
   URL: https://es.tradingview.com/news/cryptobriefing:c9e988923094b:0-alice-bob-s-model-cuts-hardware-needed-to-break-bitcoin-keys-by-about-17-times/

## 3. Institutional Advisories & Cryptographic Nuance (ECC vs. Lattices)

1. **NSA and 8 Silicon Valley Companies Advisory (December 2-3, 2026)**  
   Joint urgency statement involving the NSA, Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle pushing accelerated post-quantum transition. Google, Amazon, and Microsoft simultaneously called for immediate NIST PQC adoption.  
   URL: https://elpais.com/tecnologia/2026/12/03/la-nsa-y-ocho-grandes-companias-de-silicon-valley-urgen-pasar-a-la-criptografia-postcuantica-tras-avances-misteriosos-de-la-ia.html

2. **Anthropic Structured Lattice Research (November 30, 2026)**  
   Four technical papers examining mathematical structure in lattice-based schemes (ML-KEM and ML-DSA) without presenting an immediate practical break.  
   URL: https://www.tenable.com/blog/anthropics-lattice-cryptography-papers-what-they-mean-for-post-quantum-security

3. **Important Distinction (Murch, Stacker News, December 3, 2026, 22:42 UTC)**  
   Discussions around early December 2026 advisories should separate two distinct domains:
   - **Structured lattices (ML-KEM / ML-DSA):** Subject of Anthropic's November 30 papers; no practical attack on NIST standardized parameter sets has been shown.
   - **Elliptic curves (ECC / secp256k1):** The December 2 NSA/CISA advisory separately hinted at potential AI-assisted theoretical reductions affecting certain elliptic-curve constructions.
   Conflating lattice cryptanalysis with ECC risk leads to flawed protocol conclusions; hash-based and STARK-aggregated paths remain valuable precisely because they avoid both elliptic-curve and structured-lattice assumptions.
