# TT-FBS: Threshold-Traceable Fair Blind Signatures for Accountable Anonymous Federated Learning

This repository contains the research prototype and experiments behind **TT-FBS**, a
post-quantum, lattice-based blind-signature protocol that lets federated-learning clients
(e.g., smart-meter gateways in a utility's load-forecasting system) submit model updates
**anonymously**, while a quorum of Tracing Authorities (TAs) can later **de-anonymize and ban**
any client whose update is flagged as malicious — without ever breaking anonymity for honest
clients, and without giving any single party unilateral tracing power.

The target application is **privacy-preserving federated short-term load forecasting for smart
grids**: meters must not be individually identifiable to the aggregator, yet poisoning / Sybil
attacks must still be attributable and stoppable.

## Why this exists

Plain blind signatures give unlinkable, anonymous tokens, but that anonymity is unconditional:
nothing stops a client from submitting poisoned updates behind a fresh token every round, and no
one can ever hold it accountable. TT-FBS keeps the anonymity but makes it **conditional and
threshold-controlled**:

- Each client gets exactly **one signed token per training round** (one-token-per-round
  authentication), issued through an authenticated cut-and-choose protocol so the signer cannot
  silently learn or bias the client's identity binding.
- Every token carries a threshold-encrypted **identity escrow**: `t`-of-`n` Tracing Authorities
  must cooperate to open it. No single TA, and no majority short of `t`, can deanonymize anyone.
- The identity escrow is cryptographically bound (via a long-term signature from the client) to
  the round, the token, and the ephemeral key used in the update submission, so a cheater cannot
  **frame** another client by reusing or replaying escrow material, and a TA cannot forge an
  opening.
- If `t` TAs agree a submission is malicious (e.g., flagged by robust-aggregation statistics),
  they trace it to the client's registered identity and ban that identity from future rounds —
  closing the Sybil/poisoning loophole that unconditional anonymity would otherwise leave open.

## Protocol overview

```
Round key:    issuer publishes a fresh lattice blind-signature key pk_r per round
              (partial blindness by key rotation; logged so all clients see the same key)

Issuance (authenticated cut-and-choose, K candidates):
 1  C -> S    id, r, Sig_ltk(id||r)
 2  S -> C    Y_1..Y_K                      (K signer commitments)
 3  C -> S    c_1..c_K, Sig_ltk(id||r||c_1..c_K)
              each candidate k derived from a secret seed_k:
              mu_k = rho_k || H(epk_k) || Esc_k || Enc(id || Sig_ltk(trace|r|rho_k|H(epk_k)|H(Esc_k)))
 4  S         computes z_k for ALL k; j* drawn uniformly among non-aborting sessions
              (no re-challenge: the client cannot swap j*'s message after learning j*)
 5  S -> C    j*  (the pair (id, r) is now "pending": abandoning and retrying is refused — banned
              until j* lands on a candidate of the client's choosing)
              C -> S  (seed_k, epk_k, tracesig_k) for every k != j*; S verifies every opened candidate
 6  S         records "id has a round-r token", sends z_{j*}
 7  C         sig = (c~, z'); on user abort, C opens j* and S re-checks it before clearing the record

Submission (anonymous):  r, epk, mu, sig, Delta, pi = ML-DSA(esk, r || H(Delta))

Tracing:      on a flagged update, TAs receive the full submission, re-verify the token, H(epk)
              and pi (trace_submission); only then do t-of-n TAs decrypt their escrow shares
              (Escrow(mu) -> id -> ban)
```

- **Blind signature core** ([lbs.py](lbs.py)): a module-lattice Fiat–Shamir-with-aborts blind
  signature over `R_q = Z_q[x]/(x^512+1)` in the style of Rückert (ASIACRYPT 2010), with uniform
  rejection sampling on both the signer and the user side.
- **Identity escrow** ([escrow.py](escrow.py)): Shamir-shared, ML-KEM-protected threshold
  encryption of a per-token key, opened only by `t`-of-`n` TAs.
- **Protocol glue** ([protocol.py](protocol.py)): issuance state machine, submission acceptance,
  threshold tracing, banning, and the attack/regression tests described below.
- **Federated learning harness** ([fl_base.py](fl_base.py), [fl_trace.py](fl_trace.py),
  [fl_trace_v2.py](fl_trace_v2.py)): short-term load forecasting simulation over real smart-meter
  data, with Sybil/poisoning attackers and a robust-detection + trace + ban defense.
- **End-to-end test with real crypto** ([e2e.py](e2e.py)): runs the full stack (lattice blind
  tokens + ML-KEM escrow + ML-DSA submission signatures + 3-of-5 threshold tracing) on a federated
  load-forecasting round, plus the cheating/framing tests.

## Repository layout

| File | Purpose |
|---|---|
| [lbs.py](lbs.py) | Lattice blind-signature scheme (keygen, commit, challenge, respond, verify) |
| [escrow.py](escrow.py) | Threshold identity escrow (ML-KEM + Shamir secret sharing) |
| [protocol.py](protocol.py) | Full TT-FBS protocol: issuance, submission, tracing, server/client state machines, attack tests |
| [fl_base.py](fl_base.py) | Federated load-forecasting simulation, Sybil/poisoning attacker model, baseline defenses (none / median / outlier-filter) |
| [fl_trace.py](fl_trace.py), [fl_trace_v2.py](fl_trace_v2.py) | Detection + trace + ban defense loop (crypto abstracted; validated for real against [e2e.py](e2e.py)) |
| [e2e.py](e2e.py) | End-to-end run with real cryptography: 6-round FL simulation, cut-and-choose cheat tests, framing/replay regression tests |
| [bench.py](bench.py) | Microbenchmarks: blind-signature timings/sizes, escrow timings, ML-DSA timings, issuance cost vs. cut-and-choose parameter `K` |
| [cheat_run.py](cheat_run.py) | Driver for larger-sample cheat-detection runs (K = 2, 4, 8; 500 trials each) |
| [params.py](params.py) | Parameter search over lattice dimensions `(k, l)` and modulus, reporting MSIS/MLWE hardness and acceptance rates |
| [security_estimates_mlwe.py](security_estimates_mlwe.py), [security_estimates_mlwe_steps1.py](security_estimates_mlwe_steps1.py), [security_estimates_msis.py](security_estimates_msis.py) | Wrappers around the official `pq-crystals/security-estimates` lattice-estimator scripts |
| [figs.py](figs.py), [figs_v2.py](figs_v2.py) | Regenerate the paper's figures from the JSON results |
| [make_uci_npz.py](make_uci_npz.py) | Rebuilds `uci_hourly_2014.npz` from the raw UCI "ElectricityLoadDiagrams20112014" zip |
| [uci_hourly_2014.npz](uci_hourly_2014.npz) | 341 real smart-meter clients (hourly, 2014), redistributed under CC BY 4.0 (Trindade, 2015, doi:10.24432/C58C86) |
| [run_all.sh](run_all.sh) | Regenerates every number/figure used in the paper |
| [mac_bench.sh](mac_bench.sh) | Benchmark driver used for the Apple-Silicon results in `results_mac/` |
| [results/](results/), [results_mac/](results_mac/) | Raw JSON output backing every table and figure in the paper |

## Requirements

- Python 3.12
- [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) (`oqs`) for ML-KEM / ML-DSA
- `numpy`, `gmpy2`
- `matplotlib` (only for `figs.py` / `figs_v2.py`)

```bash
pip install numpy gmpy2 matplotlib liboqs-python
```

## Running it

```bash
# regenerate every number and figure used in the paper
./run_all.sh

# end-to-end run with real cryptography (6-round FL + cheat/framing tests)
python e2e.py

# microbenchmarks (blind signature, escrow, ML-DSA, issuance cost vs. K)
python bench.py

# larger-sample cheat-detection statistics (K = 2, 4, 8; 500 trials each)
python cheat_run.py

# parameter search / lattice hardness estimates
python params.py
python security_estimates_mlwe.py
python security_estimates_msis.py

# rebuild the figures from results/*.json
python figs.py
python figs_v2.py
```

**Note:** this is a research prototype — the lattice arithmetic in [lbs.py](lbs.py) is **not
constant-time** and is not intended for production deployment as-is.

## Results

All numbers below come straight from the JSON files in [results/](results/) and
[results_mac/](results_mac/), produced by [bench.py](bench.py), [e2e.py](e2e.py),
[cheat_run.py](cheat_run.py), and [params.py](params.py). Reference platforms: an Apple M4 Pro
([results_mac/machine.txt](results_mac/machine.txt)) and a Xeon VM
([results/bench_vm_xeon.json](results/bench_vm_xeon.json)).

### 1. Chosen parameters and post-quantum security

The selected instance is a module-lattice blind signature with `(k, l) = (6, 6)` rows/columns and
a 54-bit modulus ([lbs.py](lbs.py), [params.py](params.py)):

| (k, l) | classical core-SVP (bits) | quantum core-SVP (bits) | signature size | public key size |
|---|---|---|---|---|
| (4, 4) | 93  | 85  | 24,096 B | 13,856 B |
| (6, 5) | 128 | 116 | 33,824 B | 20,768 B |
| **(6, 6) — chosen** | **164** | **148** | **36,896 B** | **20,768 B** |
| (7, 6) | 164 | 148 | 39,968 B | 24,224 B |
| (7, 7), logq=54 | 201 | 182 | 43,040 B | 24,224 B |
| (7, 7), logq=56 | 192 | 174 | 43,040 B | 25,120 B |

(from [results/params.json](results/params.json); hardness = min of ℓ∞-MSIS forgery bound and
MLWE key-recovery bound.)

The `(6, 6)` MLWE instance was cross-checked against the official
[pq-crystals/security-estimates](https://github.com/pq-crystals/security-estimates) script at two
step counts, with matching block sizes and bit security
([results/mlwe_steps1_66.json](results/mlwe_steps1_66.json)):

| | primal (quantum) | dual (classical) | dual (quantum) |
|---|---|---|---|
| block size β | 560 | 559 | 559 |
| security (bits) | 148.5 | 163.5 | 148.3 |

Corresponding MSIS forgery-bound block sizes for each `(k, l)` candidate are in
[results/msis_official.json](results/msis_official.json), e.g. `(6,6) → 613 / 179 / 162 / 127`.

### 2. Protocol cost (microbenchmarks)

Single-session timings on the M4 Pro ([results/bench.json](results/bench.json); mean / stdev in
ms unless noted):

| Operation | mean | stdev |
|---|---|---|
| Blind-sig keygen | 13.28 ms | 0.95 |
| Signer commit | 6.19 ms | 0.09 |
| User challenge | 8.93 ms | 6.03 |
| Signer respond | 0.81 ms | 0.32 |
| Verify | 8.41 ms | 0.09 |
| Full session (one candidate) | 56.10 ms | — |
| Escrow (5 TAs) | 0.060 ms | 0.006 |
| Threshold trace (3-of-5) | 0.041 ms | 0.004 |
| ML-DSA-44 keygen / sign / verify | 0.036 / 0.093 / 0.039 ms | — |

Signer abort rate ≈ 57.7%, user abort rate ≈ 13.8% per attempt (expected under Fiat–Shamir with
rejection sampling — handled transparently by restarting the affected candidate).

Sizes: public key 20,768 B, signature 36,896 B, escrow 5,520 B, token `mu` 8,020 B, full anonymous
submission 48,648 B, ML-DSA-44 public key/signature 1,312 B / 2,420 B.

**Cost of cut-and-choose issuance vs. the number of candidates K** (amortizes the chance a
cheating client slips a forged candidate past the open checks):

| K | client time | server issuance time | server accept time | issuance traffic |
|---|---|---|---|---|
| 2  | 45.8 ms   | 37.3 ms  | 8.49 ms | 110.3 KiB |
| 4  | 62.9 ms   | 71.1 ms  | 8.43 ms | 141.8 KiB |
| 8  | 124.5 ms  | 170.1 ms | 8.45 ms | 274.3 KiB |
| 16 | 220.9 ms  | 325.7 ms | 8.46 ms | 484.3 KiB |

(M4 Pro; [results/bench.json](results/bench.json). On the Xeon VM the same sweep is roughly
2–2.5× slower end to end, e.g. K=16 server issuance rises to 829 ms —
[results/bench_vm_xeon.json](results/bench_vm_xeon.json).) Server accept time is essentially flat
in K, since accepting a submission only ever touches the single chosen candidate.

### 3. Cheat detection vs. K (cut-and-choose soundness)

Cut-and-choose catches a cheating client whenever the server's random challenge `j*` happens to
fall on one of the `K-1` candidates the cheater must open and which fail verification — so the
catch probability should approach `1 - 1/K`. The 500-trial runs confirm this
([results/cheat_500.json](results/cheat_500.json), Wilson 95% CI):

| K | caught / 500 | caught % | 95% CI | theoretical 1-1/K | framed an honest client |
|---|---|---|---|---|---|
| 2 | 270 | 54.0% | [49.6, 58.3] | 50.0% | 0 |
| 4 | 406 | 81.2% | [77.5, 84.4] | 75.0% | 0 |
| 8 | 449 | 89.8% | [86.8, 92.2] | 87.5% | 0 |

Zero instances of a cheater successfully **framing** another registered client, across all trials
and all K.

### 4. End-to-end run with real cryptography

[e2e.py](e2e.py) runs the full stack — lattice blind tokens, ML-KEM identity escrow, ML-DSA update
binding, robust-aggregation detection, and 3-of-5 threshold tracing — on a 6-round federated
load-forecasting simulation with 60 honest meters and 10 attackers injecting poisoned updates
every third round ([results/e2e.json](results/e2e.json)):

| Round | Accepted | Dropped (flagged) | Traced & banned | Forecast bias (%) | MAPE (%) |
|---|---|---|---|---|---|
| 1 | 70 | 1  | — | 1.18 | 18.26 |
| 2 | 70 | 2  | — | 0.37 | 15.21 |
| 3 | 70 | 10 | 9 malicious | 0.35 | 13.92 |
| 4 | 61 | 0  | — | 0.21 | 13.06 |
| 5 | 61 | 1  | — | 0.66 | 12.58 |
| 6 | 61 | 1  | 1 malicious | 0.60 | 12.13 |

All 10 attackers are correctly traced and banned by round 6, **zero honest clients are ever
traced**, and forecast quality steadily recovers (MAPE drops from 18.3% to 12.1%).

Attack/regression tests, all passing: an attacker reusing an opened candidate's escrow under
**their own** ephemeral key is rejected and untraceable to a victim (`accepted: true` but
`traced_to: null`, i.e. it's attributed to no one, not framed onto someone else); reusing it under
the **victim's** ephemeral key (without the victim's secret key) is rejected outright
(`accepted: false`); requesting a **second token in the same round** is refused; and
**abandon-and-retry** (walking away after learning which candidate `j*` was chosen, to try again
for a more favorable draw) is refused and the client is banned.

The same cut-and-choose cheat test as above, re-run inside the full real-crypto stack for
K = 2, 4, 8 and 200 trials each, reproduces the same catch rates (within noise of the 500-trial
numbers) with zero successful framing.

### 5. Federated learning robustness (synthetic + real UCI smart-meter data)

[fl_base.py](fl_base.py) / [fl_trace.py](fl_trace.py) / [fl_trace_v2.py](fl_trace_v2.py) compare
five defense strategies under Sybil poisoning:

- **No attacker** (clean baseline)
- **Anonymous, no defense** — unconditionally anonymous blind signatures, no tracing
- **Anonymous, median** — coordinate-wise median aggregation
- **Anonymous, drop outliers** — statistical outlier filtering, no identity recourse
- **TT-FBS (drop + trace + ban)** — this work: flag, trace via threshold TAs, and permanently ban

On the real 341-client UCI "ElectricityLoadDiagrams20112014" hourly dataset
([uci_hourly_2014.npz](uci_hourly_2014.npz)), tuned over 10 seeds and evaluated over 10 held-out
seeds at a drop threshold `tau = 0.06`
([results/fl_trace_uci_v2.json](results/fl_trace_uci_v2.json)):

- **Final forecast bias:** 0.51% ± 0.16 (mean ± std across eval seeds)
- **Final MAPE:** 10.54% ± 1.34
- **Malicious clients banned:** 10/10 in every single eval run
- **False traces (honest clients wrongly banned):** 81 across all tuning + eval seeds combined — an
  explicit, measured false-positive cost of the detection threshold, reported transparently
  alongside the 10/10 malicious-client catch rate
- **Time to ban all attackers:** full ban of the 10 malicious clients typically completes by
  round 27–59 depending on the seed (see `last_ban` in the result file)

The key qualitative result (see [figs.py](figs.py) for the plotted comparison): unconditional
anonymity (no defense) lets Sybil attackers permanently bias the forecast; statistics-only
defenses (median, outlier filtering) reduce the damage per round but never remove the attackers,
so every round still pays a robustness cost; **TT-FBS converges back toward the clean, no-attacker
baseline** because traced attackers are banned outright and stop contributing poisoned updates
entirely, at the measured cost of a non-zero false-trace rate on honest clients.

## Data provenance

`uci_hourly_2014.npz` is a derived, hourly-resampled subset (341 clients, year 2014) of the
["ElectricityLoadDiagrams20112014"](https://doi.org/10.24432/C58C86) dataset (Trindade, 2015),
redistributed here under CC BY 4.0. [make_uci_npz.py](make_uci_npz.py) rebuilds it from the raw
UCI zip; the rebuilt file matches the included one up to float32 rounding (max abs difference
0.016).

## Citation

If you use this code, please cite the accompanying paper (TT-FBS: Threshold-Traceable Fair Blind
Signatures for Accountable Anonymous Federated Learning in Smart Grids), submitted to ICIIT 2027,
track *Intelligent Information Security*.
