#!/usr/bin/env bash
# Reproduces every number in TT-FBS-19-12-2026-v2.tex. Run from this directory.
# Needs: python3, numpy, gmpy2, matplotlib, scipy; liboqs 0.15 installed in ~/_oqs; liboqs-python 0.16;
#        pandas (only for make_uci_npz.py). uci_hourly_2014.npz is included; to rebuild it from the raw data:
#        curl -O https://archive.ics.uci.edu/static/public/321/electricityloaddiagrams20112014.zip
#        python3 make_uci_npz.py electricityloaddiagrams20112014.zip
set -e
export OQS_INSTALL_PATH=${OQS_INSTALL_PATH:-$HOME/_oqs}
python3 params.py                       # Table 1, own estimator (results/params.json)
[ -d security-estimates ] || git clone --depth 1 https://github.com/pq-crystals/security-estimates.git
python3 security_estimates_msis.py      # Table 1, MSIS column with the official Dilithium script
python3 security_estimates_mlwe.py      # Table 1, MLWE column (primal + dual), STEPS_m=16 variant, slow (hours)
python3 bench.py                        # Sec. 7.1 costs, Fig. 1 traffic/time (results/bench.json)
python3 cheat_run.py                    # Sec. 7.1 cheating test, 500 trials, Wilson CIs (results/cheat_500.json)
ONLY_TESTS=1 python3 e2e.py             # attack tests (abandon-and-retry, framing, double issuance)
python3 e2e.py                          # Sec. 7.3 end-to-end run (results/e2e.json)
# Table 2: theta_trace tuned on seeds 10-19, reported on seeds 0-9 (results/fl_trace_uci_v2.json)
DATA=uci LR=0.02 DETECTOR=ref STEALTH=1.05 TAU_DROP=0.06 python3 fl_trace_v2.py
python3 figs_v2.py                      # Fig. 1 -> ../paper/cutchoose.pdf
