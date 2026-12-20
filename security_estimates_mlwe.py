# MLWE column of Table 1 with the official pq-crystals/security-estimates scripts.
# STEPS_m=1 (the default) is slow for d=512, log2 q=54 (about 30-50 min per attack), so we use STEPS_m=16:
# a copy of MLWE_security.py with only that line changed (MLWE_fast.py). The script itself warns
# that step sizes > 1 may miss the optimal (b, m). Checked for (6,6) with STEPS_m=1
# (security_estimates_mlwe_steps1.py): same block sizes 560 / 559, see results/mlwe_steps1_66.json.
import sys, os, io, contextlib
sys.path.insert(0, 'security-estimates')
src = open('security-estimates/MLWE_security.py').read()
if not os.path.exists('security-estimates/MLWE_fast.py'):
    open('security-estimates/MLWE_fast.py', 'w').write(
        src.replace('STEPS_m = 1 ', 'STEPS_m = 16 ', 1))
from MLWE_fast import MLWE_summarize_attacks, MLWEParameterSet
q = 18014398509481951
for (k, l) in [(6, 6), (6, 5), (7, 7)]:
    o = io.StringIO()
    with contextlib.redirect_stdout(o):
        r = MLWE_summarize_attacks(MLWEParameterSet(512, l, k, 1, q, distr="uniform"))
    print((k, l), r, [x for x in o.getvalue().splitlines() if x.startswith(("Primal &", "Dual &"))], flush=True)
