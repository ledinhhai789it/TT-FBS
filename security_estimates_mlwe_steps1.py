# Check of the STEPS_m=1 (default) official estimate for one attack, e.g.:  python3 security_estimates_mlwe_steps1.py dual q
# Result for (6,6): results/mlwe_steps1_66.json (primal beta 560, dual beta 559: identical to STEPS_m=16).
import sys; sys.path.insert(0,'security-estimates')
from math import sqrt, floor
import MLWE_security as M
att={'primal':M.LWE_primal_cost,'dual':M.LWE_dual_cost}[sys.argv[1]]
svp={'c':M.svp_classical,'q':M.svp_quantum,'p':M.svp_plausible}[sys.argv[2]]
q=18014398509481951; n=512*6; max_m=512*6; s=sqrt(2/3)
print(sys.argv[1:], M.STEPS_m, M.MLWE_optimize_attack(q,n,max_m,s,cost_attack=att,cost_svp=svp,verbose=False), flush=True)
