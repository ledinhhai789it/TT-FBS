import sys; sys.path.insert(0,'security-estimates')
import io, contextlib, json
import MSIS_security as MS, MLWE_security as ML
from MSIS_security import MSIS_summarize_attacks, MSISParameterSet
from MLWE_security import MLWE_summarize_attacks, MLWEParameterSet
MS.STEPS_b=1
q=18014398509481951
res={}
def quiet(f,*a):
    o=io.StringIO()
    with contextlib.redirect_stdout(o): r=f(*a)
    return r,o.getvalue()
# sanity: Dilithium2/3/5 weak-UF SIS (spec: 423/638/909)
q2=8380417
for name,k,l,g1,g2,tau in [("D2",4,4,2**17,(q2-1)//88,39),("D3",6,5,2**19,(q2-1)//32,49),("D5",8,7,2**19,(q2-1)//32,60)]:
    zeta=max(g1,2*g2+1+2**12*tau)
    r,_=quiet(MSIS_summarize_attacks,MSISParameterSet(256,k+l+1,k,zeta,q2,norm="linf")); print(name,r,flush=True)
for (k,l,la) in [(4,4,46),(6,5,47),(6,6,47),(7,7,47)]:
    BZ=2**la-2**32
    r,_=quiet(MSIS_summarize_attacks,MSISParameterSet(512,k+l+1,k,2*BZ,q,norm="linf"))
    res[str((k,l))]={"msis":r}; print((k,l),"MSIS",r,flush=True)
json.dump(res,open('results/msis_official.json','w'),indent=1)
