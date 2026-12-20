import json, math, e2e
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z*z/n; c = (p + z*z/(2*n)) / d; h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return [100*(c-h), 100*(c+h)]
out = []
for K in (2, 4, 8):
    r = e2e.cheat_test(500, K); r["caught_pct"] = 100*r["caught"]/r["trials"]; r["wilson95"] = wilson(r["caught"], r["trials"])
    print(r, flush=True); out.append(r)
json.dump(out, open("results/cheat_500.json", "w"), indent=1)
