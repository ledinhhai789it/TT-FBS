import json, time, statistics, secrets
import numpy as np
import oqs, lbs, escrow, protocol


def tm(f, reps=50):
    ts = []
    for _ in range(reps):
        t = time.perf_counter(); f(); ts.append((time.perf_counter() - t) * 1e3)
    return [statistics.median(ts), statistics.pstdev(ts)]


res = {}
pk, sk = lbs.keygen()
mu = secrets.token_bytes(64 + 5520 + 16 + 2420)
res["lbs_keygen"] = tm(lbs.keygen, 20)
S = lbs.SignerSession(pk, sk)
res["lbs_commit"] = tm(S.commit)
Y = S.commit()
U = lbs.UserSession(pk, mu, lbs.XofSampler(secrets.token_bytes(32)))
res["lbs_challenge"] = tm(lambda: U.challenge(Y))
# signer response time and abort rate
ab, tr, n = 0, [], 300
for _ in range(n):
    S = lbs.SignerSession(pk, sk); Y = S.commit(); c = U.challenge(Y)
    t = time.perf_counter(); z = S.respond(c); tr.append((time.perf_counter() - t) * 1e3)
    ab += z is None
res["lbs_respond"] = [statistics.median(tr), statistics.pstdev(tr)]
res["signer_abort_rate"] = ab / n
st = {}
sigs = []
t0 = time.perf_counter()
for _ in range(100):
    sigs.append(lbs.blind_sign_interactive(pk, sk, mu, st))
res["lbs_full_session_ms"] = (time.perf_counter() - t0) * 10
res["user_abort_rate"] = st.get("user_abort", 0) / (100 + st.get("user_abort", 0))
res["lbs_verify"] = tm(lambda: lbs.verify(pk, mu, sigs[0]))
bitsY = lbs.LOGQ; bitsc = 12; bitsz = int(np.ceil(np.log2(2 * (lbs.DY - lbs.T) + 1)))
res["sizes"] = {"pk": lbs.pk_bytes(), "sig": lbs.sig_bytes(sigs[0]),
                "Y": lbs.K_ROWS * lbs.N * bitsY // 8, "c": lbs.N * bitsc // 8, "z": lbs.NTOT * bitsz // 8}

tas = [escrow.TA(j) for j in range(5)]
tpk = [x.pk for x in tas]
seed = secrets.token_bytes(32)
res["escrow_make_5"] = tm(lambda: escrow.make_escrow(12345, tpk, 3, seed))
blob = escrow.make_escrow(12345, tpk, 3, seed)
res["trace_3of5"] = tm(lambda: escrow.trace(blob, tas, 3))
res["escrow_bytes"] = len(blob)
for alg in ("ML-DSA-44",):
    s = oqs.Signature(alg); p = s.generate_keypair(); m = b"x" * 32; g = s.sign(m)
    res[alg] = {"keygen": tm(lambda: oqs.Signature(alg).generate_keypair()), "sign": tm(lambda: s.sign(m)),
                "verify": tm(lambda: oqs.Signature(alg).verify(m, g, p)), "pk": len(p), "sig": len(g)}

# issuance cost versus cut-and-choose parameter K
res["K"] = {}
for K in (2, 4, 8, 16):
    srv = protocol.Server(tpk, 3, K)
    cl = [protocol.Client(f"m{i}") for i in range(40)]
    for c in cl: srv.register(c.cid, c.ltpk)
    srv.round_key(1)
    for c in cl:
        c.get_token(srv, 1)
    sub = [c.submit(1, b"d" * 32) for c in cl]
    for s_ in sub: srv.accept(1, s_)
    Ybytes, cbytes, zbytes = res["sizes"]["Y"], res["sizes"]["c"], res["sizes"]["z"]
    comm = sum(c.bytes for c in cl) / len(cl)          # measured, including all restarts
    res["K"][K] = {"client_ms": 1e3 * sum(c.timer for c in cl) / len(cl), "server_issue_ms": 1e3 * srv.timer["issue"] / len(cl),
                   "server_accept_ms": 1e3 * srv.timer["accept"] / len(cl), "issuance_bytes": comm}
    print(K, res["K"][K], flush=True)
res["mu_bytes"] = 64 + len(blob) + 16 + 2420
res["submission_bytes"] = 1312 + res["mu_bytes"] + res["sizes"]["sig"] + 2420
print({k: v for k, v in res.items() if k != "K"})
json.dump(res, open("results/bench.json", "w"), indent=1)
