"""End-to-end run with real cryptography: lattice blind tokens, ML-KEM identity escrow, ML-DSA
update binding, detection, 3-of-5 threshold tracing and banning; plus cut-and-choose cheating test."""
import json, hashlib
import numpy as np
import escrow, protocol
import fl_base
from fl_base import make_data_uci, local_update, evaluate
from fl_trace import detect_ref
fl_base.LR = 0.02


def run(n_honest=60, n_mal=10, rounds=6, K=4, seed=0):
    tas = [escrow.TA(j) for j in range(5)]
    srv = protocol.Server([x.pk for x in tas], t=3, K=K)
    alld = make_data_uci(n_honest + n_mal + 10, seed=seed)
    data, Xr = alld[:n_honest + n_mal], np.concatenate([d[0] for d in alld[n_honest + n_mal:]])
    cl = [protocol.Client(f"meter-{i}") for i in range(n_honest + n_mal)]
    for c in cl: srv.register(c.cid, c.ltpk)
    idmap = {escrow.id_to_int(c.cid): c.cid for c in cl}
    rng = np.random.default_rng(seed)
    w = np.zeros(data[0][0].shape[1]); log = []
    for r in range(1, rounds + 1):
        srv.round_key(r)
        subs = []
        for i, c in enumerate(cl):
            if c.cid in srv.banned:
                continue
            c.get_token(srv, r)
            X, y, _, _ = data[i]
            if i < n_honest:
                wl = local_update(w, X, y, rng)
            elif r % 3 == 0:                # aggressive round for the attackers
                wl = local_update(w, X, 1.5 * y, rng); wl = w + 3 * (wl - w)
            else:
                wl = local_update(w, X, 1.05 * y, rng)
            subs.append((wl, c.submit(r, wl.tobytes())))
        acc = [(wl, s) for wl, s in subs if srv.accept(r, s)[0]]
        W = np.stack([a[0] for a in acc])
        flag, strong = detect_ref(W, Xr, 0.06), detect_ref(W, Xr, 1.0)
        traced = []
        for (wl, s), f in zip(acc, strong):
            if f:
                tid = protocol.trace_submission(srv.round_keys[r][0], r, s, tas, 3, srv.registry, [0, 2, 4])   # TAs 1, 3, 5 agree
                if tid is not None:
                    srv.banned.add(tid); traced.append(tid)
        w = W[~flag].mean(0)
        _, mape, bias = evaluate(w, data[:n_honest])
        e = {"round": r, "accepted": len(acc), "dropped": int(flag.sum()), "traced": traced,
             "traced_malicious": sum(int(t.split('-')[1]) >= n_honest for t in traced),
             "traced_honest": sum(int(t.split('-')[1]) < n_honest for t in traced), "bias": bias, "mape": mape}
        print(e, flush=True); log.append(e)
    return log


def cheat_test(trials=200, K=4):
    tas = [escrow.TA(j) for j in range(5)]
    victim = protocol.Client("meter-0")
    caught = through = framed = 0
    reg = {}
    for k in range(trials):
        srv = protocol.Server([x.pk for x in tas], t=3, K=K)
        c = protocol.Client(f"cheater-{k}", cheat=True); srv.register(c.cid, c.ltpk); srv.register("meter-0", victim.ltpk); srv.round_key(1)
        try:
            c.get_token(srv, 1); through += 1
            framed += protocol.open_token(c.token[2], 1, tas, 3, srv.registry) not in (None, c.cid)
        except PermissionError:
            caught += 1
    return {"K": K, "trials": trials, "caught": caught, "succeeded": through, "framed_other": framed}


def regression_tests(K=4):
    """Attack tests against the protocol: framing with an opened candidate, double issuance, abandon-and-retry."""
    import lbs, oqs
    from protocol import candidate, open_token, trace_submission, H
    tas = [escrow.TA(j) for j in range(5)]
    srv = protocol.Server([x.pk for x in tas], t=3, K=K)
    v = protocol.Client("meter-7"); srv.register(v.cid, v.ltpk); srv.round_key(1)
    leaked = {}; orig = srv.iss_open
    def spy(st, op):
        leaked.update(op); return orig(st, op)
    srv.iss_open = spy
    v.get_token(srv, 1)
    seed, epk_k, tsig = next(iter(leaked.values()))
    pk, sk = srv.round_keys[1]
    e_ = oqs.Signature(protocol.EPH); own = e_.generate_keypair()
    mu1 = candidate("meter-7", 1, seed, own, srv.ta_pks, 3, tsig)          # framer's own epk
    sub1 = (own, mu1, lbs.blind_sign_interactive(pk, sk, mu1), b"poison", e_.sign(b"1" + H(b"poison")))
    mu2 = candidate("meter-7", 1, seed, epk_k, srv.ta_pks, 3, tsig)        # victim's epk, no esk
    sub2 = (epk_k, mu2, lbs.blind_sign_interactive(pk, sk, mu2), b"poison", e_.sign(b"1" + H(b"poison")))
    res = {"frame_own_epk": {"accepted": srv.accept(1, sub1)[0], "traced_to": open_token(mu1, 1, tas, 3, srv.registry)},
           "frame_victim_epk": {"accepted": srv.accept(1, sub2)[0],
                                "escrow_alone_names": open_token(mu2, 1, tas, 3, srv.registry),
                                "traced_to": trace_submission(pk, 1, sub2, tas, 3, srv.registry)}}
    try:
        v.get_token(srv, 1); res["second_token_same_round"] = True
    except PermissionError:
        res["second_token_same_round"] = False
    # abandon-and-retry: learn j*, do not open, come back
    a = protocol.Client("meter-8"); srv.register(a.cid, a.ltpk)
    auth = a.lt.sign(a.cid.encode() + b"1")
    st, Ys = srv.iss_start(1, a.cid, auth)
    seeds = [__import__("secrets").token_bytes(32) for _ in range(K)]
    ephs = [oqs.Signature(protocol.EPH) for _ in range(K)]; epks = [e.generate_keypair() for e in ephs]
    escs = [protocol.escrow_of(sd, srv.ta_pks, 3)[1] for sd in seeds]
    tsigs = [a.lt.sign(protocol.trace_msg(1, protocol.rho_of(seeds[k]), H(epks[k]), escs[k])) for k in range(K)]
    mus = [candidate(a.cid, 1, seeds[k], epks[k], srv.ta_pks, 3, tsigs[k]) for k in range(K)]
    cs = [lbs.UserSession(pk, mus[k], lbs.XofSampler(seeds[k])).challenge(Ys[k]) for k in range(K)]
    sig_cs = a.lt.sign(a.cid.encode() + b"1" + b"".join(np.asarray(c, "<i8").tobytes() for c in cs))
    j = None
    while j is None:
        j = srv.iss_choose(st, cs, sig_cs)
        if j is None:
            st, Ys = srv.iss_start(1, a.cid, auth)
            cs = [lbs.UserSession(pk, mus[k], lbs.XofSampler(seeds[k])).challenge(Ys[k]) for k in range(K)]
            sig_cs = a.lt.sign(a.cid.encode() + b"1" + b"".join(np.asarray(c, "<i8").tobytes() for c in cs))
    try:
        srv.iss_start(1, a.cid, a.lt.sign(a.cid.encode() + b"1")); res["abandon_and_retry"] = "allowed"
    except PermissionError as ex:
        res["abandon_and_retry"] = f"refused ({ex}); banned={a.cid in srv.banned}"
    return res


if __name__ == "__main__":
    import os
    if os.environ.get("ONLY_TESTS"):
        print(regression_tests()); print([cheat_test(200, K) for K in (2, 4, 8)]); raise SystemExit
    out = {"regression": regression_tests()}
    print(out["regression"], flush=True)
    out["e2e"] = run()
    out["cheat"] = [cheat_test(200, K) for K in (2, 4, 8)]
    print(out["cheat"])
    json.dump(out, open("results/e2e.json", "w"), indent=1)
