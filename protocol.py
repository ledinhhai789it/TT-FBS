"""TT-FBS: threshold-traceable fair blind signatures for accountable anonymous federated learning.

Round key: the issuer publishes a fresh lattice blind-signature key pk_r per round (partial
blindness by key rotation; pk_r is logged so that all clients see the same key).

Issuance (authenticated, cut-and-choose with K candidates):
 1 C->S  id, r, Sig_ltk(id||r)
 2 S->C  Y_1..Y_K                         (K signer commitments)
 3 C->S  c_1..c_K, Sig_ltk(id||r||c_1..c_K)   each candidate k derived from a secret seed_k:
          mu_k = rho_k || H(epk_k) || Esc_k || Enc(id || Sig_ltk(trace|r|rho_k|H(epk_k)|H(Esc_k)))
 4 S     computes z_k for ALL k; j* is drawn uniformly among the sessions that did not abort
         (if all abort: restart from step 1). There is no re-challenge, so the client cannot swap
         the message of session j* after learning j*.
 5 S->C  j* (from now on (id, r) is "pending": a client that abandons the issuance and comes back is
         banned, so it cannot retry until j* hits a candidate of its choice);
         C->S (seed_k, epk_k, tracesig_k) for k != j* ; S checks every opened candidate
 6 S     records "id has a round-r token", then sends z_{j*}
 7 C     sig = (c~, z') with c~ the 32-byte challenge digest; on a user abort, C opens j*, S checks the abort and the escrow of j* (as in 5)
         and only then clears the record
Submission (anonymous): r, epk, mu, sig, Delta, pi = ML-DSA(esk, r||H(Delta))
Tracing: on a flagged update, the TAs receive the whole submission, check token, H(epk) and pi
(trace_submission), and only then t-of-n TAs decrypt their shares in Escrow(mu) -> id -> ban.
"""
import hashlib, secrets, time
import numpy as np
import oqs
import lbs, escrow

H = lambda b: hashlib.sha256(b).digest()
EPH = "ML-DSA-44"


ESC_LEN = 5 * (escrow.CT_LEN + 16)
SIZES = {"Y": lbs.K_ROWS * lbs.N * lbs.LOGQ // 8, "c": lbs.N * 12 // 8,
         "z": lbs.NTOT * int(np.ceil(np.log2(2 * (lbs.DY - lbs.T) + 1))) // 8}


def rho_of(seed):
    return escrow.xof(b"rho", seed, 32)


def trace_msg(r, rho, h_epk, esc):
    """The identity signature binds the round, rho, the token's ephemeral key and the escrow, so a signature
    leaked by an opened candidate cannot be reused in another token (non-frameability)."""
    return b"trace|" + str(r).encode() + b"|" + rho + h_epk + H(esc)


def escrow_of(seed, ta_pks, t):
    kesc = int.from_bytes(escrow.xof(b"kesc", seed, 16), "big") % escrow.P
    return kesc, escrow.make_escrow(kesc, ta_pks, t, seed)


def candidate(cid, r, seed, epk, ta_pks, t, tsig, forge_id=None):
    """mu = rho || H(epk) || Escrow_TA(k_esc) || Enc_{k_esc}(id || Sig_ltk(trace|r|rho)).
    The identity is bound to the client's long-term signature, so a cheater cannot frame another meter."""
    rho = rho_of(seed)
    kesc, esc = escrow_of(seed, ta_pks, t)
    payload = (forge_id or cid).encode().ljust(16, b"\0") + tsig
    pad = escrow.xof(b"pay" + kesc.to_bytes(16, "big"), b"", len(payload))
    return rho + H(epk) + esc + bytes(a ^ b for a, b in zip(payload, pad))


def open_token(mu, r, tas, t, registry, who=None):
    """Threshold tracing: t TAs recover k_esc, decrypt (id, sig) and check sig under id's registered key.
    Returns the identity, or None if the token is unattributable (a cut-and-choose cheat that slipped through)."""
    kesc = escrow.trace(mu[64:64 + ESC_LEN], tas, t, who)
    c = mu[64 + ESC_LEN:]
    payload = bytes(a ^ b for a, b in zip(c, escrow.xof(b"pay" + kesc.to_bytes(16, "big"), b"", len(c))))
    cid, tsig = payload[:16].rstrip(b"\0").decode(errors="replace"), payload[16:]
    if cid in registry and oqs.Signature("ML-DSA-44").verify(trace_msg(r, mu[:32], mu[32:64], mu[64:64 + ESC_LEN]), tsig, registry[cid]):
        return cid
    return None


def trace_submission(round_pk, r, sub, tas, t, registry, who=None):
    """What the authorities run on a flagged update: verify the full submission (token under the round key,
    mu bound to epk, pi under epk) before opening the escrow. Without this check a malicious aggregator could
    rebuild a victim's opened candidate (same epk), sign it with the round key and have it traced."""
    epk, mu, sig, delta_b, pi = sub
    if not lbs.verify(round_pk, mu, sig) or mu[32:64] != H(epk):
        return None
    if not oqs.Signature(EPH).verify(str(r).encode() + H(delta_b), pi, epk):
        return None
    return open_token(mu, r, tas, t, registry, who)


class Server:
    def __init__(self, ta_pks, t, K=8, rng=None):
        self.ta_pks, self.t, self.K = ta_pks, t, K
        self.registry, self.banned = {}, set()
        self.round_keys, self.issued, self.nullifiers = {}, {}, {}
        self.pending = {}                              # (r -> ids) that have seen j* but not finished
        self.ver = oqs.Signature(EPH)
        self.lver = oqs.Signature("ML-DSA-44")
        self.timer = {"issue": 0.0, "accept": 0.0}
        self.evidence = []

    def register(self, cid, ltpk):
        self.registry[cid] = ltpk

    def round_key(self, r):
        if r not in self.round_keys:
            self.round_keys[r] = lbs.keygen()
        return self.round_keys[r][0]

    # --- issuance ---
    def iss_start(self, r, cid, auth):
        t0 = time.perf_counter()
        if cid not in self.registry or cid in self.banned:
            raise PermissionError("not registered or banned")
        if not self.lver.verify(cid.encode() + str(r).encode(), auth, self.registry[cid]):
            raise PermissionError("bad auth")
        if cid in self.issued.setdefault(r, set()):
            raise PermissionError("already issued")
        if cid in self.pending.setdefault(r, set()):   # abandoned an issuance after learning j*
            self.banned.add(cid); self.evidence.append((cid, r, "abandoned"))
            raise PermissionError("abandoned issuance after j* was revealed")
        pk, sk = self.round_keys[r]
        sess = [lbs.SignerSession(pk, sk) for _ in range(self.K)]
        Ys = [s.commit() for s in sess]
        st = {"cid": cid, "r": r, "sess": sess, "Ys": Ys}
        self.timer["issue"] += time.perf_counter() - t0
        return st, Ys

    def iss_choose(self, st, cs, sig_cs):
        """Responds to all K sessions first; j* is uniform among the non-aborting ones. Returns None if all aborted."""
        t0 = time.perf_counter()
        msg = st["cid"].encode() + str(st["r"]).encode() + b"".join(np.asarray(c, "<i8").tobytes() for c in cs)
        if not self.lver.verify(msg, sig_cs, self.registry[st["cid"]]):
            raise PermissionError("bad challenge signature")
        zs = [s_.respond(c) for s_, c in zip(st["sess"], cs)]
        ok = [k for k, z in enumerate(zs) if z is not None]
        self.timer["issue"] += time.perf_counter() - t0
        if not ok:
            return None
        st["cs"], st["j"], st["z"] = cs, ok[secrets.randbelow(len(ok))], None
        st["z"] = zs[st["j"]]
        self.pending.setdefault(st["r"], set()).add(st["cid"])   # recorded BEFORE j* leaves the server
        return st["j"]

    def iss_open(self, st, openings):
        """openings: {k: (seed_k, epk_k, tracesig_k)} for k != j. Returns z_j or raises on cheating."""
        t0 = time.perf_counter()
        pk = self.round_keys[st["r"]][0]
        assert len(openings) == self.K - 1 and st["j"] not in openings
        for k, (seed, epk, tsig) in openings.items():
            _, esc = escrow_of(seed, self.ta_pks, self.t)
            if not self.lver.verify(trace_msg(st["r"], rho_of(seed), H(epk), esc), tsig, self.registry[st["cid"]]):
                self.banned.add(st["cid"]); raise PermissionError("bad trace signature")
            mu = candidate(st["cid"], st["r"], seed, epk, self.ta_pks, self.t, tsig)
            U = lbs.UserSession(pk, mu, lbs.XofSampler(seed))
            if not np.array_equal(U.challenge(st["Ys"][k]), st["cs"][k]):
                self.banned.add(st["cid"]); self.evidence.append((st["cid"], st["r"], k))
                self.timer["issue"] += time.perf_counter() - t0
                raise PermissionError("cheating detected in cut-and-choose")
        self.issued[st["r"]].add(st["cid"])          # recorded BEFORE z leaves the server
        self.pending[st["r"]].discard(st["cid"])
        self.timer["issue"] += time.perf_counter() - t0
        return st["z"]

    def iss_abort_proof(self, st, seed, epk, tsig, z):
        """User abort: the client opens candidate j; the server checks that z + alpha really exceeds the
        bound. Only then is the round-r record cleared so that the client may restart."""
        t0 = time.perf_counter()
        pk = self.round_keys[st["r"]][0]
        _, esc = escrow_of(seed, self.ta_pks, self.t)
        tsig_ok = self.lver.verify(trace_msg(st["r"], rho_of(seed), H(epk), esc), tsig, self.registry[st["cid"]])
        mu = candidate(st["cid"], st["r"], seed, epk, self.ta_pks, self.t, tsig)
        U = lbs.UserSession(pk, mu, lbs.XofSampler(seed))
        c = U.challenge(st["Ys"][st["j"]])
        ok = tsig_ok and np.array_equal(c, st["cs"][st["j"]]) and np.max(np.abs(z + U.alpha)) > lbs.BZ
        self.timer["issue"] += time.perf_counter() - t0
        if not ok:
            self.banned.add(st["cid"])
            raise PermissionError("invalid abort")
        self.issued[st["r"]].discard(st["cid"])
        self.aborts = getattr(self, "aborts", 0) + 1

    # --- submission ---
    def accept(self, r, sub):
        t0 = time.perf_counter()
        epk, mu, sig, delta_b, pi = sub
        ok, why = True, "ok"
        if not lbs.verify(self.round_keys[r][0], mu, sig):
            ok, why = False, "bad token"
        elif mu[32:64] != H(epk):
            ok, why = False, "token not bound to epk"
        elif not self.ver.verify(str(r).encode() + H(delta_b), pi, epk):
            ok, why = False, "bad update sig"
        elif H(mu) in self.nullifiers.setdefault(r, set()):
            ok, why = False, "replay"
        if ok:
            self.nullifiers[r].add(H(mu))
        self.timer["accept"] += time.perf_counter() - t0
        return ok, why


class Client:
    def __init__(self, cid, cheat=False):
        self.cid, self.cheat = cid, cheat
        self.lt = oqs.Signature("ML-DSA-44"); self.ltpk = self.lt.generate_keypair()
        self.timer = 0.0
        self.bytes = 0

    def get_token(self, srv, r):
        pk = srv.round_key(r)
        K = srv.K
        Yb, cb, zb = SIZES["Y"], SIZES["c"], SIZES["z"]
        while True:
            t0 = time.perf_counter()
            auth = self.lt.sign(self.cid.encode() + str(r).encode())
            self.timer += time.perf_counter() - t0
            st, Ys = srv.iss_start(r, self.cid, auth)
            self.bytes += 2420 + K * Yb
            t0 = time.perf_counter()
            seeds = [secrets.token_bytes(32) for _ in range(K)]
            ephs = [oqs.Signature(EPH) for _ in range(K)]
            epks = [e.generate_keypair() for e in ephs]
            # a cheating client hides a wrong identity in one candidate, hoping it is the one signed
            bad = secrets.randbelow(K) if self.cheat else -1
            escs = [escrow_of(sd, srv.ta_pks, srv.t)[1] for sd in seeds]
            tsigs = [self.lt.sign(trace_msg(r, rho_of(seeds[k]), H(epks[k]), escs[k])) for k in range(K)]
            mus = [candidate(self.cid, r, seeds[k], epks[k], srv.ta_pks, srv.t, tsigs[k],
                             forge_id=("meter-0" if k == bad else None)) for k in range(K)]
            Us = [lbs.UserSession(pk, mus[k], lbs.XofSampler(seeds[k])) for k in range(K)]
            cs = [Us[k].challenge(Ys[k]) for k in range(K)]
            sig_cs = self.lt.sign(self.cid.encode() + str(r).encode() + b"".join(np.asarray(c, "<i8").tobytes() for c in cs))
            self.timer += time.perf_counter() - t0
            self.bytes += K * cb + 2420
            j = srv.iss_choose(st, cs, sig_cs)
            if j is None:                      # all K signer sessions aborted: restart issuance
                continue
            self.bytes += (K - 1) * (32 + 1312 + 2420)
            z = srv.iss_open(st, {k: (seeds[k], epks[k], tsigs[k]) for k in range(K) if k != j})
            self.bytes += zb
            t0 = time.perf_counter()
            sig = Us[j].finalize(z)
            self.timer += time.perf_counter() - t0
            if sig is None:                    # user abort: candidate j is opened, restart
                self.bytes += 32 + 1312 + 2420
                srv.iss_abort_proof(st, seeds[j], epks[j], tsigs[j], z)
                continue
            self.token = (epks[j], ephs[j], mus[j], sig)
            self.cheated_through = (j == bad)
            return self.token

    def submit(self, r, delta_b):
        t0 = time.perf_counter()
        epk, eph, mu, sig = self.token
        pi = eph.sign(str(r).encode() + H(delta_b))
        self.timer += time.perf_counter() - t0
        return (epk, mu, sig, delta_b, pi)


if __name__ == "__main__":
    tas = [escrow.TA(j) for j in range(5)]
    srv = Server([x.pk for x in tas], t=3, K=8)
    cs = [Client(f"meter-{i}") for i in range(4)]
    for c in cs: srv.register(c.cid, c.ltpk)
    r = 1; srv.round_key(r)
    subs = []
    for c in cs:
        c.get_token(srv, r); subs.append(c.submit(r, b"delta" + c.cid.encode()))
    print([srv.accept(r, s) for s in subs])
    print("replay:", srv.accept(r, subs[0]))
    e, mu, sig, d, pi = subs[1]
    print("tampered:", srv.accept(r, (e, mu, sig, d + b"x", pi)))
    try:
        cs[0].get_token(srv, r)
    except PermissionError as ex:
        print("double issuance:", ex)
    print("traced:", open_token(subs[2][1], r, tas, 3, srv.registry, [0, 3, 4]))
    ch = Client("meter-9", cheat=True); srv.register(ch.cid, ch.ltpk)
    res = {"caught": 0, "through": 0, "framed": 0}
    for k in range(40):
        srv2 = Server([x.pk for x in tas], 3, 4); srv2.registry = dict(srv.registry); srv2.round_key(1)
        try:
            ch.get_token(srv2, 1)
        except PermissionError:
            res["caught"] += 1; continue
        res["through"] += 1
        if ch.cheated_through:
            res["framed"] += open_token(ch.token[2], 1, tas, 3, srv.registry) is not None
    print("cheater:", res)
