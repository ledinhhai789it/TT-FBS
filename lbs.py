"""Lattice-based blind signature over R_q = Z_q[x]/(x^N+1), module version with an MLWE key,
three-move Fiat-Shamir with aborts in the style of Rueckert (ASIACRYPT 2010), uniform rejection sampling.

KeyGen : A in R_q^{k x l} (from seed), s1 in R^l, s2 in R^k ternary, S = A s1 + s2 in R_q^k
Signer : y = (y1, y2) <- [-Dy, Dy] ; Y = A y1 + y2                                   (commit)
User   : alpha = (a1, a2) <- [-Da, Da], beta <- [-Db, Db]^N
         Y' = Y + A a1 + a2 - S beta ; c' = H(Y', mu) ; c = c' - beta   (resample unless |c|_inf <= Db-1, |c|_1 <= B1)
Signer : reject c unless |c|_inf <= Db-1 and |c|_1 <= B1 ; z = y + s c, accept iff |z|_inf <= Dy - T
User   : z' = z + alpha, accept iff |z'|_inf <= Da - Dy                                (finalize, else open & restart)
Verify : |z'|_inf <= Da - Dy  and  c' == H(A z1' + z2' - S c', mu)

Parameters (k, l, q) = (6, 6, ~2^54) were chosen with params.py: core-SVP >= 164 bits classical,
>= 148 bits quantum (min of l_inf-MSIS forgery and MLWE key recovery).
The signer rejects challenges with ||c||_1 > B1, so ||s c||_inf <= B1 = T always holds and the signer's
abort depends only on z (never on the secret key).
Research prototype: not constant time.
"""
import hashlib, secrets
import numpy as np
import gmpy2

N, K_ROWS, L_COLS = 512, 6, 6
Q = 18014398509481951         # 54-bit prime
LOGQ = 54
KAPPA = 32
DB = 2048
B1 = (1 << 19) + (1 << 15)    # l1 bound on the challenge
T = B1                        # deterministic bound on ||s c||_inf
NTOT = N * (K_ROWS + L_COLS)
DY = 1 << 32                  # = 2^ceil(log2(NTOT*T))
DA = 1 << 47                  # = 2^ceil(log2(4*NTOT*DY))
BZ = DA - DY
SLOT = 15                     # bytes per packed coefficient (> 114 bits)


class XofSampler:
    """Deterministic CSPRNG-based sampler (SHAKE-256) so that a session can be opened from its seed."""
    def __init__(self, seed):
        self.seed, self.ctr = seed, 0

    def integers(self, lo, hi, size, dtype=np.int64):
        rng_ = hi - lo
        nbits = int(rng_ - 1).bit_length()
        nbytes = (nbits + 7) // 8
        cnt = int(np.prod(size)); out = np.empty(0, np.int64)
        while out.size < cnt:
            self.ctr += 1
            buf = hashlib.shake_256(b"smp" + self.seed + self.ctr.to_bytes(8, "little")).digest(2 * cnt * nbytes)
            b = np.frombuffer(buf, np.uint8).reshape(-1, nbytes).astype(np.uint64)
            v = np.zeros(b.shape[0], np.uint64)
            for k in range(nbytes):
                v |= b[:, k] << np.uint64(8 * k)
            v &= np.uint64((1 << nbits) - 1)
            v = v[v < np.uint64(rng_)].astype(np.int64)
            out = np.concatenate([out, v])
        return (out[:cnt] + lo).reshape(size)


class _SysRng:
    def integers(self, lo, hi, size, dtype=np.int64):
        return XofSampler(secrets.token_bytes(32)).integers(lo, hi, size, dtype)


def uniform_small(bound, shape, rng=None):
    return (rng or _SysRng()).integers(-bound, bound + 1, size=shape, dtype=np.int64)


# ---------------- ring arithmetic (Kronecker substitution with GMP) ----------------
def _pack(x):
    a = np.zeros((len(x), SLOT), np.uint8)
    a[:, :8] = np.ascontiguousarray(x, dtype="<u8").view(np.uint8).reshape(-1, 8)
    return gmpy2.mpz(int.from_bytes(a.tobytes(), "little"))


def _unpack(v, cnt):
    b = int(v).to_bytes(cnt * SLOT, "little")
    return np.array([int.from_bytes(b[i * SLOT:(i + 1) * SLOT], "little") for i in range(cnt)], dtype=object)


def _reduce(pos, neg):
    r = _unpack(pos, 2 * N) - _unpack(neg, 2 * N)
    return np.array(((r[:N] - r[N:]) % Q), dtype=np.int64)


def _small_packs(b):
    return _pack(np.where(b > 0, b, 0)), _pack(np.where(b < 0, -b, 0))


def matvec(Apk, x):
    """Apk: packed k x l matrix (list of lists of mpz); x: l small polynomials. Returns A x in R_q^k."""
    xs = [_small_packs(xj) for xj in x]
    out = []
    for row in Apk:
        pos = gmpy2.mpz(0); neg = gmpy2.mpz(0)
        for a, (bp, bn) in zip(row, xs):
            pos += a * bp; neg += a * bn
        out.append(_reduce(pos, neg))
    return np.array(out)


def vecscal(Spk, c):
    """Spk: packed vector of k ring elements; c: small polynomial. Returns S*c in R_q^k."""
    bp, bn = _small_packs(c)
    return np.array([_reduce(s * bp, s * bn) for s in Spk])


def polymul(a, b):
    bp, bn = _small_packs(b)
    A = _pack(a)
    return _reduce(A * bp, A * bn)


def challenge_digest(Yp, mu):
    """c~ = H_c(Y', mu): 32-byte digest, as in Dilithium. This is what the signature carries."""
    return hashlib.shake_256(b"LBS-c" + np.asarray(Yp, dtype="<i8").tobytes() + mu).digest(32)


def expand_challenge(ct):
    """c' = SampleInBall(c~): ternary polynomial of weight KAPPA."""
    h = hashlib.shake_256(b"LBS-cx" + ct).digest(16 * KAPPA)
    c = np.zeros(N, np.int64)
    pos, i = 0, 0
    while pos < KAPPA:
        if 4 * i + 4 > len(h):
            h = hashlib.shake_256(b"LBS-cx" + ct).digest(2 * len(h))
        v = int.from_bytes(h[4 * i:4 * i + 4], "little"); i += 1
        j, sgn = (v >> 1) % N, 1 - 2 * (v & 1)
        if c[j] == 0:
            c[j] = sgn; pos += 1
    return c


def hash_challenge(Yp, mu):
    return expand_challenge(challenge_digest(Yp, mu))


def expand_A(seed):
    A = []
    for i in range(K_ROWS):
        row = []
        for j in range(L_COLS):
            b = hashlib.shake_256(b"LBS-A" + seed + bytes([i, j])).digest(8 * N)
            row.append((np.frombuffer(b, dtype="<u8") % np.uint64(Q)).astype(np.int64))
        A.append(row)
    return A


def _ternary(shape):
    return np.array([secrets.randbelow(3) - 1 for _ in range(int(np.prod(shape)))], dtype=np.int64).reshape(shape)


def keygen():
    seed = secrets.token_bytes(32)
    A = expand_A(seed)
    Apk = [[_pack(a) for a in row] for row in A]
    s1, s2 = _ternary((L_COLS, N)), _ternary((K_ROWS, N))
    S = (matvec(Apk, s1) + s2) % Q
    pk = {"seed": seed, "Apk": Apk, "S": S, "Spk": [_pack(x) for x in S]}
    return pk, {"s1": s1, "s2": s2}


def _small_mul(s, c):
    r = np.convolve(s, c)
    r = np.concatenate([r, [0]])
    return r[:N] - r[N:]


class SignerSession:
    def __init__(self, pk, sk):
        self.pk, self.sk = pk, sk

    def commit(self):
        self.y1 = uniform_small(DY, (L_COLS, N))
        self.y2 = uniform_small(DY, (K_ROWS, N))
        return (matvec(self.pk["Apk"], self.y1) + self.y2) % Q

    def respond(self, c):
        """Returns z = (z1, z2) stacked as an (l+k) x N array, or None if the signer must abort."""
        if np.max(np.abs(c)) > DB - 1 or np.sum(np.abs(c)) > B1:
            raise ValueError("malformed challenge")
        z = []
        for s, y in zip(np.concatenate([self.sk["s1"], self.sk["s2"]]), np.concatenate([self.y1, self.y2])):
            sc = _small_mul(s, c)          # ||sc||_inf <= ||c||_1 <= T by construction
            zi = y + sc
            if np.max(np.abs(zi)) > DY - T:
                return None
            z.append(zi)
        return np.array(z)


class UserSession:
    def __init__(self, pk, mu, rng=None):
        self.pk, self.mu, self.rng = pk, mu, rng

    def challenge(self, Y):
        while True:
            self.alpha = uniform_small(DA, (L_COLS + K_ROWS, N), self.rng)
            self.beta = uniform_small(DB, N, self.rng)
            Yp = (Y + matvec(self.pk["Apk"], self.alpha[:L_COLS]) + self.alpha[L_COLS:]
                  - vecscal(self.pk["Spk"], self.beta)) % Q
            self.ct = challenge_digest(Yp, self.mu)
            self.cp = expand_challenge(self.ct)
            c = self.cp - self.beta
            if np.max(np.abs(c)) <= DB - 1 and np.sum(np.abs(c)) <= B1:
                return c

    def finalize(self, z):
        zp = z + self.alpha
        if np.max(np.abs(zp)) > BZ:
            return None
        sig = (self.ct, zp)                # (c~, z'): 32-byte digest + response
        assert verify(self.pk, self.mu, sig)
        return sig


def verify(pk, mu, sig):
    ct, zp = sig
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != 32:
        return False
    if zp.shape != (L_COLS + K_ROWS, N) or np.max(np.abs(zp)) > BZ:
        return False
    cp = expand_challenge(ct)
    W = (matvec(pk["Apk"], zp[:L_COLS]) + zp[L_COLS:] - vecscal(pk["Spk"], cp)) % Q
    return challenge_digest(W, mu) == ct


def encode_sig(sig):
    """Byte encoding: c~ (32 bytes) || z' packed with ceil(log2(2*BZ+1)) bits per coefficient."""
    ct, zp = sig
    bits = int(np.ceil(np.log2(2 * BZ + 1)))
    acc = 0
    for i, v in enumerate((zp.reshape(-1) + BZ).tolist()):
        acc |= int(v) << (bits * i)
    return bytes(ct) + acc.to_bytes((NTOT * bits + 7) // 8, "little")


def sig_bytes(sig=None):
    if sig is not None:
        return len(encode_sig(sig))
    bits = int(np.ceil(np.log2(2 * BZ + 1)))
    return 32 + (NTOT * bits + 7) // 8


def pk_bytes():
    return 32 + K_ROWS * N * LOGQ // 8


def blind_sign_interactive(pk, sk, mu, stats=None):
    while True:
        S_ = SignerSession(pk, sk)
        U = UserSession(pk, mu)
        Y = S_.commit()
        c = U.challenge(Y)
        z = S_.respond(c)
        if z is None:
            if stats is not None: stats["signer_abort"] = stats.get("signer_abort", 0) + 1
            continue
        sig = U.finalize(z)
        if sig is None:
            if stats is not None: stats["user_abort"] = stats.get("user_abort", 0) + 1
            continue
        return sig


if __name__ == "__main__":
    import time
    rng = np.random.default_rng(1)
    a = rng.integers(0, Q, N); b = rng.integers(-DA, DA, N)
    r = np.convolve(a.astype(object), b.astype(object)); r = np.concatenate([r, [0]])
    assert (polymul(a, b) == ((r[:N] - r[N:]) % Q).astype(np.int64)).all()
    pk, sk = keygen()
    st = {}
    t = time.time()
    for i in range(10):
        mu = secrets.token_bytes(64)
        sig = blind_sign_interactive(pk, sk, mu, st)
        assert verify(pk, mu, sig)
        assert not verify(pk, mu + b"x", sig)
    print("ok", (time.time() - t) / 10, st, "sig bytes", sig_bytes())
