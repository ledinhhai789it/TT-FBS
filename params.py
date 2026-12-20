"""Parameter selection and core-SVP security estimation for the lattice blind signature.
Core-SVP: BKZ block size b costs 2^(0.292 b) classically and 2^(0.265 b) quantumly.

Key: b = A s1 + s2 (MLWE), A in R_q^{k x l}, s1, s2 ternary, ring degree d = 512.
Rejection bound: the signer rejects challenges with ||c||_1 > B1, so ||s c||_inf <= B1 = T deterministically
(the abort probability is independent of the secret).
Forgery (MSIS, l_inf): find x != 0 with [A | I | b] x = 0 mod q, ||x||_inf <= 2*BZ.  We use the l_inf heuristic of
Dilithium: BKZ-b on a w-column sublattice returns a vector of l2 length L = delta^w q^(n/w) (we require L < q, so
that it is not a trivial q-vector), whose w coordinates are taken Gaussian; its l_inf norm is L*sqrt(2 ln 2w)/sqrt(w).
Key recovery (MLWE): primal uSVP attack (ADPS16 condition)."""
import math, json

D = 512
B1 = (1 << 19) + (1 << 15)          # l1 bound on the blinded challenge (honest rejection rate ~1%)


def delta(b):
    return ((math.pi * b) ** (1 / b) * b / (2 * math.pi * math.e)) ** (1 / (2 * (b - 1)))


def msis_linf_blocksize(n_rows, m_cols, logq, beta_inf):
    for b in range(60, 2000):
        ld = math.log2(delta(b))
        for w in range(n_rows, m_cols + 1, 8):
            L = w * ld + n_rows * logq / w
            if L < logq and L + 0.5 * math.log2(2 * math.log(2 * w)) - 0.5 * math.log2(w) <= math.log2(beta_inf):
                return b
    return 2000


def mlwe_blocksize(n, m_max, logq, sigma):
    """Primal uSVP (ADPS16): smallest b with sigma*sqrt(b) <= delta^(2b-d-1) * q^(m/d), d = n+m+1."""
    for b in range(60, 2000):
        ld = math.log2(delta(b))
        for m in range(64, m_max + 1, 32):
            d = n + m + 1
            if math.log2(sigma) + 0.5 * math.log2(b) <= (2 * b - d - 1) * ld + m * logq / d:
                return b
    return 2000


def derive(k, l, logq, Db=2048):
    T = B1
    ntot = D * (k + l)
    Dy = 2 ** math.ceil(math.log2(ntot * T))
    Da = 2 ** math.ceil(math.log2(4 * ntot * Dy))
    BZ = Da - Dy
    b_sis = msis_linf_blocksize(k * D, ntot + D, logq, 2 * BZ)
    b_lwe = mlwe_blocksize(l * D, k * D, logq, math.sqrt(2 / 3))
    b = min(b_sis, b_lwe)
    bits_z = math.ceil(math.log2(2 * BZ + 1))
    return {"k": k, "l": l, "logq": logq, "T": T, "Dy": Dy, "Da": Da, "BZ": BZ,
            "acc_signer": math.exp(-ntot * T / Dy), "acc_user": math.exp(-ntot * Dy / Da),
            "b_msis": b_sis, "b_mlwe": b_lwe, "classical": round(0.292 * b), "quantum": round(0.265 * b),
            "sig_bytes": 32 + ntot * bits_z // 8, "pk_bytes": 32 + k * D * logq // 8}


if __name__ == "__main__":
    out = []
    for k, l, logq in [(4, 4, 54), (6, 5, 54), (6, 6, 54), (7, 6, 54), (7, 7, 54)]:
        p = derive(k, l, logq); out.append(p)
        print(k, l, logq, p["b_msis"], p["b_mlwe"], p["classical"], p["quantum"], p["sig_bytes"], p["pk_bytes"],
              round(p["acc_signer"], 2), round(p["acc_user"], 2), flush=True)
    json.dump({"candidates": out}, open("results/params.json", "w"), indent=1)
