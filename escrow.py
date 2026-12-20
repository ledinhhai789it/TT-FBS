"""Threshold identity escrow: Shamir (t-of-n) over GF(2^127-1), each share sealed to one tracing
authority (TA) with ML-KEM-768. Encapsulation is derandomised from a seed so that the issuer can
re-compute and check an opened candidate during cut-and-choose."""
import ctypes, hashlib, os, secrets
import oqs

P = (1 << 127) - 1
import sys
_lib = ctypes.CDLL(os.path.join(os.environ.get("OQS_INSTALL_PATH", os.path.expanduser("~/_oqs")), "lib",
                                "liboqs.dylib" if sys.platform == "darwin" else "liboqs.so"))
_ALG = "ML-KEM-768"
_k = oqs.KeyEncapsulation(_ALG)
CT_LEN, SS_LEN, PK_LEN = _k.details["length_ciphertext"], _k.details["length_shared_secret"], _k.details["length_public_key"]
_enc = _lib.OQS_KEM_ml_kem_768_encaps_derand
_enc.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]


def xof(label, seed, n):
    return hashlib.shake_256(label + seed).digest(n)


def encaps_derand(pk, seed32):
    ct, ss = ctypes.create_string_buffer(CT_LEN), ctypes.create_string_buffer(SS_LEN)
    assert _enc(ct, ss, pk, seed32) == 0
    return ct.raw, ss.raw


class TA:
    def __init__(self, idx):
        self.idx = idx
        self.kem = oqs.KeyEncapsulation(_ALG)
        self.pk = self.kem.generate_keypair()

    def open_share(self, ct, e):
        ss = self.kem.decap_secret(ct)
        return int.from_bytes(bytes(x ^ y for x, y in zip(e, xof(b"pad", ss, 16))), "big")


def shares(secret, t, n, seed):
    coef = [secret] + [int.from_bytes(xof(b"coef" + bytes([i]), seed, 16), "big") % P for i in range(1, t)]
    return [sum(c * pow(x, k, P) for k, c in enumerate(coef)) % P for x in range(1, n + 1)]


def combine(pts):
    s = 0
    for xj, yj in pts:
        num = den = 1
        for xm, _ in pts:
            if xm != xj:
                num = num * (-xm) % P; den = den * (xj - xm) % P
        s = (s + yj * num * pow(den, -1, P)) % P
    return s


def id_to_int(cid):
    return int.from_bytes(hashlib.sha256(b"id" + cid.encode()).digest()[:15], "big")


def make_escrow(secret, ta_pks, t, seed):
    """Returns escrow bytes: for each TA j, ct_j || (share_j XOR pad_j); secret < 2^127."""
    sh = shares(secret, t, len(ta_pks), seed)
    out = b""
    for j, pk in enumerate(ta_pks):
        ct, ss = encaps_derand(pk, xof(b"kem" + bytes([j]), seed, 32))
        e = bytes(x ^ y for x, y in zip(sh[j].to_bytes(16, "big"), xof(b"pad", ss, 16)))
        out += ct + e
    return out


def parse_escrow(blob, n):
    L = CT_LEN + 16
    return [(blob[j * L: j * L + CT_LEN], blob[j * L + CT_LEN:(j + 1) * L]) for j in range(n)]


def trace(blob, tas, t, who=None):
    """Any t TAs jointly recover the identity tag."""
    parts = parse_escrow(blob, len(tas))
    chosen = who or list(range(t))
    return combine([(j + 1, tas[j].open_share(*parts[j])) for j in chosen])


if __name__ == "__main__":
    tas = [TA(j) for j in range(5)]
    seed = secrets.token_bytes(32)
    blob = make_escrow(id_to_int("meter-7"), [x.pk for x in tas], 3, seed)
    assert blob == make_escrow(id_to_int("meter-7"), [x.pk for x in tas], 3, seed)
    assert trace(blob, tas, 3, [0, 2, 4]) == id_to_int("meter-7")
    assert trace(blob, tas, 3, [1, 2, 3]) == id_to_int("meter-7")
    print("escrow ok, bytes =", len(blob))
