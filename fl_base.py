"""Federated short-term load forecasting under Sybil poisoning, with and without one-token-per-round authentication.
Synthetic smart-meter data; linear autoregressive forecaster trained with FedAvg / coordinate median.
"""
import json, sys
import numpy as np

LAGS = 24


def make_data(n_clients, days=120, seed=0):
    rng = np.random.default_rng(seed)
    T = days * 24
    t = np.arange(T)
    hour, dow = t % 24, (t // 24) % 7
    temp = 28 + 4 * np.sin(2 * np.pi * (t - 14) / 24) + 2 * np.sin(2 * np.pi * t / (24 * 30)) + rng.normal(0, 0.5, T)
    data = []
    for i in range(n_clients):
        base = rng.uniform(0.3, 1.5)
        morning, evening = rng.uniform(0.2, 0.8), rng.uniform(0.5, 1.5)
        prof = (base + morning * np.exp(-((hour - rng.uniform(6, 8)) ** 2) / 2)
                + evening * np.exp(-((hour - rng.uniform(18, 21)) ** 2) / 3)
                + 0.04 * np.maximum(temp - 27, 0) * rng.uniform(0.5, 2)
                + 0.15 * (dow >= 5) * rng.uniform(0, 1))
        y = prof * (1 + rng.normal(0, 0.08, T))
        y = y / y[: int(0.8 * T)].mean()
        X = np.stack([y[k: T - LAGS + k] for k in range(LAGS)], 1)
        f = np.c_[X, np.sin(2 * np.pi * hour[LAGS:] / 24), np.cos(2 * np.pi * hour[LAGS:] / 24),
                  (dow[LAGS:] >= 5).astype(float), (temp[LAGS:] - 28) / 4, np.ones(T - LAGS)]
        tgt = y[LAGS:]
        s = int(0.8 * len(tgt))
        data.append((f[:s], tgt[:s], f[s:], tgt[s:]))
    return data


_UCI = None


def make_data_uci(n_clients, days=180, seed=0, path="uci_hourly_2014.npz"):
    """Real data: UCI ElectricityLoadDiagrams20112014 (Portuguese clients), hourly, last `days` days of 2014.
    Same feature layout as make_data, with the temperature column set to 0 (no weather data in the set)."""
    global _UCI
    if _UCI is None:
        z = np.load(path, allow_pickle=True); _UCI = z["X"]
    rng = np.random.default_rng(seed)
    cols = rng.choice(_UCI.shape[1], n_clients, replace=False)
    T = days * 24
    Y = _UCI[-T:, cols].astype(float)
    t0 = 365 * 24 - T                      # hour index within 2014 (Jan 1, 2014 was a Wednesday)
    t = np.arange(t0, t0 + T)
    hour, dow = t % 24, (t // 24 + 2) % 7  # 0 = Monday
    data = []
    for i in range(n_clients):
        y = Y[:, i]
        y = y / y[: int(0.8 * T)].mean()
        X = np.stack([y[k: T - LAGS + k] for k in range(LAGS)], 1)
        f = np.c_[X, np.sin(2 * np.pi * hour[LAGS:] / 24), np.cos(2 * np.pi * hour[LAGS:] / 24),
                  (dow[LAGS:] >= 5).astype(float), np.zeros(T - LAGS), np.ones(T - LAGS)]
        tgt = y[LAGS:]
        s = int(0.8 * len(tgt))
        data.append((f[:s], tgt[:s], f[s:], tgt[s:]))
    return data


LR = 0.05


def local_update(w, X, y, rng, epochs=1, lr=None, bs=32):
    lr = LR if lr is None else lr
    w = w.copy()
    idx = np.arange(len(y))
    for _ in range(epochs):
        rng.shuffle(idx)
        for b in range(0, len(idx), bs):
            j = idx[b: b + bs]
            g = X[j].T @ (X[j] @ w - y[j]) / len(j)
            w -= lr * g
    return w


def aggregate(ws, rule):
    W = np.stack(ws)
    return W.mean(0) if rule == "fedavg" else np.median(W, 0)


def evaluate(w, data):
    err, ape, bias = [], [], []
    for _, _, Xt, yt in data:
        p = Xt @ w
        m = np.abs(yt) > 1e-3                 # skip zero readings in MAPE
        err.append((p - yt) ** 2); ape.append(np.abs(p - yt)[m] / np.abs(yt[m]))
        bias.append(p.mean() / yt.mean() - 1)
    return (float(np.sqrt(np.concatenate(err).mean())), float(100 * np.concatenate(ape).mean()),
            float(100 * np.mean(bias)))


def run(n_honest=50, n_mal=3, sybils_per_mal=0, auth=False, rule="fedavg", rounds=40, scale=5.0, seed=0, attack="flip"):
    rng = np.random.default_rng(seed + 1)
    data = make_data(n_honest + n_mal, seed=seed)
    honest, mal = data[:n_honest], data[n_honest:]
    w = np.zeros(data[0][0].shape[1])
    hist = []
    for r in range(rounds):
        ws = [local_update(w, X, y, rng) for X, y, _, _ in honest]
        # each compromised meter crafts a sign-flipped, boosted update from its own data
        per_mal = 1 if auth else 1 + sybils_per_mal   # authentication caps one token per registered meter per round
        for X, y, _, _ in mal:
            if attack == "flip":   # untargeted: boosted sign-flipped update
                wl = local_update(w, X, y, rng)
                for _ in range(per_mal):
                    ws.append(w - scale * (wl - w) + rng.normal(0, 0.01, w.shape))
            else:                  # targeted: train on inflated labels (+50%) to bias the demand forecast
                wl = local_update(w, X, 1.5 * y, rng)
                for _ in range(per_mal):
                    ws.append(wl + rng.normal(0, 0.001, w.shape))
        w = aggregate(ws, rule)
        hist.append(evaluate(w, honest))
    return hist


if __name__ == "__main__":
    out = {}
    S_LIST = [0, 5, 10, 20, 40]
    for attack in ("flip", "inflate"):
        for rule in ("fedavg", "median"):
            for auth in (False, True):
                for S in S_LIST:
                    if auth and S > 0:      # with authentication, extra Sybils are rejected -> identical to S=0
                        out[f"{attack}|{rule}|auth|{S}"] = out[f"{attack}|{rule}|auth|0"]; continue
                    if auth:
                        rs = [run(sybils_per_mal=40, auth=True, rule=rule, seed=s, attack=attack)[-1] for s in range(5)]
                    else:
                        rs = [run(sybils_per_mal=S, auth=False, rule=rule, seed=s, attack=attack)[-1] for s in range(5)]
                    a = np.array(rs)
                    key = f"{attack}|{rule}|{'auth' if auth else 'noauth'}|{S}"
                    out[key] = {"rmse": [float(a[:,0].mean()), float(a[:,0].std())],
                                "mape": [float(a[:,1].mean()), float(a[:,1].std())],
                                "bias": [float(a[:,2].mean()), float(a[:,2].std())]}
                    print(key, out[key], flush=True)
    a = np.array([run(n_mal=0, seed=s)[-1] for s in range(5)])
    out["clean"] = {"rmse": [float(a[:,0].mean()), float(a[:,0].std())], "mape": [float(a[:,1].mean()), float(a[:,1].std())],
                    "bias": [float(a[:,2].mean()), float(a[:,2].std())]}
    print("clean", out["clean"])
    curves = {}
    for rule in ("fedavg", "median"):
        for auth in (False, True):
            curves[f"{rule}|{auth}"] = [h[2] for h in run(sybils_per_mal=20, auth=auth, rule=rule, seed=0, attack="inflate")]
    curves["clean"] = [h[2] for h in run(n_mal=0, seed=0)]
    out["curves_inflate_S20_bias"] = curves
    json.dump(out, open("results/fl.json", "w"), indent=1)
