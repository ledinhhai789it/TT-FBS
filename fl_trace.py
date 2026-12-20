"""Accountable anonymity in federated load forecasting: detection + threshold tracing + banning.
Crypto is abstracted here (validated separately in e2e.py); each meter holds one token per round."""
import json
import numpy as np
import os
from fl_base import make_data, make_data_uci, local_update, evaluate
DATA = os.environ.get("DATA", "synthetic")
if DATA == "uci":
    import fl_base; fl_base.LR = float(os.environ.get("LR", "0.01"))


def detect(W, tau):
    med = np.median(W, 0)
    d = np.linalg.norm(W - med, axis=1)
    return d / (np.median(d) + 1e-12) > tau


DETECTOR = os.environ.get("DETECTOR", "dist")
STEALTH = float(os.environ.get("STEALTH", "1.10"))


def detect_ref(W, Xr, thr):
    """Reference-set detector: relative forecast inflation of each update on a small reference set
    held by the aggregator (e.g., public or feeder-level data), compared with the median model."""
    base = (Xr @ np.median(W, 0)).mean()
    return (Xr @ W.T).mean(0) / base - 1 > thr


def run(defense, n_honest=60, n_mal=10, rounds=60, tau=3.0, tau_trace=6.0, p_aggr=0.1, seed=0, n_ref=10):
    rng = np.random.default_rng(seed + 7)
    alld = (make_data_uci if DATA == "uci" else make_data)(n_honest + n_mal + (n_ref if DETECTOR == "ref" else 0), seed=seed)
    data = alld[:n_honest + n_mal]
    Xr = np.concatenate([d[0] for d in alld[n_honest + n_mal:]]) if DETECTOR == "ref" else None
    w = np.zeros(data[0][0].shape[1])
    banned, hist, false_traces, ban_round = set(), [], 0, {}
    for r in range(rounds):
        ids, ws = [], []
        for i, (X, y, _, _) in enumerate(data):
            if i in banned:
                continue
            if i < n_honest:
                ws.append(local_update(w, X, y, rng))
            elif defense == "clean":
                continue
            else:
                if rng.random() < p_aggr:      # occasional aggressive round (boosted, strongly inflated)
                    wl = local_update(w, X, 1.5 * y, rng); ws.append(w + rng.uniform(2, 4) * (wl - w))
                else:                          # stealthy round: mildly inflated labels, no boosting
                    ws.append(local_update(w, X, STEALTH * y, rng))
            ids.append(i)
        W = np.stack(ws)
        if defense in ("filter", "trace", "identified"):
            if DETECTOR == "ref":
                flag, strong = detect_ref(W, Xr, tau), detect_ref(W, Xr, tau_trace)
            else:
                flag, strong = detect(W, tau), detect(W, tau_trace)
            if defense in ("trace", "identified"):
                for i, f in zip(ids, strong):
                    if f:
                        banned.add(i); ban_round.setdefault(i, r)
                        false_traces += i < n_honest
            W = W[~flag]
        w = W.mean(0) if defense != "median" else np.median(W, 0)
        hist.append(evaluate(w, data[:n_honest]))
    return {"bias": [h[2] for h in hist], "mape": [h[1] for h in hist], "false_traces": false_traces,
            "banned_mal": sum(1 for i in banned if i >= n_honest), "last_ban": max(ban_round.values()) if ban_round else None}


if __name__ == "__main__":
    out = {}
    TT = float(os.environ.get("TAU_TRACE", "6"))
    TD = float(os.environ.get("TAU_DROP", "3"))
    NS = int(os.environ.get("SEEDS", "10"))
    for d in ("clean", "none", "median", "filter", "trace"):
        runs = [run(d, seed=s, tau=TD, tau_trace=TT) for s in range(NS)]
        out[d] = {"bias_curve": np.mean([x["bias"] for x in runs], 0).tolist(),
                  "final_bias": [float(np.mean([np.mean(x["bias"][-10:]) for x in runs])), float(np.std([np.mean(x["bias"][-10:]) for x in runs]))],
                  "final_mape": [float(np.mean([np.mean(x["mape"][-10:]) for x in runs])), float(np.std([np.mean(x["mape"][-10:]) for x in runs]))],
                  "false_traces": int(sum(x["false_traces"] for x in runs)),
                  "banned_mal": [x["banned_mal"] for x in runs], "last_ban": [x["last_ban"] for x in runs]}
        print(d, {k: v for k, v in out[d].items() if k != "bias_curve"}, flush=True)
    # sensitivity to detection threshold
    sens = {}
    for tau in [float(v) for v in os.environ.get("TAU_LIST", "3,4,6,8,12").split(",")]:
        runs = [run("trace", tau=TD, tau_trace=tau, seed=s) for s in range(NS)]
        sens[tau] = {"final_bias": float(np.mean([np.mean(x["bias"][-10:]) for x in runs])),
                     "last_ban": [x["last_ban"] for x in runs],
                     "false_traces": int(sum(x["false_traces"] for x in runs)),
                     "banned_mal": float(np.mean([x["banned_mal"] for x in runs]))}
        print("tau", tau, sens[tau], flush=True)
    out["tau_sensitivity"] = sens
    # attackers that never exceed the trace threshold (always stealthy)
    stealth = {}
    for d in ("none", "filter", "trace"):
        runs = [run(d, seed=s, tau=TD, tau_trace=TT, p_aggr=0.0) for s in range(NS)]
        fb = [np.mean(x["bias"][-10:]) for x in runs]
        stealth[d] = {"final_bias": [float(np.mean(fb)), float(np.std(fb))], "banned_mal": [x["banned_mal"] for x in runs]}
        print("always-stealthy", d, stealth[d], flush=True)
    out["always_stealthy"] = stealth
    json.dump(out, open(f"results/fl_trace_{DATA}.json", "w"), indent=1)
