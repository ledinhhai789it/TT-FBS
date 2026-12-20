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
    hon_sub = hon_drop = 0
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
            hon = np.array([i < n_honest for i in ids])
            hon_sub += int(hon.sum()); hon_drop += int((flag & hon).sum())
            W = W[~flag]
        w = W.mean(0) if defense != "median" else np.median(W, 0)
        hist.append(evaluate(w, data[:n_honest]))
    return {"bias": [h[2] for h in hist], "mape": [h[1] for h in hist], "false_traces": false_traces,
            "banned_mal": sum(1 for i in banned if i >= n_honest), "last_ban": max(ban_round.values()) if ban_round else None,
            "honest_dropped_pct": 100.0 * hon_drop / hon_sub if hon_sub else None}


def summary(runs):
    fb = [np.mean(x["bias"][-10:]) for x in runs]; fm = [np.mean(x["mape"][-10:]) for x in runs]
    hd = [x["honest_dropped_pct"] for x in runs if x["honest_dropped_pct"] is not None]
    return {"final_bias": [float(np.mean(fb)), float(np.std(fb))], "final_mape": [float(np.mean(fm)), float(np.std(fm))],
            "false_traces": int(sum(x["false_traces"] for x in runs)), "banned_mal": [x["banned_mal"] for x in runs],
            "last_ban": [x["last_ban"] for x in runs], "honest_dropped_pct": float(np.mean(hd)) if hd else None,
            "bias_curve": np.mean([x["bias"] for x in runs], 0).tolist()}


if __name__ == "__main__":
    # Thresholds are tuned on seeds 10..19 and reported on seeds 0..9 (disjoint client draws).
    TD = float(os.environ.get("TAU_DROP", "0.06"))
    TUNE = range(10, 20); EVAL = range(0, 10)
    out = {"tune_seeds": list(TUNE), "eval_seeds": list(EVAL), "tau_drop": TD}
    tune = {}
    for tau in [float(v) for v in os.environ.get("TAU_LIST", "0.06,0.2,0.5,1.0,1.5").split(",")]:
        tune[tau] = {k: v for k, v in summary([run("trace", tau=TD, tau_trace=tau, seed=s) for s in TUNE]).items() if k != "bias_curve"}
        print("tune", tau, tune[tau], flush=True)
    out["tuning"] = tune
    ok = [t for t in tune if tune[t]["false_traces"] == 0]
    TT = min(ok) if ok else max(tune)          # smallest threshold with no honest client traced on the tuning seeds
    out["tau_trace"] = TT
    print("chosen tau_trace", TT, flush=True)
    ev = {}
    for d in ("clean", "none", "median", "filter", "trace"):
        ev[d] = summary([run(d, seed=s, tau=TD, tau_trace=TT) for s in EVAL])
        print(d, {k: v for k, v in ev[d].items() if k != "bias_curve"}, flush=True)
    for d in ("none", "filter", "trace"):
        ev["stealthy_" + d] = summary([run(d, seed=s, tau=TD, tau_trace=TT, p_aggr=0.0) for s in EVAL])
        print("stealthy", d, {k: v for k, v in ev["stealthy_" + d].items() if k != "bias_curve"}, flush=True)
    out["eval"] = ev
    sens = {}
    for tau in tune:
        sens[tau] = {k: v for k, v in summary([run("trace", tau=TD, tau_trace=tau, seed=s) for s in EVAL]).items() if k != "bias_curve"}
    out["eval_sensitivity"] = sens
    json.dump(out, open("results/fl_trace_uci_v2.json", "w"), indent=1)
