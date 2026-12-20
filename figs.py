import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({"font.size": 9, "font.family": "serif"})
fl = json.load(open("results/fl_trace_uci.json"))
b = json.load(open("results/bench.json"))
e = json.load(open("results/e2e.json"))

fig, ax = plt.subplots(figsize=(3.4, 2.9))
sty = {"none": ("Anonymous, FedAvg", "#c0392b", "-"), "median": ("Anonymous, median", "#e67e22", "-"),
       "filter": ("Anonymous, drop outliers", "#8e44ad", "-"), "trace": ("TT-FBS (drop + trace + ban)", "#2c3e50", "-"),
       "clean": ("No attacker", "gray", ":")}
for k, (lab, c, ls) in sty.items():
    y = np.array(fl[k]["bias_curve"])
    y = np.convolve(y, np.ones(5) / 5, mode="valid")
    ax.plot(np.arange(len(y)) + 5, y, label=lab, color=c, ls=ls, lw=1.3)
ax.set_xlabel("Training round"); ax.set_ylabel("Forecast bias (%), 5-round avg.")
ax.legend(fontsize=6.5, frameon=False, ncol=2, loc="lower center", bbox_to_anchor=(0.5, 1.0)); fig.tight_layout()
fig.savefig("figs/bias.pdf"); fig.savefig("figs/bias.png", dpi=150)

fig, ax = plt.subplots(figsize=(3.4, 2.4))
Ks = [2, 4, 8, 16]
kb = [b["K"][str(K)]["issuance_bytes"] / 1024 for K in Ks]
ax.plot(Ks, kb, "o-", color="#2c3e50", ms=4, label="Issuance traffic (KiB)")
ax.plot(Ks, [b["K"][str(K)]["server_issue_ms"] for K in Ks], "s--", color="#c0392b", ms=4, label="Server issuance (ms)")
ax2 = ax.twinx()
caught = {c["K"]: 100 * c["caught"] / c["trials"] for c in e["cheat"]}
ax2.plot(list(caught), list(caught.values()), "^:", color="#27ae60", ms=5, label="Cheaters caught (%)")
ax2.plot(Ks, [100 * (K - 1) / K for K in Ks], color="#27ae60", lw=0.6, alpha=0.6)
ax2.set_ylim(40, 100); ax2.set_ylabel("Cheaters caught (%)")
ax.set_xscale("log", base=2); ax.set_xticks(Ks); ax.set_xticklabels(Ks)
ax.set_xlabel("Cut-and-choose candidates K"); ax.set_ylabel("Traffic (KiB) / server time (ms)")
h1, l1 = ax.get_legend_handles_labels(); h2, l2 = ax2.get_legend_handles_labels()
ax.legend(h1 + h2, l1 + l2, fontsize=6.5, frameon=False, loc="upper left")
fig.tight_layout(); fig.savefig("figs/cutchoose.pdf"); fig.savefig("figs/cutchoose.png", dpi=150)
print("ok")
