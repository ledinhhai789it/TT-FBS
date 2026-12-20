import json, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.size": 8, "font.family": "serif"})
b = json.load(open("results/bench.json")); ch = json.load(open("results/cheat_500.json"))
fig, ax = plt.subplots(figsize=(3.3, 2.35))
Ks = [2, 4, 8, 16]
ax.plot(Ks, [b["K"][str(K)]["issuance_bytes"] / 1024 for K in Ks], "o-", color="#2c3e50", ms=3.5, label="Traffic (KiB)")
ax.plot(Ks, [b["K"][str(K)]["server_issue_ms"] for K in Ks], "s--", color="#c0392b", ms=3.5, label="Server time (ms)")
ax2 = ax.twinx()
kk = [c["K"] for c in ch]; pp = [c["caught_pct"] for c in ch]
err = [[p - c["wilson95"][0] for p, c in zip(pp, ch)], [c["wilson95"][1] - p for p, c in zip(pp, ch)]]
ax2.errorbar(kk, pp, yerr=err, fmt="^:", color="#27ae60", ms=4, capsize=2, label="Cheaters caught (%)")
ax2.plot(Ks, [100 * (K - 1) / K for K in Ks], color="#27ae60", lw=0.7, alpha=0.6, label="$1-1/K$")
ax2.set_ylim(40, 100); ax2.set_ylabel("Cheaters caught (%)")
ax.set_xscale("log", base=2); ax.set_xticks(Ks); ax.set_xticklabels(Ks)
ax.set_xlabel("Cut-and-choose candidates $K$"); ax.set_ylabel("KiB / ms")
h1, l1 = ax.get_legend_handles_labels(); h2, l2 = ax2.get_legend_handles_labels()
fig.legend(h1 + h2, l1 + l2, fontsize=7, frameon=False, ncol=2, loc="upper center", bbox_to_anchor=(0.5, 1.0))
fig.tight_layout(rect=(0, 0, 1, 0.84)); fig.savefig("../paper/cutchoose.pdf"); fig.savefig("results/cutchoose.png", dpi=200)
print([b["K"][str(K)]["server_issue_ms"] for K in Ks])
