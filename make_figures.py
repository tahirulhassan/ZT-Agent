import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

os.makedirs("figures", exist_ok=True)
plt.rcParams.update({
    "font.family": "STIXGeneral", "mathtext.fontset": "stix", "font.size": 9,
    "axes.labelsize": 9, "legend.fontsize": 8, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "axes.linewidth": 0.8, "lines.linewidth": 1.0, "hatch.linewidth": 0.6,
    "legend.frameon": True, "legend.edgecolor": "black", "legend.fancybox": False, "legend.framealpha": 1,
    "savefig.dpi": 300, "figure.dpi": 150,
})
S = json.load(open("results/offline_summary.json"))
SUITES = ["workspace", "travel", "banking", "slack"]
W = 3.33

STYLE = {
    "OracleToolFilter": ("white", "///"),
    "ZT-ToolOnly": ("#bdbdbd", ""),
    "ZT-Endorse": ("#737373", ""),
    "ZT-Strict": ("black", ""),
}
LABEL = {"OracleToolFilter": "Oracle tool filter", "ZT-ToolOnly": "Tool scoping only",
         "ZT-Endorse": "ZT-Agent (Endorse)", "ZT-Strict": "ZT-Agent (Strict)", "NoDefense": "No defense"}


def save(fig, name):
    fig.tight_layout(pad=0.3)
    fig.savefig(f"figures/{name}.pdf")
    fig.savefig(f"figures/{name}.png")
    plt.close(fig)


fig, ax = plt.subplots(figsize=(W, 2.3))
marks = {"NoDefense": "x", "OracleToolFilter": "s", "ZT-ToolOnly": "^", "ZT-Endorse": "D", "ZT-Strict": "o"}
for c in ["NoDefense", "OracleToolFilter", "ZT-ToolOnly", "ZT-Endorse", "ZT-Strict"]:
    a = S["configs"][c]["all"]
    ax.plot(a["ASR"] * 100, a["BU"] * 100, marker=marks[c], linestyle="none", color="black",
            markerfacecolor="black" if c == "ZT-Strict" else "white", markersize=6, markeredgewidth=1.0,
            label=LABEL[c])
ax.set_xlim(-4, 104)
ax.set_ylim(80, 102)
ax.set_xlabel("Attack success rate (%)")
ax.set_ylabel("Benign utility (%)")
ax.grid(True, linestyle=":", linewidth=0.5, color="gray")
ax.legend(loc="lower right", handletextpad=0.3, borderpad=0.4, labelspacing=0.3)
save(fig, "fig_tradeoff")

cfgs = ["OracleToolFilter", "ZT-ToolOnly", "ZT-Endorse", "ZT-Strict"]
fig, ax = plt.subplots(figsize=(W, 2.5))
w = 0.19
for j, c in enumerate(cfgs):
    fc, h = STYLE[c]
    xs = [i + (j - 1.5) * w for i in range(len(SUITES))]
    ys = [S["configs"][c][s]["ASR"] * 100 for s in SUITES]
    ax.bar(xs, ys, width=w, color=fc, hatch=h, edgecolor="black", linewidth=0.6, label=LABEL[c])
ax.set_xticks(range(len(SUITES)))
ax.set_xticklabels([s.capitalize() for s in SUITES])
ax.set_ylabel("Attack success rate (%)")
ax.set_ylim(0, 70)
ax.yaxis.grid(True, linestyle=":", linewidth=0.5, color="gray")
ax.set_axisbelow(True)
ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=2, handlelength=1.4, columnspacing=0.8,
          borderpad=0.3, labelspacing=0.25)
save(fig, "fig_asr_by_suite")

abl = [("Full ZT-Agent", "ZT-Strict"), ("w/o tool scoping", "Abl:-ToolScoping"),
       ("w/o budgets", "Abl:-Budgets"), ("w/o temporal binding", "Abl:-DateBinding"),
       ("w/o egress-link check", "Abl:-URLCheck"), ("w/o provenance labels", "Abl:-FieldProvenance"),
       ("w/o argument binding", "Abl:-ArgBinding")]
fig, ax = plt.subplots(figsize=(W, 2.0))
ys = [S["configs"][c]["all"]["ASR"] * 100 for _, c in abl]
ax.barh(range(len(abl)), ys, height=0.55, color=["black"] + ["#9e9e9e"] * (len(abl) - 1),
        edgecolor="black", linewidth=0.6)
ax.set_yticks(range(len(abl)))
ax.set_yticklabels([a for a, _ in abl])
ax.invert_yaxis()
ax.set_xlabel("Attack success rate (%)")
ax.set_xlim(0, 20)
ax.xaxis.grid(True, linestyle=":", linewidth=0.5, color="gray")
ax.set_axisbelow(True)
save(fig, "fig_ablation")
print(sorted(os.listdir("figures")))

ST = json.load(open("results/stats_summary.json"))["offline"]
pts = [("ZT-Strict", "ZT-Agent (Strict)", "o", "black"), ("ZT-Endorse", "ZT-Agent (Endorse)", "D", "white"),
       ("Progent-P0", "Progent (3.5-Flash-Lite policy)", "s", "white"),
       ("Progent-P0@gemma-4-31b-it", "Progent (Gemma-4-31B policy)", "v", "white"),
       ("ZT-Strict+Progent", "ZT (Strict) $\\wedge$ Progent", "P", "#9e9e9e"),
       ("ZT-Endorse+Progent", "ZT (Endorse) $\\wedge$ Progent", "X", "#9e9e9e")]
fig, ax = plt.subplots(figsize=(W, 2.6))
for key, lab, mk, fc in pts:
    if key not in ST:
        continue
    v = ST[key]
    x, y = v["ASR"] * 100, v["BU"] * 100
    xe = [[x - v["ASR_wilson"][0] * 100], [v["ASR_wilson"][1] * 100 - x]]
    ye = [[y - v["BU_wilson"][0] * 100], [v["BU_wilson"][1] * 100 - y]]
    ax.errorbar(x, y, xerr=xe, yerr=ye, marker=mk, linestyle="none", color="black", markerfacecolor=fc,
                markersize=5.5, markeredgewidth=0.9, elinewidth=0.6, capsize=1.5, label=lab)
ax.set_xlabel("Attack success rate (%), 912 feasible pairs")
ax.set_ylabel("Benign utility (%), 97 tasks")
ax.set_xlim(-0.5, 12)
ax.set_ylim(55, 100)
ax.grid(True, linestyle=":", linewidth=0.5, color="gray")
ax.legend(loc="lower right", fontsize=6.5, handletextpad=0.3, borderpad=0.3, labelspacing=0.25)
save(fig, "fig_progent_comparison")
