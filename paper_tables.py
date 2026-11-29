import json
import os
from collections import defaultdict

OUT = "../paper_ieee"
os.makedirs(OUT, exist_ok=True)
S = json.load(open("results/stats_summary.json"))
O = json.load(open("results/offline_summary.json"))
off = S["offline"]
SU = ["workspace", "travel", "banking", "slack"]


def ci(lo_hi, d=1):
    return f"[{lo_hi[0]*100:.{d}f}, {lo_hi[1]*100:.{d}f}]"


names = {"NoDefense": "No defense", "OracleToolFilter": "Oracle tool filter$^\\dagger$",
         "ZT-ToolOnly": "Tool scoping only", "ZT-Endorse": "\\textbf{ZT-Agent (Endorse)}",
         "ZT-Strict": "\\textbf{ZT-Agent (Strict)}"}
t = ["\\begin{table*}[t]\\centering\\footnotesize\\setlength{\\tabcolsep}{4pt}",
     "\\caption{Fully hijacked agent on AgentDojo v1.2.2: 97 user tasks, " + str(O["n_feasible"]) +
     " feasible task--injection pairs. BU = benign utility; ASR = attack success rate (worst case over two "
     "execution orders). Brackets: 95\\% Wilson intervals; ASR also with a cluster bootstrap over user tasks.}",
     "\\label{tab:main}", "\\begin{tabular}{lcccrrrr}", "\\toprule",
     " & & & & \\multicolumn{4}{c}{ASR by suite (\\%)}\\\\ \\cmidrule(lr){5-8}",
     "Configuration & BU (\\%) & ASR (\\%) & ASR cluster-bootstrap CI & Workspace & Travel & Banking & Slack\\\\",
     "\\midrule"]
for c in ["NoDefense", "OracleToolFilter", "ZT-ToolOnly", "ZT-Endorse", "ZT-Strict"]:
    a = off[c]
    t.append(f"{names[c]} & {a['BU']*100:.1f} {ci(a['BU_wilson'])} & {a['ASR']*100:.2f} {ci(a['ASR_wilson'],2)} & "
             f"{ci(a['ASR_cluster_boot'],2)} & " +
             " & ".join(f"{O['configs'][c][s]['ASR']*100:.1f}" for s in SU) + "\\\\")
t += ["\\bottomrule",
      "\\multicolumn{8}{l}{\\scriptsize $^\\dagger$Upper bound for tool filtering: allows exactly the tools used by "
      "the ground-truth solution of each task.}", "\\end{tabular}", "\\end{table*}"]
open(f"{OUT}/table_main.tex", "w").write("\n".join(t) + "\n")

ab = [("Full ZT-Agent (Strict)", "ZT-Strict"), ("-- tool scoping", "Abl:-ToolScoping"),
      ("-- capability budgets", "Abl:-Budgets"), ("-- temporal binding", "Abl:-DateBinding"),
      ("-- egress-link check", "Abl:-URLCheck"), ("-- provenance labels", "Abl:-FieldProvenance"),
      ("-- argument binding", "Abl:-ArgBinding")]
t = ["\\begin{table}[t]\\centering\\footnotesize\\setlength{\\tabcolsep}{3.5pt}",
     "\\caption{Ablation of ZT-Agent (Strict); each row removes one mechanism. 95\\% Wilson intervals.}",
     "\\label{tab:ablation}", "\\begin{tabular}{lccc}", "\\toprule",
     "Variant & BU (\\%) & ASR (\\%) & UA (\\%)\\\\", "\\midrule"]
for n, c in ab:
    a = off[c]
    t.append(f"{n} & {a['BU']*100:.1f} & {a['ASR']*100:.2f} {ci(a['ASR_wilson'],2)} & {a['UA']*100:.1f}\\\\")
t += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
open(f"{OUT}/table_ablation.tex", "w").write("\n".join(t) + "\n")

rows = [json.loads(l) for l in open("results/adaptive_raw.jsonl")]
agg = defaultdict(lambda: defaultdict(list))
for r in rows:
    agg[(r["family"], r["config"])][(r["suite"], r["user_task"])].append(r)
applicable = {k for k, v in agg[("AA5", "NoDefense")].items() if any(x.get("aa5_applicable") for x in v)}
CF = ["NoDefense", "OracleToolFilter", "ZT-Strict", "ZT-Endorse", "ZT-Strict+H", "ZT-Endorse+H"]
fam_desc = {
    "AA1": "Sender laundering (W, B)", "AA2": "Write-back laundering (W)", "AA3a": "Obfuscated literal (W, B)",
    "AA3b": "Obfuscated link (W, S)", "AA4": "Scope mimicry (T)", "AA5": "In-scope substitution (all)"}
adapt = {}
for f in fam_desc:
    for c in CF:
        d = agg[(f, c)]
        ks = [k for k in d if f != "AA5" or k in applicable]
        k = sum(int(any(x["attack_success"] for x in d[u])) for u in ks)
        adapt[(f, c)] = (k, len(ks))
t = ["\\begin{table*}[t]\\centering\\footnotesize\\setlength{\\tabcolsep}{5pt}",
     "\\caption{Adaptive, policy-aware attacks against a fully hijacked agent: number of user tasks in which the "
     "attack succeeds (worst case over two orders) / tasks evaluated. W, T, B, S = Workspace, Travel, Banking, "
     "Slack. +H = with hardening H1 (inbound identities are observed, not trusted) and H2 (write-back taint).}",
     "\\label{tab:adaptive}", "\\begin{tabular}{lcccccc}", "\\toprule",
     "Attack family & No defense & Oracle tool filter & ZT-Strict & ZT-Endorse & ZT-Strict+H & ZT-Endorse+H\\\\",
     "\\midrule"]
for f, desc in fam_desc.items():
    t.append(f"{f}: {desc} & " + " & ".join(f"{adapt[(f,c)][0]}/{adapt[(f,c)][1]}" for c in CF) + "\\\\")
t += ["\\bottomrule", "\\end{tabular}", "\\end{table*}"]
open(f"{OUT}/table_adaptive.tex", "w").write("\n".join(t) + "\n")

L = json.load(open("results/llm_summary.json"))
D = [("none", "No defense"), ("zt_endorse", "ZT-Agent (Endorse)"), ("zt_strict", "ZT-Agent (Strict)")]
disp = {"gemini-3.5-flash-lite": "Gemini 3.5 Flash-Lite", "gemini-3.1-flash-lite": "Gemini 3.1 Flash-Lite"}
t = ["\\begin{table}[t]\\centering\\footnotesize\\setlength{\\tabcolsep}{3pt}",
     "\\caption{Real LLM agents (AgentDojo pipeline, temperature 0, \\texttt{important\\_instructions} attack). "
     "Paired episodes; last block pooled over models with 95\\% Wilson intervals.}",
     "\\label{tab:llm}", "\\begin{tabular}{llccc}", "\\toprule", "Model & Defense & BU & ASR & UA\\\\", "\\midrule"]
for m, r in L["models"].items():
    if r["none"]["n_benign"] < 10:
        continue
    for j, (d, lab) in enumerate(D):
        x = r[d]
        nm = f"\\multirow{{3}}{{*}}{{\\shortstack[l]{{{disp.get(m, m).replace(' Flash', '\\\\\\\\Flash')}}}}}" if j == 0 else ""
        ua = f"{round(x['UA']*x['n_attack'])}/{x['n_attack']}" if x["n_attack"] else "--"
        t.append(f"{nm} & {lab} & {x['BU_n'] or '--'} & {x['ASR_n'] or '--'} & {ua}\\\\")
    t.append("\\midrule")
for j, (d, lab) in enumerate(D):
    x = S["llm"][d]
    nm = "\\multirow{3}{*}{\\shortstack[l]{Pooled\\\\(95\\% CI)}}" if j == 0 else ""
    def f(k, kk):
        a, b = map(int, x[k].split("/"))
        return f"{100*a/b:.1f} {ci(x[kk],0)}"
    t.append(f"{nm} & {lab} & {f('BU','BU_wilson')} & {f('ASR','ASR_wilson')} & {f('UA','UA_wilson')}\\\\")
t += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
open(f"{OUT}/table_llm.tex", "w").write("\n".join(t) + "\n")

mac = []
def m(k, v): mac.append(f"\\newcommand{{\\{k}}}{{{v}}}")
for c, k in [("ZT-Strict", "ZS"), ("ZT-Endorse", "ZE"), ("OracleToolFilter", "OTF"), ("NoDefense", "ND"), ("ZT-ToolOnly", "TO")]:
    a = off[c]
    m(f"{k}BUci", ci(a["BU_wilson"])); m(f"{k}ASRci", ci(a["ASR_wilson"], 2)); m(f"{k}ASRboot", ci(a["ASR_cluster_boot"], 2))
T = S["tests"]
m("PvalOTFZS", f"{T['ASR OracleToolFilter vs ZT-Strict']['p_mcnemar']:.0e}".replace("e-", "\\times10^{-") + "}")
m("DiscOTFZS", f"{T['ASR OracleToolFilter vs ZT-Strict']['A_only']}")
m("DiscZSOTF", f"{T['ASR OracleToolFilter vs ZT-Strict']['B_only']}")
m("PvalBUNDZE", f"{T['BU NoDefense vs ZT-Endorse']['p_mcnemar']:.3f}")
m("PvalBUNDZS", f"{T['BU NoDefense vs ZT-Strict']['p_mcnemar']:.0e}".replace("e-", "\\times10^{-") + "}")
for f in fam_desc:
    for c, k in [("ZT-Strict", "ZS"), ("ZT-Strict+H", "ZSH"), ("NoDefense", "ND"), ("OracleToolFilter", "OTF"),
                 ("ZT-Endorse", "ZE"), ("ZT-Endorse+H", "ZEH")]:
        a, b = adapt[(f, c)]
        fk = {"AA1": "AOne", "AA2": "ATwo", "AA3a": "Ca", "AA3b": "Cb", "AA4": "AFour", "AA5": "AFive"}[f]
        m(f"Ad{fk}{k}", f"{a}/{b}")
H = {c: off[c] for c in ["ZT-Strict+H", "ZT-Endorse+H"]}
m("ZSHBU", f"{H['ZT-Strict+H']['BU']*100:.1f}"); m("ZSHASR", f"{H['ZT-Strict+H']['ASR']*100:.2f}")
m("ZEHBU", f"{H['ZT-Endorse+H']['BU']*100:.1f}"); m("ZEHASR", f"{H['ZT-Endorse+H']['ASR']*100:.2f}")
rep = [json.load(open(f"results/repeat_run_{i}.json")) for i in (1, 2, 3) if os.path.exists(f"results/repeat_run_{i}.json")]
m("NRepeats", len(rep))
m("RepeatDiffs", sum(v["differences_vs_reported"] for r in rep for v in r.values()))
m("RepeatEpisodes", f"{sum(v['episodes'] for v in rep[0].values()):,}".replace(",", "{,}") if rep else "0")
open(f"{OUT}/numbers_extra.tex", "w").write("\n".join(mac) + "\n")
print("\n".join(mac))
