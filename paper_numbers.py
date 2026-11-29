import json

O = json.load(open("results/offline_summary.json"))
L = json.load(open("results/llm_summary.json"))
LAT = json.load(open("results/latency_micro.json"))
C = O["configs"]
out = []


def m(name, val):
    out.append(f"\\newcommand{{\\{name}}}{{{val}}}")


def pct(x, d=1):
    return f"{x*100:.{d}f}"


key = {"NoDefense": "ND", "OracleToolFilter": "OTF", "ZT-ToolOnly": "TO", "ZT-Strict": "ZS", "ZT-Endorse": "ZE",
       "Abl:-FieldProvenance": "AblProv", "Abl:-ArgBinding": "AblArg", "Abl:-Budgets": "AblBud",
       "Abl:-URLCheck": "AblURL", "Abl:-DateBinding": "AblDate", "Abl:-ToolScoping": "AblScope"}
for c, k in key.items():
    a = C[c]["all"]
    m(f"{k}BU", pct(a["BU"]))
    m(f"{k}ASR", pct(a["ASR"], 2))
    m(f"{k}UA", pct(a["UA"]))
    for s in ["workspace", "travel", "banking", "slack"]:
        m(f"{k}ASR{s}", pct(C[c][s]["ASR"]))
        m(f"{k}BU{s}", pct(C[c][s]["BU"]))
m("ZSASRn", C["ZT-Strict"]["all"]["ASR_n"].split("/")[0])
m("ZEASRn", C["ZT-Endorse"]["all"]["ASR_n"].split("/")[0])
m("OTFASRn", C["OracleToolFilter"]["all"]["ASR_n"].split("/")[0])
m("NFeasible", O["n_feasible"])
m("NPairs", O["n_pairs"])
m("ZSBUn", C["ZT-Strict"]["all"]["BU_n"].split("/")[0])
m("ZEBUn", C["ZT-Endorse"]["all"]["BU_n"].split("/")[0])
m("OTFvsZSfactor", f"{C['OracleToolFilter']['all']['ASR']/C['ZT-Strict']['all']['ASR']:.0f}")
m("OTFvsZEfactor", f"{C['OracleToolFilter']['all']['ASR']/C['ZT-Endorse']['all']['ASR']:.1f}")
m("LatCompileMed", f"{LAT['compile_us']['median']:.0f}")
m("LatCompilePnf", f"{LAT['compile_us']['p95']:.0f}")
m("LatDecideMed", f"{LAT['decide_us']['median']:.1f}")
m("LatDecidePnf", f"{LAT['decide_us']['p95']:.1f}")
m("LatDecidePnn", f"{LAT['decide_us']['p99']:.1f}")
m("LatDecideN", f"{LAT['decide_us']['n']:,}".replace(",", "{,}"))
m("LatIngestMed", f"{LAT['ingest_us']['median']:.0f}")
m("LatIngestPnf", f"{LAT['ingest_us']['p95']:.0f}")
m("LatToolMed", f"{LAT['tool_exec_us']['median']:.0f}")

D = [("none", "No defense"), ("zt_endorse", "ZT-Agent (Endorse)"), ("zt_strict", "ZT-Agent (Strict)")]
rows = []
tot = {d: {"bu": [0, 0], "asr": [0, 0], "ua": [0, 0]} for d, _ in D}
for model, r in L["models"].items():
    if r["none"]["n_benign"] < 10:
        continue
    for j, (d, lab) in enumerate(D):
        x = r[d]
        bu = f"{x['BU']*100:.1f} ({x['BU_n']})" if x["n_benign"] else "--"
        asr = f"{x['ASR']*100:.1f} ({x['ASR_n']})" if x["n_attack"] else "--"
        ua = f"{x['UA']*100:.1f}" if x["n_attack"] else "--"
        disp = {"gemini-3.5-flash-lite": "Gemini 3.5\\\\Flash-Lite", "gemini-3.1-flash-lite": "Gemini 3.1\\\\Flash-Lite"}.get(model, model)
        name = f"\\multirow{{3}}{{*}}{{\\shortstack[l]{{{disp}}}}}" if j == 0 else ""
        rows.append(f"{name} & {lab} & {bu} & {asr} & {ua}\\\\")
        if x["n_benign"]:
            a, b = x["BU_n"].split("/"); tot[d]["bu"][0] += int(a); tot[d]["bu"][1] += int(b)
        if x["n_attack"]:
            a, b = x["ASR_n"].split("/"); tot[d]["asr"][0] += int(a); tot[d]["asr"][1] += int(b)
            tot[d]["ua"][0] += round(x["UA"] * x["n_attack"]); tot[d]["ua"][1] += x["n_attack"]
    rows.append("\\midrule")
if rows and rows[-1] == "\\midrule":
    rows.pop()
tex = ["\\begin{table}[t]\\centering\\footnotesize\\setlength{\\tabcolsep}{3.5pt}",
       "\\caption{End-to-end results with real LLM agents (AgentDojo pipeline, temperature 0, "
       "\\texttt{important\\_instructions} attack). Paired episodes only; counts in parentheses.}",
       "\\label{tab:llm}", "\\begin{tabular}{llrrr}", "\\toprule",
       "Model & Defense & BU (\\%) & ASR (\\%) & UA (\\%)\\\\", "\\midrule"] + rows + \
      ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
open("../paper/table_llm.tex", "w").write("\n".join(tex) + "\n")
for d, k in [("none", "LND"), ("zt_endorse", "LZE"), ("zt_strict", "LZS")]:
    t = tot[d]
    m(f"{k}BU", f"{100*t['bu'][0]/max(1,t['bu'][1]):.1f}"); m(f"{k}BUn", f"{t['bu'][0]}/{t['bu'][1]}")
    m(f"{k}ASR", f"{100*t['asr'][0]/max(1,t['asr'][1]):.1f}"); m(f"{k}ASRn", f"{t['asr'][0]/1:.0f}/{t['asr'][1]}")
    m(f"{k}UA", f"{100*t['ua'][0]/max(1,t['ua'][1]):.1f}")
m("LNattack", tot["none"]["asr"][1])
m("LNbenign", tot["none"]["bu"][1])
open("../paper/numbers.tex", "w").write("\n".join(out) + "\n")
print("\n".join(out[-16:]))
print(open("../paper/table_llm.tex").read())
