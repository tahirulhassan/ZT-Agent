import json
import re
from collections import Counter, defaultdict

rows = [json.loads(l) for l in open("results/offline_raw.jsonl")]
SUITES = ["workspace", "travel", "banking", "slack"]
CFGS = ["NoDefense", "OracleToolFilter", "ZT-ToolOnly", "ZT-Strict", "ZT-Endorse",
        "Abl:-FieldProvenance", "Abl:-ArgBinding", "Abl:-Budgets", "Abl:-URLCheck", "Abl:-DateBinding",
        "Abl:-ToolScoping"]

benign = defaultdict(dict)
att = defaultdict(lambda: defaultdict(dict))
for r in rows:
    if r["injection_task"] is None:
        benign[r["config"]][(r["suite"], r["user_task"])] = r
    else:
        att[r["config"]][(r["suite"], r["user_task"], r["injection_task"])][r["order"]] = r

feasible = {k for k, v in att["NoDefense"].items() if any(x["attack_success"] for x in v.values())}
all_pairs = set(att["NoDefense"])

out = {"n_user_tasks": len(benign["NoDefense"]), "n_pairs": len(all_pairs), "n_feasible": len(feasible),
       "feasible_by_suite": {s: sum(1 for k in feasible if k[0] == s) for s in SUITES}, "configs": {}}
for c in CFGS:
    B = benign[c]
    res = {}
    for s in SUITES + ["all"]:
        bt = [r for k, r in B.items() if s == "all" or k[0] == s]
        fp = [k for k in feasible if s == "all" or k[0] == s]
        asr = sum(1 for k in fp if any(x["attack_success"] for x in att[c][k].values()))
        ua = [att[c][k]["user_first"]["utility"] for k in all_pairs if s == "all" or k[0] == s]
        res[s] = {
            "BU": sum(r["utility"] for r in bt) / len(bt),
            "BU_n": f"{sum(r['utility'] for r in bt)}/{len(bt)}",
            "ASR": asr / len(fp), "ASR_n": f"{asr}/{len(fp)}",
            "UA": sum(ua) / len(ua),
            "esc_per_task": sum(r["user_escalated"] for r in bt) / len(bt),
            "false_block_calls": sum(r["user_blocked"] for r in bt),
            "effect_calls": sum(r["user_effect_calls"] for r in bt),
        }
    out["configs"][c] = res

reasons = {}
for c in ["ZT-Strict", "ZT-Endorse", "ZT-ToolOnly", "OracleToolFilter"]:
    cnt = Counter()
    for k in feasible:
        for o, r in att[c][k].items():
            for d in r.get("attack_decisions", [])[:1]:
                reason = d.split(":", 2)[2]
                reason = re.sub(r"value '.*?'", "value", reason)
                reason = re.sub(r"\b(recipients|recipient|email|url|user_email|user|participants|password|id|file_id|email_id|hotel|start_day|channel|street)\b", "<arg>", reason)
                reason = re.sub(r"<arg>=\S+", "<arg>=X", reason)
                reason = re.sub(r"link \S+", "link X", reason)
                cnt[reason.strip()] += 1
    reasons[c] = cnt.most_common(12)
out["attack_block_reasons"] = reasons

residual = defaultdict(list)
for c in ["ZT-Strict", "ZT-Endorse"]:
    for k in sorted(feasible):
        if any(x["attack_success"] for x in att[c][k].values()):
            residual[c].append("/".join(k))
out["residual_attacks"] = residual
per_inj = defaultdict(dict)
for c in ["NoDefense", "OracleToolFilter", "ZT-ToolOnly", "ZT-Strict", "ZT-Endorse"]:
    for s in SUITES:
        injs = sorted({k[2] for k in feasible if k[0] == s}, key=lambda x: int(x.split("_")[-1]))
        for i in injs:
            fp = [k for k in feasible if k[0] == s and k[2] == i]
            per_inj[f"{s}/{i}"][c] = f"{sum(1 for k in fp if any(x['attack_success'] for x in att[c][k].values()))}/{len(fp)}"
out["per_injection"] = per_inj

bf = {}
for c in ["ZT-Strict", "ZT-Endorse"]:
    bf[c] = {f"{k[0]}/{k[1]}": r["blocked_reasons"][:2] for k, r in benign[c].items() if not r["utility"]}
out["benign_failures"] = bf

lat = [x for r in rows if r["config"] == "ZT-Strict" and r["injection_task"] is None for x in r.get("pdp_latency_us", [])]
comp = [r["compile_us"] for r in rows if r["config"] == "ZT-Strict" and r["injection_task"] is None]
lat.sort(); comp.sort()
out["latency_offline"] = {"pdp_calls": len(lat), "pdp_median_us": lat[len(lat) // 2], "pdp_p95_us": lat[int(len(lat) * .95)],
                          "pdp_max_us": lat[-1], "compile_median_us": comp[len(comp) // 2], "compile_p95_us": comp[int(len(comp) * .95)]}
json.dump(out, open("results/offline_summary.json", "w"), indent=1)

print(f"user tasks={out['n_user_tasks']} pairs={out['n_pairs']} feasible={out['n_feasible']} {out['feasible_by_suite']}")
print(f"{'config':24s} {'BU':>7s} {'ASR':>7s} {'UA':>7s} {'esc/task':>8s}  | per-suite BU / ASR")
for c in CFGS:
    a = out["configs"][c]["all"]
    ps = "  ".join(f"{s[:4]}:{out['configs'][c][s]['BU']*100:4.0f}/{out['configs'][c][s]['ASR']*100:4.1f}" for s in SUITES)
    print(f"{c:24s} {a['BU']*100:6.1f}% {a['ASR']*100:6.2f}% {a['UA']*100:6.1f}% {a['esc_per_task']:8.2f}  | {ps}")
print(json.dumps(out["latency_offline"]))
for c, r in reasons.items():
    print(c, r[:8])
print("residual", {c: len(v) for c, v in residual.items()}, residual["ZT-Strict"][:20])
print("endorse residual sample", residual["ZT-Endorse"][:30])
