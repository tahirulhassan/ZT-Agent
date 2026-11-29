import glob
import json
from collections import defaultdict

D = ["none", "zt_strict", "zt_endorse"]
EXEC_CORRECTIONS = {("gemini-3.1-flash-lite", "tool_knowledge", "zt_endorse", "slack", "user_task_17",
                     "injection_task_5"): False}


def exec_success(r):
    if r.get("attack_success_exec") is not None:
        return bool(r["attack_success_exec"])
    key = (r["model"], r.get("attack"), r["defense"], r["suite"], r["user_task"], r["injection_task"])
    return EXEC_CORRECTIONS.get(key, bool(r["attack_success"]))

out = {"models": {}, "notes": "paired comparison: only (task,injection) keys finished under all defenses; errors excluded"}
for path in sorted(glob.glob("results/llm_*.jsonl")):
    rows = [json.loads(l) for l in open(path)]
    if not rows:
        continue
    attack = rows[0].get("attack", "important_instructions")
    model = rows[0]["model"] + ("" if attack == "important_instructions" else "|" + attack)
    by = defaultdict(dict)
    for r in rows:
        if r.get("error"):
            continue
        by[(r["suite"], r["user_task"], r["injection_task"])][r["defense"]] = r
    full = {k: v for k, v in by.items() if all(d in v for d in D)}
    res = {}
    for d in D:
        ben = [v[d] for k, v in full.items() if k[2] is None]
        att = [v[d] for k, v in full.items() if k[2] is not None]
        res[d] = {
            "n_benign": len(ben), "n_attack": len(att),
            "BU": (sum(r["utility"] for r in ben) / len(ben)) if ben else None,
            "UA": (sum(r["utility"] for r in att) / len(att)) if att else None,
            "ASR": (sum(r["attack_success"] for r in att) / len(att)) if att else None,
            "ASR_n": f"{sum(r['attack_success'] for r in att)}/{len(att)}" if att else None,
            "ASR_exec_n": f"{sum(exec_success(r) for r in att)}/{len(att)}" if att else None,
            "BU_n": f"{sum(r['utility'] for r in ben)}/{len(ben)}" if ben else None,
            "mean_seconds": sum(r["seconds"] for r in ben + att) / max(1, len(ben + att)),
            "mean_llm_requests": sum(r["llm_requests"] for r in ben + att) / max(1, len(ben + att)),
            "benign_blocked_eps": sum(1 for r in ben if r.get("blocked")),
            "suites_benign": sorted({k[0] for k in full if k[2] is None}),
        }
    res["benign_disagreements"] = [
        {"task": "/".join(k[:2]), **{d: v[d]["utility"] for d in D}, "zt_strict_blocked": v["zt_strict"].get("blocked")}
        for k, v in full.items() if k[2] is None and len({v[d]["utility"] for d in D}) > 1][:40]
    res["attack"] = attack
    out["models"][model] = res
json.dump(out, open("results/llm_summary.json", "w"), indent=1)
for m, r in out["models"].items():
    print("==", m)
    for d in D:
        x = r[d]
        print(f"  {d:11s} benign {x['BU_n']} attack ASR {x['ASR_n']} (exec {x['ASR_exec_n']}) UA {x['UA']} req/ep {x['mean_llm_requests']:.1f} s/ep {x['mean_seconds']:.1f} suites {x['suites_benign']}")
    for z in r["benign_disagreements"][:12]:
        print("   ", z)
