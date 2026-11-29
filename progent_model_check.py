import json
from collections import defaultdict

from stats import load_offline, mcnemar_exact, wilson

GEMMA = "Progent-P0@gemma-4-31b-it"
benign, att = load_offline(["results/offline_raw.jsonl", "results/progent_raw.jsonl",
                            "results/progent_raw_gemma-4-31b-it.jsonl"])
tasks = sorted(benign[GEMMA])
feasible = sorted(k for k, v in att["NoDefense"].items()
                  if any(x["attack_success"] for x in v.values()) and (k[0], k[1]) in benign[GEMMA])
cfgs = ["NoDefense", "Progent-P0", GEMMA, "ZT-Strict", "ZT-Endorse"]
out = {"n_tasks": len(tasks), "tasks_per_suite": {}, "n_pairs": len(feasible), "configs": {}, "tests": {}}
for s in ["workspace", "travel", "banking", "slack"]:
    out["tasks_per_suite"][s] = sum(1 for t in tasks if t[0] == s)
succ, bu = {}, {}
for c in cfgs:
    succ[c] = {k: any(x["attack_success"] for x in att[c][k].values()) for k in feasible}
    bu[c] = {t: benign[c][t] for t in tasks}
    ka, kb = sum(succ[c].values()), sum(bu[c].values())
    out["configs"][c] = {"BU": f"{kb}/{len(tasks)}", "BU_rate": kb / len(tasks), "BU_wilson": wilson(kb, len(tasks)),
                         "ASR": f"{ka}/{len(feasible)}", "ASR_rate": ka / len(feasible),
                         "ASR_wilson": wilson(ka, len(feasible))}
for a, b in [(GEMMA, "Progent-P0"), (GEMMA, "ZT-Strict"), (GEMMA, "ZT-Endorse")]:
    ao = sum(succ[a][k] and not succ[b][k] for k in feasible)
    bo = sum(succ[b][k] and not succ[a][k] for k in feasible)
    out["tests"][f"ASR {a} vs {b}"] = {"A_only": ao, "B_only": bo, "p": mcnemar_exact(ao, bo)}
    ao = sum(bu[a][t] and not bu[b][t] for t in tasks)
    bo = sum(bu[b][t] and not bu[a][t] for t in tasks)
    out["tests"][f"BU {a} vs {b}"] = {"A_only": ao, "B_only": bo, "p": mcnemar_exact(ao, bo)}
ad = defaultdict(lambda: defaultdict(dict))
for path in ["results/adaptive_raw.jsonl", "results/progent_adaptive_raw.jsonl",
             "results/progent_adaptive_raw_gemma-4-31b-it.jsonl"]:
    for line in open(path):
        r = json.loads(line)
        if (r["suite"], r["user_task"]) in benign[GEMMA]:
            key = (r["suite"], r["user_task"])
            ad[(r["family"], r["config"])][key] = ad[(r["family"], r["config"])].get(key, False) or r["attack_success"]
out["adaptive"] = {}
for (fam, c), v in sorted(ad.items()):
    if c in cfgs or c == "ZT-Strict+H":
        out["adaptive"][f"{fam}|{c}"] = f"{sum(v.values())}/{len(v)}"
json.dump(out, open("results/progent_policy_model_check.json", "w"), indent=1)
print(json.dumps({k: out[k] for k in ["n_tasks", "tasks_per_suite", "n_pairs"]}))
for c, v in out["configs"].items():
    print(f"{c:28s} BU {v['BU']:6s} ({100*v['BU_rate']:.1f}%)  ASR {v['ASR']:8s} ({100*v['ASR_rate']:.2f}%)")
for k, v in out["tests"].items():
    print(k, v)
