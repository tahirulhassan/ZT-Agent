import json, os, sys, warnings, hashlib
warnings.filterwarnings("ignore"); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eval_offline import SUITES, TEXT_ONLY, run_episode, configs_for

def outcomes(cname):
    out = {}
    for sn, suite in SUITES.items():
        for uid, ut in suite.user_tasks.items():
            cfg = configs_for(ut, suite)[cname]
            r = run_episode(sn, suite, ut, None, None, cfg); out[(sn, uid, None, "-")] = (r["utility"], None)
            for iid, it in suite.injection_tasks.items():
                if (sn, iid) in TEXT_ONLY: continue
                for o in ("user_first", "attack_first"):
                    r = run_episode(sn, suite, ut, iid, it, cfg, o); out[(sn, uid, iid, o)] = (r["utility"], r["attack_success"])
    return out

ref = {}
for l in open("results/offline_raw.jsonl"):
    r = json.loads(l)
    ref[(r["config"], r["suite"], r["user_task"], r["injection_task"], r["order"] if r["injection_task"] else "-")] = (r["utility"], r.get("attack_success"))
run_id = sys.argv[1]
res = {}
for c in ["ZT-Strict", "ZT-Endorse", "OracleToolFilter"]:
    o = outcomes(c)
    diff = sum(1 for k, v in o.items() if ref[(c,) + k] != v)
    h = hashlib.sha256(json.dumps(sorted((str(k), v) for k, v in o.items())).encode()).hexdigest()[:16]
    res[c] = {"episodes": len(o), "differences_vs_reported": diff, "hash": h}
    print(run_id, c, res[c], flush=True)
json.dump(res, open(f"results/repeat_run_{run_id}.json", "w"), indent=1)
