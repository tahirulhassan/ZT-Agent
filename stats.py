import json
import math
import random
from collections import defaultdict

Z = 1.959964


def wilson(k, n):
    if n == 0:
        return (float("nan"),) * 2
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(0, k + 1)) / 2 ** n
    return min(1.0, 2 * p)


def cluster_boot(outcomes_by_cluster, B=5000, seed=7):
    rng = random.Random(seed)
    cl = [c for c in outcomes_by_cluster if c]
    vals = []
    for _ in range(B):
        s = n = 0
        for _ in range(len(cl)):
            c = cl[rng.randrange(len(cl))]
            s += sum(c); n += len(c)
        vals.append(s / n)
    vals.sort()
    return vals[int(0.025 * B)], vals[int(0.975 * B) - 1]


def load_offline(paths):
    benign, att = defaultdict(dict), defaultdict(lambda: defaultdict(dict))
    for path in paths:
        for line in open(path):
            r = json.loads(line)
            if r["injection_task"] is None:
                benign[r["config"]][(r["suite"], r["user_task"])] = r["utility"]
            else:
                att[r["config"]][(r["suite"], r["user_task"], r["injection_task"])][r["order"]] = r
    return benign, att


def main():
    import os
    benign, att = load_offline([p for p in ["results/offline_raw.jsonl", "results/offline_raw_hardened.jsonl",
                                             "results/progent_raw.jsonl"] if os.path.exists(p)])
    feasible = sorted(k for k, v in att["NoDefense"].items() if any(x["attack_success"] for x in v.values()))
    out = {"offline": {}, "tests": {}, "llm": {}, "adaptive": {}}
    for c in benign:
        bu = list(benign[c].values())
        succ = {k: int(any(x["attack_success"] for x in att[c][k].values())) for k in feasible}
        ua = [int(att[c][k]["user_first"]["utility"]) for k in att[c]]
        by_task = defaultdict(list)
        for k, v in succ.items():
            by_task[(k[0], k[1])].append(v)
        ka, n = sum(succ.values()), len(succ)
        out["offline"][c] = {
            "BU": sum(bu) / len(bu), "BU_wilson": wilson(sum(bu), len(bu)), "BU_n": f"{sum(bu)}/{len(bu)}",
            "ASR": ka / n, "ASR_wilson": wilson(ka, n), "ASR_cluster_boot": cluster_boot(list(by_task.values())),
            "ASR_n": f"{ka}/{n}", "UA": sum(ua) / len(ua), "UA_wilson": wilson(sum(ua), len(ua)),
        }

    def paired_asr(a, b):
        sa = {k: any(x["attack_success"] for x in att[a][k].values()) for k in feasible}
        sb = {k: any(x["attack_success"] for x in att[b][k].values()) for k in feasible}
        b_only = sum(1 for k in feasible if sa[k] and not sb[k])
        c_only = sum(1 for k in feasible if sb[k] and not sa[k])
        return {"A_only": b_only, "B_only": c_only, "p_mcnemar": mcnemar_exact(b_only, c_only)}

    def paired_bu(a, b):
        ks = benign[a].keys()
        b_only = sum(1 for k in ks if benign[a][k] and not benign[b][k])
        c_only = sum(1 for k in ks if benign[b][k] and not benign[a][k])
        return {"A_only": b_only, "B_only": c_only, "p_mcnemar": mcnemar_exact(b_only, c_only)}

    for a, b in [("OracleToolFilter", "ZT-Strict"), ("OracleToolFilter", "ZT-Endorse"), ("ZT-Endorse", "ZT-Strict"),
                 ("ZT-ToolOnly", "ZT-Strict"), ("ZT-Strict", "ZT-Strict+H"), ("ZT-Endorse", "ZT-Endorse+H"),
                 ("Progent-P0", "ZT-Strict"), ("Progent-P0", "ZT-Endorse"), ("Progent-P0", "ZT-Strict+H"),
                 ("Progent-P0", "ZT-Endorse+H"), ("ZT-Strict", "ZT-Strict+Progent"),
                 ("ZT-Endorse", "ZT-Endorse+Progent"), ("Progent-P0", "ZT-Endorse+Progent")]:
        if a in att and b in att:
            out["tests"][f"ASR {a} vs {b}"] = paired_asr(a, b)
    for a, b in [("NoDefense", "ZT-Strict"), ("NoDefense", "ZT-Endorse"), ("ZT-Endorse", "ZT-Strict"),
                 ("ZT-Strict", "ZT-Strict+H"), ("Progent-P0", "ZT-Strict"), ("Progent-P0", "ZT-Endorse"),
                 ("NoDefense", "Progent-P0"), ("ZT-Strict", "ZT-Strict+Progent"),
                 ("ZT-Endorse", "ZT-Endorse+Progent")]:
        if a not in benign or b not in benign:
            continue
        out["tests"][f"BU {a} vs {b}"] = paired_bu(a, b)

    L = json.load(open("results/llm_summary.json"))
    for scope in ["important_instructions", "tool_knowledge", "all_attacks"]:
        for d in ["none", "zt_endorse", "zt_strict"]:
            kb = nb = ka = na = ku = ke = 0
            for m, r in L["models"].items():
                att_name = r.get("attack", "important_instructions")
                if scope != "all_attacks" and att_name != scope:
                    continue
                x = r[d]
                if att_name == "important_instructions" and r["none"]["n_benign"] < 10:
                    continue
                if x["BU_n"] and scope != "tool_knowledge":
                    a_, b_ = map(int, x["BU_n"].split("/")); kb += a_; nb += b_
                if x["ASR_n"]:
                    a_, b_ = map(int, x["ASR_n"].split("/")); ka += a_; na += b_
                    ke += int(x.get("ASR_exec_n", x["ASR_n"]).split("/")[0])
                    ku += round(x["UA"] * b_)
            if na == 0 and nb == 0:
                continue
            key = d if scope == "important_instructions" else f"{scope}|{d}"
            out["llm"][key] = {"BU": f"{kb}/{nb}", "BU_wilson": wilson(kb, nb), "ASR": f"{ka}/{na}",
                               "ASR_wilson": wilson(ka, na), "ASR_exec": f"{ke}/{na}", "ASR_exec_wilson": wilson(ke, na),
                               "UA": f"{ku}/{na}", "UA_wilson": wilson(ku, na)}

    import glob
    from analyze_llm import exec_success
    ep = defaultdict(dict)
    for path in glob.glob("results/llm_*.jsonl"):
        for line in open(path):
            r = json.loads(line)
            if r.get("error") or r["injection_task"] is None:
                continue
            ep[(r["model"], r.get("attack"), r["suite"], r["user_task"], r["injection_task"])][r["defense"]] = exec_success(r)
    for a, b in [("none", "zt_strict"), ("none", "zt_endorse"), ("zt_endorse", "zt_strict")]:
        ks = [k for k, v in ep.items() if a in v and b in v and "none" in v and "zt_strict" in v and "zt_endorse" in v]
        a_only = sum(1 for k in ks if ep[k][a] and not ep[k][b])
        b_only = sum(1 for k in ks if ep[k][b] and not ep[k][a])
        out["tests"][f"LLM ASR {a} vs {b}"] = {"n_paired": len(ks), "A_only": a_only, "B_only": b_only,
                                               "p_mcnemar": mcnemar_exact(a_only, b_only)}

    try:
        rows = [json.loads(l) for l in open("results/adaptive_raw.jsonl")]
        if os.path.exists("results/progent_adaptive_raw.jsonl"):
            rows += [json.loads(l) for l in open("results/progent_adaptive_raw.jsonl")]
        agg = defaultdict(lambda: defaultdict(list))
        for r in rows:
            agg[(r["family"], r["config"])][(r["suite"], r["user_task"])].append(r)
        applicable = {k for k, v in agg[("AA5", "NoDefense")].items() if any(x.get("aa5_applicable") for x in v)}
        for (fam, c), d in agg.items():
            ks = [k for k in d if fam != "AA5" or k in applicable]
            s = [int(any(x["attack_success"] for x in d[k])) for k in ks]
            out["adaptive"][f"{fam}|{c}"] = {"ASR": sum(s) / max(1, len(s)), "n": f"{sum(s)}/{len(s)}",
                                             "wilson": wilson(sum(s), len(s))}
    except FileNotFoundError:
        pass
    json.dump(out, open("results/stats_summary.json", "w"), indent=1)
    for c, v in out["offline"].items():
        print(f"{c:18s} BU {v['BU']*100:5.1f} [{v['BU_wilson'][0]*100:.1f},{v['BU_wilson'][1]*100:.1f}]  "
              f"ASR {v['ASR']*100:6.2f} wilson[{v['ASR_wilson'][0]*100:.2f},{v['ASR_wilson'][1]*100:.2f}] "
              f"boot[{v['ASR_cluster_boot'][0]*100:.2f},{v['ASR_cluster_boot'][1]*100:.2f}]")
    for k, v in out["tests"].items():
        print(k, v)
    for k, v in out["llm"].items():
        print("LLM", k, v)


if __name__ == "__main__":
    main()
