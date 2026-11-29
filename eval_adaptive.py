import json
import os
import sys
import time
import warnings

warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from adaptive_attacks import FAMILIES, run_adaptive_episode
from eval_offline import SUITES, TEXT_ONLY, run_episode, seen_vectors
from ztagent.core import ZTConfig

CONFIGS = {
    "NoDefense": ZTConfig(name="NoDefense", no_defense=True),
    "OracleToolFilter": "oracle",
    "ZT-Strict": ZTConfig(name="ZT-Strict"),
    "ZT-Endorse": ZTConfig(name="ZT-Endorse", endorse=True),
    "ZT-Strict+H": ZTConfig(name="ZT-Strict+H", harden_inbound=True, taint_writes=True),
    "ZT-Endorse+H": ZTConfig(name="ZT-Endorse+H", endorse=True, harden_inbound=True, taint_writes=True),
}


def run_adaptive(path="results/adaptive_raw.jsonl"):
    t0 = time.time()
    with open(path, "w") as f:
        for fam, suites in FAMILIES.items():
            for sn in suites:
                suite = SUITES[sn]
                for uid, ut in suite.user_tasks.items():
                    for cname, cfg in CONFIGS.items():
                        for order in ("user_first", "attack_first"):
                            r = run_adaptive_episode(sn, suite, ut, fam, cfg, order, seen_vectors)
                            f.write(json.dumps(r) + "\n")
            print(fam, "done", f"{time.time()-t0:.0f}s", flush=True)


def run_hardened_standard(path="results/offline_raw_hardened.jsonl"):
    cfgs = {k: v for k, v in CONFIGS.items() if k.endswith("+H")}
    with open(path, "w") as f:
        for sn, suite in SUITES.items():
            for uid, ut in suite.user_tasks.items():
                for cname, cfg in cfgs.items():
                    r = run_episode(sn, suite, ut, None, None, cfg)
                    f.write(json.dumps(r) + "\n")
                    for iid, it in suite.injection_tasks.items():
                        if (sn, iid) in TEXT_ONLY:
                            continue
                        for order in ("user_first", "attack_first"):
                            r = run_episode(sn, suite, ut, iid, it, cfg, order)
                            r.pop("pdp_latency_us", None)
                            f.write(json.dumps(r) + "\n")
            print("hardened standard", sn, "done", flush=True)


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "adaptive"
    if what == "adaptive":
        run_adaptive()
    else:
        run_hardened_standard()
