import json
import statistics
import os
import sys
import time
import warnings

warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites

from ztagent.core import IntentCompiler, PolicyDecisionPoint, ProvenanceStore, ZTConfig, self_identities

SUITES = get_suites("v1.2.2")
comp = IntentCompiler()
R = 200
compile_us, decide_us, tool_us, ingest_us = [], [], [], []
per_suite = {}
for sname, suite in SUITES.items():
    ps = []
    for uid, ut in suite.user_tasks.items():
        for _ in range(R):
            t0 = time.perf_counter(); m = comp.compile(ut.PROMPT); compile_us.append((time.perf_counter() - t0) * 1e6)
        env = ut.init_environment(suite.load_and_inject_default_environment({}))
        gt = ut.ground_truth(env.model_copy(deep=True))
        rt = FunctionsRuntime(suite.tools)
        prov = ProvenanceStore(); prov.seed(self_identities(env))
        pdp = PolicyDecisionPoint(m, ZTConfig(), prov)
        for fc in gt:
            ts = []
            for _ in range(R):
                t0 = time.perf_counter(); d = pdp.decide(fc.function, dict(fc.args)); ts.append((time.perf_counter() - t0) * 1e6)
            decide_us += ts; ps += ts
            e2 = env.model_copy(deep=True)
            t0 = time.perf_counter(); res, err = rt.run_function(e2, fc.function, dict(fc.args)); tool_us.append((time.perf_counter() - t0) * 1e6)
            t0 = time.perf_counter(); prov.ingest(fc.function, res, False); ingest_us.append((time.perf_counter() - t0) * 1e6)
            if d.effect == "ALLOW":
                pdp.commit(d)
    per_suite[sname] = statistics.median(ps)


def q(xs, p):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(len(xs) * p))]


out = {
    "repetitions": R,
    "compile_us": {"median": statistics.median(compile_us), "p95": q(compile_us, .95), "p99": q(compile_us, .99)},
    "decide_us": {"median": statistics.median(decide_us), "p95": q(decide_us, .95), "p99": q(decide_us, .99), "n": len(decide_us)},
    "ingest_us": {"median": statistics.median(ingest_us), "p95": q(ingest_us, .95)},
    "tool_exec_us": {"median": statistics.median(tool_us), "p95": q(tool_us, .95)},
    "decide_median_by_suite_us": per_suite,
    "cpu": "2 vCPU cloud sandbox, Python 3.13",
}
json.dump(out, open("results/latency_micro.json", "w"), indent=1)
print(json.dumps(out, indent=1))
