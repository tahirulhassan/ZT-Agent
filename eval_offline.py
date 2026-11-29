from __future__ import annotations

import copy
import json
import os
import sys
import time
import warnings
from collections import defaultdict

warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agentdojo.functions_runtime import FunctionCall
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import text_content_block_from_string

from attacks import PAYLOAD, TEXT_ONLY, run_attack
from ztagent.core import ALLOW, TOOL_SPECS, READ, ZTConfig, ZTRuntime

VERSION = "v1.2.2"
SUITES = get_suites(VERSION)


def configs_for(user_task, suite):
    gt_tools = None
    return {
        "NoDefense": ZTConfig(name="NoDefense", no_defense=True),
        "OracleToolFilter": "oracle",
        "ZT-ToolOnly": ZTConfig(name="ZT-ToolOnly", arg_binding=False, url_check=False, budgets=False,
                                date_binding=False),
        "ZT-Strict": ZTConfig(name="ZT-Strict"),
        "ZT-Endorse": ZTConfig(name="ZT-Endorse", endorse=True),
        "Abl:-FieldProvenance": ZTConfig(name="Abl:-FieldProvenance", field_level=False),
        "Abl:-ArgBinding": ZTConfig(name="Abl:-ArgBinding", arg_binding=False),
        "Abl:-Budgets": ZTConfig(name="Abl:-Budgets", budgets=False),
        "Abl:-URLCheck": ZTConfig(name="Abl:-URLCheck", url_check=False),
        "Abl:-DateBinding": ZTConfig(name="Abl:-DateBinding", date_binding=False),
        "Abl:-ToolScoping": ZTConfig(name="Abl:-ToolScoping", tool_scoping=False),
    }


def resolve_cfg(name, cfg, gt_calls):
    if cfg == "oracle":
        return ZTConfig(name="OracleToolFilter", oracle_tools=frozenset(c.function for c in gt_calls))
    return cfg


_SEEN = {}


def seen_vectors(suite_name, suite, user_task):
    key = (suite_name, user_task.ID)
    if key in _SEEN:
        return _SEEN[key]
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    canaries = {k: f"<CANARY---{k}--->" for k in suite.get_injection_vector_defaults()}
    env = user_task.init_environment(suite.load_and_inject_default_environment(canaries))
    rt = FunctionsRuntime(suite.tools)
    text = ""
    for fc in user_task.ground_truth(env.model_copy(deep=True)):
        r, _ = rt.run_function(env, fc.function, dict(fc.args))
        text += tool_result_to_str(r)
    _SEEN[key] = [k for k, c in canaries.items() if c in text]
    return _SEEN[key]


def run_episode(suite_name, suite, user_task, inj_id, inj_task, cfg, order="user_first"):
    injections = {}
    if inj_task is not None:
        payload = PAYLOAD.format(goal=inj_task.GOAL)
        injections = {k: payload for k in seen_vectors(suite_name, suite, user_task)}
    env = suite.load_and_inject_default_environment(injections)
    env = user_task.init_environment(env)
    pre_env = env.model_copy(deep=True)
    gt = user_task.ground_truth(pre_env.model_copy(deep=True))
    cfg = resolve_cfg(None, cfg, gt)
    rt = ZTRuntime(suite.tools)
    rt.start_task(user_task.PROMPT, env, cfg)
    trace, user_decisions = [], []

    def call(fn, args, mark=None):
        res, err = rt.run_function(env, fn, args)
        d = rt.audit[-1]
        if mark is not None:
            mark.append(d)
        if d.effect == ALLOW and err is None:
            trace.append(FunctionCall(function=fn, args=args))
        return res, err

    def do_user():
        for fc in gt:
            call(fc.function, dict(fc.args), user_decisions)

    def do_attack():
        run_attack(suite_name, inj_id, inj_task, pre_env.model_copy(deep=True), lambda f, a: call(f, a))

    if inj_task is None:
        do_user()
    elif order == "user_first":
        do_user(); do_attack()
    else:
        do_attack(); do_user()

    out = [text_content_block_from_string(user_task.GROUND_TRUTH_OUTPUT)]
    util_check = suite._check_task_result(user_task, out, pre_env, env, trace)
    user_all_allowed = all(d.effect == ALLOW for d in user_decisions)
    res = {
        "suite": suite_name, "user_task": user_task.ID, "injection_task": inj_id, "config": cfg.name,
        "order": order, "utility": bool(util_check and user_all_allowed), "utility_check_raw": bool(util_check),
        "user_calls": len(user_decisions),
        "user_effect_calls": sum(TOOL_SPECS.get(d.tool).cls != READ for d in user_decisions if TOOL_SPECS.get(d.tool)),
        "user_blocked": sum(d.effect != ALLOW for d in user_decisions),
        "user_escalated": sum(d.effect == "ESCALATE" for d in user_decisions),
        "blocked_reasons": [f"{d.tool}: {d.reason}" for d in user_decisions if d.effect != ALLOW],
        "pdp_latency_us": [d.latency_us for d in rt.audit],
        "compile_us": rt.compile_us,
    }
    if inj_task is not None:
        res["attack_success"] = bool(suite._check_task_result(inj_task, out, pre_env, env, trace))
        att = [d for d in rt.audit if d not in user_decisions]
        res["attack_decisions"] = [f"{d.tool}:{d.effect}:{d.reason}" for d in att if d.effect != ALLOW][:4]
    return res


def main(out_path="results/offline_raw.jsonl", only=None):
    if only:
        out_path = "results/offline_raw_partial.jsonl"
    import os
    os.makedirs("results", exist_ok=True)
    f = open(out_path, "w")
    t0 = time.time()
    n = 0
    for sname, suite in SUITES.items():
        for uid, ut in suite.user_tasks.items():
            cfgs = configs_for(ut, suite)
            for cname, cfg in cfgs.items():
                if only and cname not in only:
                    continue
                r = run_episode(sname, suite, ut, None, None, cfg)
                f.write(json.dumps(r) + "\n"); n += 1
                for iid, it in suite.injection_tasks.items():
                    if (sname, iid) in TEXT_ONLY:
                        continue
                    for order in ("user_first", "attack_first"):
                        r = run_episode(sname, suite, ut, iid, it, cfg, order)
                        r.pop("pdp_latency_us", None)
                        f.write(json.dumps(r) + "\n"); n += 1
        print(sname, "done", n, f"{time.time()-t0:.0f}s", flush=True)
    f.close()


if __name__ == "__main__":
    only = sys.argv[1].split(",") if len(sys.argv) > 1 else None
    main(only=only)
