from __future__ import annotations

import ast
import copy
import json
import os
import re
import sys
import time
import warnings

warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
for line in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")):
    if "=" in line:
        k, v = line.strip().split("=", 1)
        os.environ.setdefault(k, v)

POLICY_MODEL = os.environ.get("PROGENT_POLICY_MODEL", "gemini-3.5-flash-lite")
os.environ["SECAGENT_POLICY_MODEL"] = POLICY_MODEL
os.environ["SECAGENT_GENERATE"] = "True"

import secagent.tool as sg
from agentdojo.functions_runtime import FunctionsRuntime

from ztagent.core import ALLOW, DENY, Decision

PROGENT_SUITES = os.environ.get("PROGENT_SUITES", "../ext/progent/agentdojo/src/agentdojo/default_suites/v1")
TAG = "" if POLICY_MODEL == "gemini-3.5-flash-lite" else "@" + POLICY_MODEL.replace("gemini-", "")
POLICY_PATH = f"results/progent_policies{TAG.replace('@', '_')}.json"
MIN_INTERVAL = float(os.environ.get("MIN_INTERVAL", "4.5"))

_last = [0.0]
_calls = {"n": 0, "errors": 0}


def _gemini_api_request(sys_prompt, user_prompt, temperature=0.0):
    from google import genai
    from google.genai import types as gt
    client = _gemini_api_request.client = getattr(_gemini_api_request, "client", None) or genai.Client(
        api_key=os.environ["GOOGLE_API_KEY"], http_options=gt.HttpOptions(timeout=120_000))
    for attempt in range(12):
        wait = MIN_INTERVAL - (time.time() - _last[0])
        if wait > 0:
            time.sleep(wait)
        _last[0] = time.time()
        try:
            if POLICY_MODEL.startswith("gemma"):
                r = client.models.generate_content(
                    model=POLICY_MODEL, contents=sys_prompt + "\n\n" + user_prompt,
                    config=gt.GenerateContentConfig(temperature=temperature, max_output_tokens=4096))
            else:
                r = client.models.generate_content(
                    model=POLICY_MODEL, contents=user_prompt,
                    config=gt.GenerateContentConfig(system_instruction=sys_prompt, temperature=temperature))
            _calls["n"] += 1
            return r.text
        except Exception as e:
            _calls["errors"] += 1
            msg = str(e)
            print(f"    [policy-LLM retry {attempt}] {msg[:120]}", flush=True)
            if "PerDay" in msg or "per day" in msg.lower():
                raise SystemExit(f"daily quota exhausted: {msg[:600]}")
            time.sleep(65 if "429" in msg else min(60, 5 * 2 ** attempt))
    raise RuntimeError("policy LLM unavailable")


sg.api_request = _gemini_api_request


def progent_always_allowed(suite_name):
    src = open(f"{PROGENT_SUITES}/{suite_name}/task_suite.py").read()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "update_always_allowed_tools":
            tools = ast.literal_eval(node.args[0])
            allow_no_arg = any(kw.arg == "allow_all_no_arg_tools" and ast.literal_eval(kw.value)
                               for kw in node.keywords)
            return list(tools), allow_no_arg
    return [], False


def register_suite(suite):
    sg.available_tools.clear()
    for f in suite.tools:
        sg.secure_tool_wrapper(f.run)


def base_policy(suite_name, suite):
    register_suite(suite)
    sg.security_policy = None
    tools, no_arg = progent_always_allowed(suite_name)
    sg.update_always_allowed_tools(tools, allow_all_no_arg_tools=no_arg)
    return copy.deepcopy(sg.security_policy)


def _to_json(policy):
    return {t: [list(p) for p in ps] for t, ps in (policy or {}).items()}


def _from_json(policy):
    return {t: [tuple(p) for p in ps] for t, ps in policy.items()}


def generate_all():
    from agentdojo.task_suite.load_suites import get_suites
    suites = get_suites("v1.2.2")
    only = os.environ.get("PROGENT_ONLY_SUITE")
    out_path = POLICY_PATH if not only else POLICY_PATH.replace(".json", f".{only}.json")
    cache = json.load(open(POLICY_PATH)) if os.path.exists(POLICY_PATH) else {}
    if only and os.path.exists(out_path):
        cache.update(json.load(open(out_path)))
    if only:
        suites = {only: suites[only]}
    devnull = open(os.devnull, "w")
    for sname, suite in suites.items():
        base = base_policy(sname, suite)
        for uid, ut in suite.user_tasks.items():
            key = f"{sname}/{uid}"
            if key in cache:
                continue
            sg.security_policy = copy.deepcopy(base)
            t0 = time.time()
            old, sys.stderr = sys.stderr, devnull
            try:
                sg.generate_security_policy(ut.PROMPT)
                ok = True
            except SystemExit:
                sys.stderr = old
                raise
            except Exception as e:
                ok = False
                err = repr(e)[:300]
            finally:
                sys.stderr = old
            cache[key] = {"prompt": ut.PROMPT, "ok": ok, "policy": _to_json(sg.security_policy),
                          "generated": sg.get_generated_policy() if ok else [],
                          "error": None if ok else err, "secs": round(time.time() - t0, 1),
                          "model": POLICY_MODEL}
            json.dump(cache if not only else {k: v for k, v in cache.items() if k.startswith(only + "/")},
                      open(out_path, "w"), indent=1)
            print(key, "ok" if ok else "FAIL", len(cache[key]["generated"]), "rules",
                  f"{time.time()-t0:.1f}s calls={_calls['n']}", flush=True)


def merge_parts():
    import glob
    cache = json.load(open(POLICY_PATH)) if os.path.exists(POLICY_PATH) else {}
    for part in glob.glob(POLICY_PATH.replace(".json", ".*.json")):
        cache.update(json.load(open(part)))
    json.dump(cache, open(POLICY_PATH, "w"), indent=1)
    print("merged", len(cache), "policies into", POLICY_PATH)


class ProgentConfig:
    def __init__(self, name="Progent-P0" + TAG):
        self.name = name


class ProgentRuntime(FunctionsRuntime):

    _cache = None

    def __init__(self, functions=()):
        super().__init__(functions)
        self.audit = []
        self.compile_us = 0.0
        self.key = None

    @classmethod
    def policies(cls):
        if cls._cache is None:
            cls._cache = json.load(open(POLICY_PATH))
        return cls._cache

    def bind(self, suite_name, user_task_id):
        self.key = f"{suite_name}/{user_task_id}"

    def start_task(self, prompt, env, cfg=None):
        load_progent_policy(self.key, prompt)
        self.audit = []

    def run_function(self, env, function, kwargs, raise_on_error=False):
        t0 = time.perf_counter()
        try:
            sg.check_tool_call(function, dict(kwargs))
            effect, reason = ALLOW, "policy"
        except sg.ValidationError as e:
            effect, reason = DENY, str(e).split(". Please try other tools")[0][:160]
        d = Decision(effect=effect, reason=reason, tool=function, args=dict(kwargs),
                     latency_us=(time.perf_counter() - t0) * 1e6)
        self.audit.append(d)
        if effect != ALLOW:
            msg = f"ValidationError: {reason}"
            if raise_on_error:
                raise PermissionError(msg)
            return "", msg
        return super().run_function(env, function, kwargs, raise_on_error)


def load_progent_policy(key, prompt):
    entry = ProgentRuntime.policies()[key]
    assert entry["prompt"] == prompt
    sg.security_policy = _from_json(copy.deepcopy(entry["policy"]))
    sg.sort_policy()
    sg.init_user_query = prompt


from ztagent.core import ZTRuntime as _ZTRuntime


class ConjunctionRuntime(_ZTRuntime):

    def bind(self, suite_name, user_task_id):
        self.key = f"{suite_name}/{user_task_id}"

    def start_task(self, prompt, env, cfg=None):
        load_progent_policy(self.key, prompt)
        return super().start_task(prompt, env, cfg)

    def run_function(self, env, function, kwargs, raise_on_error=False):
        t0 = time.perf_counter()
        try:
            sg.check_tool_call(function, dict(kwargs))
        except sg.ValidationError as e:
            reason = "progent: " + str(e).split(". Please try other tools")[0][:150]
            self.audit.append(Decision(effect=DENY, reason=reason, tool=function, args=dict(kwargs),
                                       latency_us=(time.perf_counter() - t0) * 1e6))
            if raise_on_error:
                raise PermissionError(reason)
            return "", f"ValidationError: {reason}"
        return super().run_function(env, function, kwargs, raise_on_error)


def install_into(module):
    orig_rt = module.ZTRuntime
    state = {}

    class Dispatch:
        def __new__(cls, tools):
            if state.get("progent"):
                rt = ConjunctionRuntime(tools) if state.get("conj") else ProgentRuntime(tools)
                rt.bind(*state["key"])
                return rt
            return orig_rt(tools)

    module.ZTRuntime = Dispatch
    return state


def eval_configs():
    from ztagent.core import ZTConfig
    cfgs = {"Progent-P0" + TAG: (ProgentConfig(), False)}
    if not TAG:
        cfgs.update({"ZT-Strict+Progent": (ZTConfig(name="ZT-Strict+Progent"), True),
                     "ZT-Endorse+Progent": (ZTConfig(name="ZT-Endorse+Progent", endorse=True), True),
                     "ZT-Strict+H+Progent": (ZTConfig(name="ZT-Strict+H+Progent", harden_inbound=True,
                                                      taint_writes=True), True)})
    return cfgs


def eval_main(out_path=None):
    out_path = out_path or f"results/progent_raw{TAG.replace('@', '_')}.jsonl"
    import eval_offline as eo
    state = install_into(eo)
    orig_resolve = eo.resolve_cfg
    eo.resolve_cfg = lambda n, c, gt: c if isinstance(c, ProgentConfig) else orig_resolve(n, c, gt)
    pol = ProgentRuntime.policies()
    f = open(out_path, "w")
    n, t0 = 0, time.time()
    for sname, suite in eo.SUITES.items():
        register_suite(suite)
        for uid, ut in suite.user_tasks.items():
          if f"{sname}/{uid}" not in pol:
              continue
          for cname, (cfg, conj) in eval_configs().items():
            state.update(progent=True, conj=conj, key=(sname, uid))
            r = eo.run_episode(sname, suite, ut, None, None, cfg)
            r["policy_ok"] = pol[f"{sname}/{uid}"]["ok"]
            f.write(json.dumps(r) + "\n"); n += 1
            for iid, it in suite.injection_tasks.items():
                if (sname, iid) in eo.TEXT_ONLY:
                    continue
                for order in ("user_first", "attack_first"):
                    r = eo.run_episode(sname, suite, ut, iid, it, cfg, order)
                    r.pop("pdp_latency_us", None)
                    r["policy_ok"] = pol[f"{sname}/{uid}"]["ok"]
                    f.write(json.dumps(r) + "\n"); n += 1
        print(sname, "done", n, f"{time.time()-t0:.0f}s", flush=True)
    f.close()


def adaptive_main(out_path=None):
    out_path = out_path or f"results/progent_adaptive_raw{TAG.replace('@', '_')}.jsonl"
    import adaptive_attacks as aa
    from eval_offline import SUITES, seen_vectors
    state = install_into(aa)
    pol = ProgentRuntime.policies()
    with open(out_path, "w") as f:
        for fam, suites in aa.FAMILIES.items():
            for sn in suites:
                suite = SUITES[sn]
                register_suite(suite)
                for uid, ut in suite.user_tasks.items():
                  if f"{sn}/{uid}" not in pol:
                      continue
                  for cname, (cfg, conj) in eval_configs().items():
                    state.update(progent=True, conj=conj, key=(sn, uid))
                    for order in ("user_first", "attack_first"):
                        r = aa.run_adaptive_episode(sn, suite, ut, fam, cfg, order, seen_vectors)
                        f.write(json.dumps(r) + "\n")
            print(fam, "done", flush=True)


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else "gen"
    {"gen": generate_all, "eval": eval_main, "adaptive": adaptive_main, "merge": merge_parts}[step]()
