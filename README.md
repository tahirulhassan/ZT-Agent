# ZT-Agent prototype + evaluation code

```
ztagent/core.py      ZT-Agent: tool registry, intent compiler, provenance store, PDP, ZTRuntime (PEP)
attacks.py           attacker oracles (hijacked-agent model) + injection payload
eval_offline.py      compromised-agent evaluation on AgentDojo v1.2.2 (no LLM needed)
analyze_offline.py   metrics -> results/offline_summary.json
llm_eval.py          end-to-end LLM-agent evaluation (Gemini API); resumable
analyze_llm.py       paired LLM metrics -> results/llm_summary.json
bench_latency.py     overhead micro-benchmark -> results/latency_micro.json
make_figures.py      paper figures -> figures/*.pdf|png
RESULTS.md           results write-up (numbers used in the paper)
adaptive_attacks.py  six adaptive (policy-aware) attack families + episode runner
eval_adaptive.py     runs adaptive attacks and the hardened variants (ZT-*+H)
stats.py             95% Wilson / cluster-bootstrap CIs, exact McNemar tests -> results/stats_summary.json
repeat_runs.py       determinism check: full re-runs compared episode by episode
paper_tables.py      generates the IEEE paper's tables (with CIs) and macros
progent_baseline.py  direct Progent baseline (Progent's own secagent code + its AgentDojo config) and the
                     ZT-Agent AND Progent conjunction, same harness, 912 pairs + adaptive families
injecagent_eval.py   held-out benchmark: InjecAgent (1,054 cases, 80 unseen tools), ZT-Agent + Progent
run_llm5.sh          end-to-end LLM runs with AgentDojo's tool_knowledge attack
run_progent_gemma.sh Progent with an open-weight policy model (gemma-4-31b-it), resumable
progent_model_check.py  paired comparison on the tasks that have Gemma policies (86/97)
dataset/             benchmark tasks, attacker goals, all episode results as CSV (AgentDojo 21,505;
                     Progent/conjunction 14,396; InjecAgent 73,642; LLM 638), Progent policies,
                     InjecAgent tool annotations
```
Reproduce: `pip install agentdojo==0.1.35 matplotlib` -> `python eval_offline.py` -> `python analyze_offline.py`
-> `python make_figures.py`.
Adaptive + hardened: `python eval_adaptive.py adaptive` and `python eval_adaptive.py hardened`, then `python stats.py`. LLM runs: put `GOOGLE_API_KEY=...` in `../.env`, then
`python llm_eval.py <model> none,zt_strict,zt_endorse benign|attack <k_per_suite> <seed>`.

External code (not redistributed; clone at these commits next to this folder, in `../ext/`):
* Progent  https://github.com/sunblaze-ucb/progent  @ 3e797539fbcd55b92459d627e29fdaef16b9089a
  (`pip install --no-deps -e ext/progent` + `jsonschema docstring_parser z3-solver`)
* InjecAgent https://github.com/uiuc-kang-lab/InjecAgent @ f19c9f2c79a41046eb13c03c51a24c567a8ffa07 (data only)

Progent baseline: `python progent_baseline.py gen` (1 LLM call per task; cached in
`results/progent_policies.json`, so the evaluation itself is reproducible without any API key), then
`python progent_baseline.py eval` and `python progent_baseline.py adaptive`, then `python stats.py`.
Held-out: `python injecagent_eval.py gen` (Progent policies, cached) and `python injecagent_eval.py eval`.
