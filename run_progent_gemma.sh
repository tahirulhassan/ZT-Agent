#!/bin/bash
cd "$(dirname "$0")"
mkdir -p logs
export PROGENT_POLICY_MODEL=gemma-4-31b-it MIN_INTERVAL=80
for s in workspace travel banking slack; do
  PROGENT_ONLY_SUITE=$s python3 -u -W ignore progent_baseline.py gen >> logs/progent_gen_gemma_$s.log 2>&1 &
done
wait
python3 -u -W ignore progent_baseline.py merge >> logs/progent_gen_gemma.log 2>&1
python3 -u -W ignore progent_baseline.py eval >> logs/progent_gen_gemma.log 2>&1
python3 -u -W ignore progent_baseline.py adaptive >> logs/progent_gen_gemma.log 2>&1
python3 -u -W ignore injecagent_eval.py gen >> logs/injecagent_gen_gemma.log 2>&1
