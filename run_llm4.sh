#!/bin/bash
cd "$(dirname "$0")"
mkdir -p logs
export MIN_INTERVAL=4.5
python3 -u -W ignore llm_eval.py "$1" none,zt_strict,zt_endorse attack "$2" "$4" >> "logs/llm_$1.log" 2>&1
python3 -u -W ignore llm_eval.py "$1" none,zt_strict,zt_endorse benign "$3" "$4" >> "logs/llm_$1.log" 2>&1
echo "FINISHED $(date)" >> "logs/llm_$1.log"
