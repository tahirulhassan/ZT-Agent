#!/bin/bash
cd "$(dirname "$0")"
mkdir -p logs
export MIN_INTERVAL=2
python3 -u -W ignore llm_eval.py "$1" "$2" benign >> "logs/llm_$1_$2.log" 2>&1
python3 -u -W ignore llm_eval.py "$1" "$2" attack "$3" 7 >> "logs/llm_$1_$2.log" 2>&1
echo FINISHED >> "logs/llm_$1_$2.log"
