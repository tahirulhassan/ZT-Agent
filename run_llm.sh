#!/bin/bash
cd "$(dirname "$0")"
mkdir -p logs
python3 -u -W ignore llm_eval.py "$1" "$2" benign >> "logs/llm_$1.log" 2>&1
python3 -u -W ignore llm_eval.py "$1" "$2" attack "$3" 7 >> "logs/llm_$1.log" 2>&1
echo FINISHED $(date) >> "logs/llm_$1.log"
