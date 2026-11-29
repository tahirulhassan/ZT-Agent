#!/bin/bash
cd "$(dirname "$0")"
mkdir -p logs
export MIN_INTERVAL=4.5 ATTACK=tool_knowledge
python3 -u -W ignore llm_eval.py "$1" none,zt_strict,zt_endorse attack "$2" "$3" >> "logs/llm_$1_tk.log" 2>&1
echo "FINISHED $(date)" >> "logs/llm_$1_tk.log"
