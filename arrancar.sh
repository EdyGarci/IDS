#!/usr/bin/env bash
# Arranca el motor IDS y el panel web juntos.
cd "$(dirname "$0")"
trap 'kill 0' EXIT
echo ">> Motor de captura..."
venv/bin/python3 ids.py &
sleep 2
echo ">> Panel web..."
venv/bin/python3 -m web.servidor &
wait
