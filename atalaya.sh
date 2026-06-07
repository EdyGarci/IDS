#!/usr/bin/env bash
# ============================================================
#  ATALAYA IDS - Control de arranque/parada
#  Uso:  ./atalaya.sh {start|stop|restart|status|logs}
# ============================================================
cd "$(dirname "$0")"
PY="venv/bin/python3"

estado(){ pgrep -af "ids.py|web.servidor" | grep -v pgrep || echo "  (detenido)"; }

case "${1:-status}" in
  start)
    if pgrep -f "ids.py" >/dev/null; then echo "Ya esta corriendo."; estado; exit 0; fi
    echo ">> Arrancando motor IDS..."
    nohup $PY ids.py > logs/run_ids.log 2>&1 &
    sleep 2
    echo ">> Arrancando panel web..."
    nohup $PY -m web.servidor > logs/run_web.log 2>&1 &
    sleep 2
    IP=$(ip route get 8.8.8.8 2>/dev/null | grep -oP 'src \K\S+')
    echo ">> ATALAYA en marcha. Panel: http://${IP:-<ip>}:8080"
    estado ;;
  stop)
    echo ">> Deteniendo ATALAYA..."
    pkill -f "ids.py"; pkill -f "web.servidor"; sleep 1
    echo "   detenido."; estado ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  status) echo "Procesos ATALAYA:"; estado ;;
  logs) tail -n 30 -f logs/run_ids.log logs/run_web.log ;;
  *) echo "Uso: $0 {start|stop|restart|status|logs}"; exit 1 ;;
esac
