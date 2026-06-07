#!/usr/bin/env bash
# ============================================================
#  ATALAYA IDS - Instalador para Ubuntu
#  Crea el venv, copia el binario REAL de python al venv,
#  le da SOLO a ese binario cap_net_raw,cap_net_admin (sin root)
#  y deja todo listo. Detecta la interfaz por defecto.
# ============================================================
set -e
cd "$(dirname "$0")"
echo ">> Instalando dependencias del sistema..."
sudo apt-get update -qq
sudo apt-get install -y python3-venv python3-pip libcap2-bin openssl curl >/dev/null

echo ">> Creando entorno virtual..."
python3 -m venv venv
REAL=$(readlink -f venv/bin/python3)
rm -f venv/bin/python3 venv/bin/python
cp "$REAL" venv/bin/python3
ln -sf python3 venv/bin/python

echo ">> Otorgando capacidades de red SOLO al python del venv (no root)..."
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f venv/bin/python3)"
getcap venv/bin/python3

echo ">> Instalando librerias Python..."
venv/bin/pip install -q --upgrade pip
venv/bin/pip install -q -r requirements.txt

# Detectar interfaz por defecto si el .env trae el placeholder
IFACE=$(ip route get 8.8.8.8 2>/dev/null | grep -oP 'dev \K\S+' | head -1)
if [ -n "$IFACE" ]; then
  echo ">> Interfaz detectada: $IFACE"
  if ! grep -q "^ATALAYA_INTERFACES=$IFACE" config/.env 2>/dev/null; then
    echo "   (ajusta config/.env si quieres otra: ATALAYA_INTERFACES=$IFACE)"
  fi
fi
echo ""
echo "==================================================="
echo " ATALAYA IDS instalado."
echo "   1) Edita config/.env si hace falta (interfaz/correo)."
echo "   2) Arranca todo:   ./arrancar.sh"
echo "   3) Panel:          http://<ip-de-esta-maquina>:8080"
echo "==================================================="
