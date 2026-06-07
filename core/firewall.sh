#!/usr/bin/env bash
# ============================================================
#  ATALAYA IDS - Helper de cortafuegos (capacidad IPS)
#  Inserta/quita reglas DROP en una cadena dedicada.
#  Se ejecuta via sudo acotado. Valida la IP antes de actuar.
#    firewall.sh block   <ip>
#    firewall.sh unblock <ip>
#    firewall.sh list
# ============================================================
set -e
ACCION="${1:-}"; IP="${2:-}"
CHAIN="ATALAYA_BLOCK"

# Validacion estricta: solo caracteres de IPv4/IPv6
if [ "$ACCION" != "list" ]; then
  if ! [[ "$IP" =~ ^[0-9a-fA-F:.]+$ ]]; then echo "IP invalida"; exit 2; fi
fi

# Elegir iptables o ip6tables segun la IP
if [[ "$IP" == *:* ]]; then IPT=ip6tables; else IPT=iptables; fi

asegurar_cadena(){
  $IPT -nL "$CHAIN" >/dev/null 2>&1 || $IPT -N "$CHAIN"
  $IPT -C INPUT   -j "$CHAIN" 2>/dev/null || $IPT -I INPUT   -j "$CHAIN"
  $IPT -C OUTPUT  -j "$CHAIN" 2>/dev/null || $IPT -I OUTPUT  -j "$CHAIN"
  $IPT -C FORWARD -j "$CHAIN" 2>/dev/null || $IPT -I FORWARD -j "$CHAIN"
}

case "$ACCION" in
  block)
    asegurar_cadena
    $IPT -C "$CHAIN" -s "$IP" -j DROP 2>/dev/null || $IPT -A "$CHAIN" -s "$IP" -j DROP
    $IPT -C "$CHAIN" -d "$IP" -j DROP 2>/dev/null || $IPT -A "$CHAIN" -d "$IP" -j DROP
    echo "OK bloqueada $IP" ;;
  unblock)
    $IPT -D "$CHAIN" -s "$IP" -j DROP 2>/dev/null || true
    $IPT -D "$CHAIN" -d "$IP" -j DROP 2>/dev/null || true
    echo "OK desbloqueada $IP" ;;
  list)
    iptables -nL "$CHAIN" 2>/dev/null || echo "(cadena vacia)" ;;
  *) echo "uso: $0 {block|unblock|list} <ip>"; exit 1 ;;
esac
