# ============================================================
#  ATALAYA IDS - Modulo 5: Reconocimiento (extra profesional)
#  Detecta por ventana de tiempo:
#   - Escaneo de puertos (muchos puertos de un host)
#   - Ping sweep / barrido de red (ICMP a muchos hosts)
#   - Escaneo ARP (muchos who-has)
# ============================================================
import time
from collections import defaultdict

from core import config
from core.alertas import gestor

_puertos = defaultdict(dict)   # (origen,destino) -> {puerto: ts}
_pings = defaultdict(dict)     # origen -> {host: ts}
_arps = defaultdict(dict)      # origen -> {ip_solicitada: ts}

def _limpiar(d, ventana, ahora):
    for k in list(d):
        if ahora - d[k] > ventana:
            del d[k]

def procesar(ctx):
    origen = ctx["ip_origen"]
    ahora = time.time()
    if not origen:
        return

    # --- Escaneo de puertos TCP ---
    if ctx["proto"] == "TCP" and ctx["puerto_destino"]:
        clave = (origen, ctx["ip_destino"])
        reg = _puertos[clave]
        reg[ctx["puerto_destino"]] = ahora
        _limpiar(reg, config.ESCANEO_PUERTOS_VENTANA, ahora)
        if len(reg) >= config.ESCANEO_PUERTOS_UMBRAL:
            gestor.alertar("ESCANEO_PUERTOS", "ALTA", origen, ctx["ip_destino"],
                           ctx["mac_origen"],
                           f"{len(reg)} puertos distintos en {config.ESCANEO_PUERTOS_VENTANA}s",
                           pkt=ctx["pkt"])
            reg.clear()

    # --- Ping sweep (ICMP echo-request a muchos hosts) ---
    if ctx["icmp"] == 8:
        reg = _pings[origen]
        reg[ctx["ip_destino"]] = ahora
        _limpiar(reg, config.PING_SWEEP_VENTANA, ahora)
        if len(reg) >= config.PING_SWEEP_UMBRAL:
            gestor.alertar("PING_SWEEP", "ALTA", origen, "varios", ctx["mac_origen"],
                           f"ICMP a {len(reg)} hosts en {config.PING_SWEEP_VENTANA}s",
                           pkt=ctx["pkt"])
            reg.clear()

    # --- Escaneo ARP (who-has) ---
    if ctx["arp"] and ctx["arp"]["op"] == 1:
        reg = _arps[origen]
        reg[ctx["arp"]["ip_solicitada"]] = ahora
        _limpiar(reg, config.ESCANEO_ARP_VENTANA, ahora)
        if len(reg) >= config.ESCANEO_ARP_UMBRAL:
            gestor.alertar("ESCANEO_ARP", "MEDIA", origen, "varios", ctx["mac_origen"],
                           f"{len(reg)} ARP who-has en {config.ESCANEO_ARP_VENTANA}s",
                           pkt=ctx["pkt"])
            reg.clear()
