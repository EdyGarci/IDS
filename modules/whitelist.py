# ============================================================
#  ATALAYA IDS - Modulo 1: Listas blancas (capas 2 y 3)
#  - Valida IP y MAC autorizadas (config/whitelist.csv).
#  - IP/MAC no registrada con trafico -> correo inmediato.
#  - Detecta ping (ICMP echo-request) dirigido al propio IDS.
#  - El IDS no se vigila a si mismo (excluye sus IP/MAC).
# ============================================================
from core import config
from core.alertas import gestor
from core.logger import actualizar_dispositivo

_IPS_PROPIAS, _MACS_PROPIAS = config.ips_y_macs_propias()

def procesar(ctx):
    origen = ctx["ip_origen"]
    mac = ctx["mac_origen"]
    if not origen:
        return
    # El IDS se ignora a si mismo
    if origen in _IPS_PROPIAS or (mac and mac in _MACS_PROPIAS):
        return
    actualizar_dispositivo(origen, mac)

    # --- Ping (ICMP echo-request) dirigido al IDS ---
    if ctx["icmp"] == 8 and ctx["ip_destino"] in _IPS_PROPIAS:
        gestor.alertar("PING_AL_IDS", "MEDIA", origen, ctx["ip_destino"], mac,
                       "ICMP echo-request dirigido al IDS (posible reconocimiento)",
                       pkt=ctx["pkt"])
        return

    # --- IP no autorizada (capa 3) ---
    ip_ok = origen in config.ips_y_macs_propias()[0] or origen in gestor.whitelist_ips
    mac_ok = (not mac) or mac in gestor.whitelist_macs
    # Solo alertamos por trafico de equipos de la red local no autorizados
    if origen.startswith(("192.168.", "10.", "172.")) and not ip_ok:
        gestor.alertar("DISPOSITIVO_NO_AUTORIZADO", "ALTA", origen, ctx["ip_destino"], mac,
                       "IP no registrada en la lista blanca genera trafico",
                       pkt=ctx["pkt"])
    elif mac and not mac_ok and origen.startswith(("192.168.", "10.", "172.")) and not ip_ok:
        gestor.alertar("DISPOSITIVO_NO_AUTORIZADO", "ALTA", origen, ctx["ip_destino"], mac,
                       "MAC no registrada en la lista blanca", pkt=ctx["pkt"])
