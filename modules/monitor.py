# ============================================================
#  ATALAYA IDS - Modulo 2: Monitoreo de sitios visitados
#  Bitacora en tiempo real de dominios DNS, hosts HTTP y
#  dominios HTTPS por SNI. No alerta: solo registra trafico.
# ============================================================
from core import config
from core.logger import registrar_sitio

_IPS_PROPIAS = config.ips_y_macs_propias()[0]

def procesar(ctx):
    origen = ctx["ip_origen"]
    if not origen:
        return
    # DNS (consultas)
    if ctx["dns"]:
        registrar_sitio(origen, "DNS", ctx["dns"])
    # HTTP (host + ruta + metodo)
    if ctx["http"] and ctx["http"]["host"]:
        h = ctx["http"]
        registrar_sitio(origen, "HTTP", h["host"], f'{h["metodo"]} {h["ruta"]}')
    # HTTPS por SNI
    if ctx["sni"]:
        registrar_sitio(origen, "HTTPS", ctx["sni"])
