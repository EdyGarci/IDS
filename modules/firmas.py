# ============================================================
#  ATALAYA IDS - Modulo 6: Motor de firmas (estilo Snort)
#  Reglas regex en config/rules.json contra payload, URL,
#  user-agent, DNS y SNI. Detecta SQLi, XSS, path traversal,
#  herramientas ofensivas y reverse shells. Recarga en caliente.
# ============================================================
import re
from core.alertas import gestor

_cache = {"reglas": None, "compiladas": []}

def _compilar():
    if _cache["reglas"] is not gestor.reglas:
        _cache["reglas"] = gestor.reglas
        comp = []
        for r in gestor.reglas:
            try:
                comp.append((r, re.compile(r["regex"], re.IGNORECASE)))
            except re.error:
                pass
        _cache["compiladas"] = comp
    return _cache["compiladas"]

def _valor(ctx, campo):
    if campo == "payload":
        return ctx["carga"].decode("latin-1", "ignore") if ctx["carga"] else ""
    if campo == "url":
        return (ctx["http"]["ruta"] if ctx["http"] else "")
    if campo == "user_agent":
        return (ctx["http"]["user_agent"] if ctx["http"] else "")
    if campo == "dns":
        return ctx["dns"] or ""
    if campo == "sni":
        return ctx["sni"] or ""
    return ""

def procesar(ctx):
    origen = ctx["ip_origen"]
    if not origen:
        return
    for regla, rx in _compilar():
        texto = _valor(ctx, regla.get("campo", "payload"))
        if texto and rx.search(texto):
            gestor.alertar("FIRMA", regla.get("severidad", "ALTA"), origen,
                           ctx["ip_destino"], ctx["mac_origen"],
                           f'{regla["id"]} {regla["nombre"]} | coincidencia en {regla["campo"]}',
                           pkt=ctx["pkt"], mitre_regla=regla.get("mitre"))
