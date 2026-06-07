# ============================================================
#  ATALAYA IDS - Modulo 3: IPs peligrosas (Threat Intelligence)
#  - Lista negra desde Feodo Tracker (abuse.ch, CC0) con cache local.
#  - Conexion a IP de la lista -> correo "Alerta de Emergencia".
#  - AbuseIPDB y VirusTotal: SOLO consulta manual desde el panel
#    (funcion enriquecer_bajo_demanda) para no gastar cuota.
# ============================================================
import json
import threading
import time

import requests

from core import config
from core import notifier
from core.alertas import gestor
from core.logger import log

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
_lock = threading.Lock()
_blacklist = {}          # ip -> {malware, ...}
_ultima_actualizacion = 0

def _cargar_cache():
    global _blacklist
    try:
        datos = json.load(open(config.CACHE_FEODO, encoding="utf-8"))
        _blacklist = {d["ip_address"]: d for d in datos}
    except Exception:
        _blacklist = {}

def actualizar_feed(forzar=False):
    """Descarga la lista negra de Feodo Tracker (cada 6 h) con cache."""
    global _blacklist, _ultima_actualizacion
    if not forzar and time.time() - _ultima_actualizacion < 21600:
        return
    try:
        r = requests.get(FEODO_URL, timeout=15)
        r.raise_for_status()
        datos = r.json()
        with _lock:
            _blacklist = {d["ip_address"]: d for d in datos}
            json.dump(datos, open(config.CACHE_FEODO, "w"))
            _ultima_actualizacion = time.time()
        log.info("Feodo Tracker actualizado: %d IPs maliciosas", len(_blacklist))
    except Exception as e:
        log.error("No se pudo actualizar Feodo (%s); uso cache", e)
        if not _blacklist:
            _cargar_cache()

_forense_hecho = set()   # IPs peligrosas ya investigadas (evita repetir)

def _forense_automatico(ip_peligrosa, equipo):
    """Ante una IP peligrosa: consulta Whois/RDAP del proveedor y envia
    al administrador el contacto de abuso para que la reporte facil.
    Corre en hilo aparte para no frenar la captura."""
    if ip_peligrosa in _forense_hecho:
        return
    _forense_hecho.add(ip_peligrosa)
    from modules import forensics
    datos = forensics.correo_abuso(ip_peligrosa)
    notifier.enviar_correo("Automatizacion forense - contacto de abuso", {
        "IP peligrosa": ip_peligrosa,
        "Equipo afectado": equipo,
        "Proveedor (ASN)": datos.get("proveedor", "-"),
        "Red": datos.get("red", "-"),
        "Pais": datos.get("pais", "-"),
        "Correos de abuso": ", ".join(datos.get("correos_abuso") or ["(no encontrados)"]),
        "Accion sugerida": "Reenviar este correo a los contactos de abuso para reportar la IP."})

def procesar(ctx):
    destino = ctx["ip_destino"]
    origen = ctx["ip_origen"]
    if not destino:
        return
    # Conexion saliente a IP de la lista negra
    info = _blacklist.get(destino)
    if info:
        riesgo = info.get("malware", "Botnet/Malware") or "Botnet/Malware"
        registrado = gestor.alertar(
            "IP_PELIGROSA", "CRITICA", origen, destino, ctx["mac_origen"],
            f"ALERTA DE EMERGENCIA - Riesgo: {riesgo} (botnet/C2) | "
            f"pais: {info.get('country','?')}", pkt=ctx["pkt"])
        # Automatizacion forense Whois/RDAP SOLO la primera vez por IP (no spam)
        if registrado:
            threading.Thread(target=_forense_automatico, args=(destino, origen),
                             daemon=True).start()
    # IP en blocklist manual del administrador (panel)
    if destino in gestor.blocklist or origen in gestor.blocklist:
        ip = destino if destino in gestor.blocklist else origen
        gestor.alertar("IP_BLOQUEADA", "ALTA", origen, destino, ctx["mac_origen"],
                       f"Trafico con IP bloqueada manualmente: {gestor.blocklist.get(ip,'')}",
                       pkt=ctx["pkt"])

# ---------- Enriquecimiento BAJO DEMANDA (lo llama el panel) ----------
def enriquecer_bajo_demanda(ip):
    """Consulta AbuseIPDB + VirusTotal SOLO cuando el usuario lo pide."""
    resultado = {"ip": ip, "feodo": _blacklist.get(ip), "abuseipdb": None, "virustotal": None}
    # AbuseIPDB
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
                         headers={"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=15)
        d = r.json().get("data", {})
        resultado["abuseipdb"] = {
            "puntaje_abuso": d.get("abuseConfidenceScore"),
            "total_reportes": d.get("totalReports"),
            "pais": d.get("countryCode"), "isp": d.get("isp"),
            "dominio": d.get("domain")}
    except Exception as e:
        resultado["abuseipdb"] = {"error": str(e)}
    # VirusTotal
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                         headers={"x-apikey": config.VT_API_KEY}, timeout=15)
        st = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        resultado["virustotal"] = {
            "maliciosos": st.get("malicious"), "sospechosos": st.get("suspicious"),
            "inofensivos": st.get("harmless"), "sin_detectar": st.get("undetected")}
    except Exception as e:
        resultado["virustotal"] = {"error": str(e)}
    return resultado

def iniciar():
    _cargar_cache()
    actualizar_feed()
