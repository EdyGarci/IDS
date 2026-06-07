# ============================================================
#  ATALAYA IDS - Configuracion central
#  Carga config/.env y expone los ajustes a todo el sistema.
#  Cero secretos en el codigo: todo vive en el .env.
# ============================================================
import os
from pathlib import Path
from dotenv import load_dotenv

NOMBRE_SISTEMA = "ATALAYA IDS"
VERSION = "1.0"

# --- Rutas del proyecto ---
RUTA_BASE = Path(__file__).resolve().parent.parent
RUTA_CONFIG = RUTA_BASE / "config"
RUTA_DATA = RUTA_BASE / "data"
RUTA_LOGS = RUTA_BASE / "logs"
RUTA_PCAPS = RUTA_LOGS / "pcaps"
RUTA_WEB = RUTA_BASE / "web"

for _ruta in (RUTA_DATA, RUTA_LOGS, RUTA_PCAPS):
    _ruta.mkdir(parents=True, exist_ok=True)

load_dotenv(RUTA_CONFIG / ".env")

def _env(clave, defecto=""):
    return os.environ.get(clave, defecto).strip()

# --- Administrador (identificacion / autenticacion / autorizacion) ---
ADMIN_CORREO = _env("ADMIN_CORREO")

# --- SMTP (cuenta emisora) ---
SMTP_SERVIDOR = _env("SMTP_SERVIDOR", "smtp.gmail.com")
SMTP_PUERTO = int(_env("SMTP_PUERTO", "465"))
SMTP_USUARIO = _env("SMTP_USUARIO")
SMTP_PASSWORD = _env("SMTP_PASSWORD")

# --- APIs de reputacion (solo bajo demanda desde el panel) ---
VT_API_KEY = _env("VT_API_KEY")
ABUSEIPDB_API_KEY = _env("ABUSEIPDB_API_KEY")

# --- Red ---
INTERFACES = [i.strip() for i in _env("ATALAYA_INTERFACES", "enp0s3").split(",") if i.strip()]

# --- Panel ---
PANEL_HOST = _env("PANEL_HOST", "0.0.0.0")
PANEL_PUERTO = int(_env("PANEL_PUERTO", "8080"))

# --- Afinacion ---
COOLDOWN_SEGUNDOS = int(_env("COOLDOWN_SEGUNDOS", "300"))
RECARGA_SEGUNDOS = int(_env("RECARGA_SEGUNDOS", "5"))
VENTANA_CORRELACION = int(_env("VENTANA_CORRELACION", "600"))
TIPOS_PARA_INCIDENTE = int(_env("TIPOS_PARA_INCIDENTE", "3"))

# --- Umbrales de reconocimiento (ventanas deslizantes, en segundos) ---
ESCANEO_PUERTOS_UMBRAL = 15
ESCANEO_PUERTOS_VENTANA = 30
PING_SWEEP_UMBRAL = 10
PING_SWEEP_VENTANA = 30
ESCANEO_ARP_UMBRAL = 20
ESCANEO_ARP_VENTANA = 30

# --- Archivos (recarga en caliente) ---
ARCHIVO_WHITELIST = RUTA_CONFIG / "whitelist.csv"
ARCHIVO_BLOCKLIST = RUTA_CONFIG / "blocklist.csv"
ARCHIVO_SUPRESION = RUTA_CONFIG / "suppress.csv"
ARCHIVO_REGLAS = RUTA_CONFIG / "rules.json"
CACHE_FEODO = RUTA_DATA / "feodo_cache.json"
BASE_DATOS = RUTA_DATA / "eventos.db"
ESTADO_JSON = RUTA_DATA / "estado.json"

def ips_y_macs_propias():
    """IPs y MACs de las interfaces vigiladas: el IDS no se vigila a si mismo."""
    from scapy.arch import get_if_addr, get_if_hwaddr
    ips, macs = set(), set()
    for interfaz in INTERFACES:
        try:
            ips.add(get_if_addr(interfaz))
            macs.add(get_if_hwaddr(interfaz).lower())
        except Exception:
            pass
    ips.discard("0.0.0.0")
    return ips, macs

# --- Mapeo de tipos de evento a MITRE ATT&CK ---
MITRE = {
    "DISPOSITIVO_NO_AUTORIZADO": ("Initial Access", "T1200 Hardware Additions"),
    "PING_AL_IDS":               ("Reconnaissance", "T1018 Remote System Discovery"),
    "ESCANEO_PUERTOS":           ("Reconnaissance", "T1046 Network Service Discovery"),
    "PING_SWEEP":                ("Reconnaissance", "T1018 Remote System Discovery"),
    "ESCANEO_ARP":               ("Discovery", "T1016 System Network Configuration Discovery"),
    "IP_PELIGROSA":              ("Command and Control", "T1071 Application Layer Protocol"),
    "IP_BLOQUEADA":              ("Command and Control", "T1071 Application Layer Protocol"),
    "FIRMA":                     ("Initial Access", "T1190 Exploit Public-Facing Application"),
    "INCIDENTE":                 ("Multiple", "Correlacion de tecnicas multiples"),
}

def etiqueta_mitre(tipo, mitre_regla=None):
    """Devuelve (tactica, tecnica). Las firmas pueden traer su propio MITRE."""
    if mitre_regla:
        return mitre_regla.get("tactica", "Initial Access"), mitre_regla.get("tecnica", "T1190")
    return MITRE.get(tipo, ("-", "-"))
