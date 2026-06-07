# ============================================================
#  ATALAYA IDS - Bitacora y almacenamiento
#  - CSV humano-legible (logs/eventos.csv)
#  - Log de operacion (logs/atalaya.log)
#  - SQLite (data/eventos.db) para el panel web
#  Hilo-seguro: un lock global para escrituras.
# ============================================================
import csv
import logging
import sqlite3
import threading
import time
from datetime import datetime

from core import config

_lock = threading.Lock()

# --- Log de operacion a archivo ---
log = logging.getLogger("atalaya")
log.setLevel(logging.INFO)
_h = logging.FileHandler(config.RUTA_LOGS / "atalaya.log", encoding="utf-8")
_h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
log.addHandler(_h)
log.addHandler(logging.StreamHandler())

_CSV = config.RUTA_LOGS / "eventos.csv"
_CAMPOS = ["fecha", "tipo", "severidad", "origen", "destino", "mac",
           "detalle", "mitre_tactica", "mitre_tecnica", "pcap"]

def _conexion():
    cx = sqlite3.connect(config.BASE_DATOS, timeout=10)
    cx.execute("PRAGMA journal_mode=WAL")
    return cx

def iniciar_bd():
    """Crea las tablas si no existen."""
    with _lock, _conexion() as cx:
        cx.executescript("""
        CREATE TABLE IF NOT EXISTS eventos(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL, fecha TEXT, tipo TEXT, severidad TEXT,
            origen TEXT, destino TEXT, mac TEXT, detalle TEXT,
            mitre_tactica TEXT, mitre_tecnica TEXT, pcap TEXT);
        CREATE TABLE IF NOT EXISTS dispositivos(
            ip TEXT PRIMARY KEY, mac TEXT, nombre TEXT,
            primera_vez REAL, ultima_vez REAL, paquetes INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sitios(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL, fecha TEXT, origen TEXT, protocolo TEXT, dominio TEXT, extra TEXT);
        CREATE INDEX IF NOT EXISTS idx_ev_ts ON eventos(ts);
        CREATE INDEX IF NOT EXISTS idx_ev_origen ON eventos(origen);
        CREATE INDEX IF NOT EXISTS idx_si_ts ON sitios(ts);
        """)
    if not _CSV.exists():
        with open(_CSV, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(_CAMPOS)

def registrar_evento(tipo, severidad, origen, destino="", mac="", detalle="",
                     tactica="-", tecnica="-", pcap=""):
    """Guarda un evento en CSV + SQLite y lo manda al log."""
    ahora = time.time()
    fecha = datetime.fromtimestamp(ahora).strftime("%Y-%m-%d %H:%M:%S")
    with _lock:
        with open(_CSV, "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow([fecha, tipo, severidad, origen, destino,
                                    mac, detalle, tactica, tecnica, pcap])
        with _conexion() as cx:
            cx.execute("INSERT INTO eventos(ts,fecha,tipo,severidad,origen,destino,mac,"
                       "detalle,mitre_tactica,mitre_tecnica,pcap) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       (ahora, fecha, tipo, severidad, origen, destino, mac,
                        detalle, tactica, tecnica, pcap))
    log.info("[%s/%s] %s -> %s | %s", tipo, severidad, origen, destino, detalle[:120])

def registrar_sitio(origen, protocolo, dominio, extra=""):
    """Bitacora de sitios visitados (DNS/HTTP/HTTPS-SNI)."""
    ahora = time.time()
    fecha = datetime.fromtimestamp(ahora).strftime("%Y-%m-%d %H:%M:%S")
    with _lock, _conexion() as cx:
        cx.execute("INSERT INTO sitios(ts,fecha,origen,protocolo,dominio,extra) "
                   "VALUES(?,?,?,?,?,?)", (ahora, fecha, origen, protocolo, dominio, extra))

def actualizar_dispositivo(ip, mac=""):
    """Inventario de equipos vistos en la red."""
    ahora = time.time()
    with _lock, _conexion() as cx:
        cur = cx.execute("UPDATE dispositivos SET ultima_vez=?, paquetes=paquetes+1, "
                         "mac=CASE WHEN ?<>'' THEN ? ELSE mac END WHERE ip=?",
                         (ahora, mac, mac, ip))
        if cur.rowcount == 0:
            cx.execute("INSERT OR IGNORE INTO dispositivos(ip,mac,primera_vez,ultima_vez,paquetes) "
                       "VALUES(?,?,?,?,1)", (ip, mac, ahora, ahora))

def consultar(sql, parametros=()):
    """Lectura para la API del panel (devuelve lista de dicts)."""
    with _conexion() as cx:
        cx.row_factory = sqlite3.Row
        return [dict(f) for f in cx.execute(sql, parametros).fetchall()]
