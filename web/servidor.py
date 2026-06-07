#!/usr/bin/env python3
# ============================================================
#  ATALAYA IDS - Servidor del panel (sin frameworks pesados)
#  http.server + API JSON que lee SQLite/estado del IDS.
#  Acciones del panel escriben en config/*.csv (recarga en caliente).
# ============================================================
import json
import csv
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from core import config
from core import logger
from modules import threatintel, forensics
from core import notifier, firewall

_lock_csv = threading.Lock()

def _leer_estado():
    try:
        return json.load(open(config.ESTADO_JSON))
    except Exception:
        return {}

def _kpis():
    def n(sql, p=()):
        r = logger.consultar(sql, p)
        return r[0]["c"] if r else 0
    return {
        "eventos": n("SELECT COUNT(*) c FROM eventos"),
        "criticas": n("SELECT COUNT(*) c FROM eventos WHERE severidad='CRITICA'"),
        "no_autorizados": n("SELECT COUNT(*) c FROM eventos WHERE tipo='DISPOSITIVO_NO_AUTORIZADO'"),
        "ips_peligrosas": n("SELECT COUNT(*) c FROM eventos WHERE tipo='IP_PELIGROSA'"),
        "escaneos": n("SELECT COUNT(*) c FROM eventos WHERE tipo IN('ESCANEO_PUERTOS','PING_SWEEP','ESCANEO_ARP')"),
        "firmas": n("SELECT COUNT(*) c FROM eventos WHERE tipo='FIRMA'"),
        "incidentes": n("SELECT COUNT(*) c FROM eventos WHERE tipo='INCIDENTE'"),
        "bloqueados": len(_leer_csv(config.ARCHIVO_BLOCKLIST)),
        "dispositivos": n("SELECT COUNT(*) c FROM dispositivos"),
        **_leer_estado(),
    }

def _leer_csv(ruta):
    try:
        return list(csv.DictReader(open(ruta, encoding="utf-8")))
    except FileNotFoundError:
        return []

def _agregar_csv(ruta, campos, fila):
    with _lock_csv:
        existe = ruta.exists()
        with open(ruta, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=campos)
            if not existe:
                w.writeheader()
            w.writerow(fila)

def _quitar_csv(ruta, clave, valor):
    filas = _leer_csv(ruta)
    if not filas:
        return
    campos = list(filas[0].keys())
    filas = [x for x in filas if x.get(clave) != valor]
    with _lock_csv, open(ruta, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=campos); w.writeheader(); w.writerows(filas)

class Manejador(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silenciar ruido en consola
        pass

    def _json(self, obj, codigo=200):
        cuerpo = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def _archivo(self, ruta, tipo):
        try:
            datos = open(ruta, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", tipo)
            self.end_headers()
            self.wfile.write(datos)
        except FileNotFoundError:
            self.send_error(404)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        ruta = u.path
        if ruta in ("/", "/index.html"):
            return self._archivo(config.RUTA_WEB / "index.html", "text/html; charset=utf-8")
        if ruta == "/static/app.js":
            return self._archivo(config.RUTA_WEB / "static" / "app.js", "application/javascript")
        if ruta == "/api/kpis":
            return self._json(_kpis())
        if ruta == "/api/eventos":
            sev = q.get("severidad", [""])[0]
            tipo = q.get("tipo", [""])[0]
            buscar = q.get("q", [""])[0]
            sql = "SELECT * FROM eventos WHERE 1=1"
            p = []
            if sev: sql += " AND severidad=?"; p.append(sev)
            if tipo: sql += " AND tipo=?"; p.append(tipo)
            if buscar:
                sql += " AND (origen LIKE ? OR destino LIKE ? OR mac LIKE ? OR detalle LIKE ?)"
                p += [f"%{buscar}%"]*4
            sql += " ORDER BY id DESC LIMIT 300"
            return self._json(logger.consultar(sql, p))
        if ruta == "/api/dispositivos":
            return self._json(logger.consultar(
                "SELECT * FROM dispositivos ORDER BY ultima_vez DESC"))
        if ruta == "/api/severidad":
            return self._json(logger.consultar(
                "SELECT severidad, COUNT(*) total FROM eventos GROUP BY severidad"))
        if ruta == "/api/sitios":
            return self._json(logger.consultar(
                "SELECT * FROM sitios ORDER BY id DESC LIMIT 200"))
        if ruta == "/api/dispositivo":
            ip = q.get("ip", [""])[0]
            return self._json({
                "ip": ip,
                "info": logger.consultar("SELECT * FROM dispositivos WHERE ip=?", (ip,)),
                "eventos": logger.consultar(
                    "SELECT * FROM eventos WHERE origen=? OR destino=? ORDER BY id DESC LIMIT 100", (ip, ip)),
                "sitios": logger.consultar(
                    "SELECT protocolo,dominio,COUNT(*) c FROM sitios WHERE origen=? "
                    "GROUP BY protocolo,dominio ORDER BY c DESC LIMIT 50", (ip,)),
            })
        if ruta == "/api/reputacion":   # CONSUME VT/AbuseIPDB (solo al pedirlo)
            ip = q.get("ip", [""])[0]
            return self._json(threatintel.enriquecer_bajo_demanda(ip))
        if ruta == "/api/pcap":
            nombre = q.get("f", [""])[0].replace("/", "").replace("..", "")
            return self._archivo(config.RUTA_PCAPS / nombre, "application/vnd.tcpdump.pcap")
        return self.send_error(404)

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length", 0))
        cuerpo = json.loads(self.rfile.read(n) or "{}")
        ip = (cuerpo.get("ip") or "").strip()
        if u.path == "/api/whitelist/agregar":
            _agregar_csv(config.ARCHIVO_WHITELIST, ["ip", "mac", "nombre"],
                         {"ip": ip, "mac": cuerpo.get("mac", ""), "nombre": cuerpo.get("nombre", "manual")})
            return self._json({"ok": True, "msg": f"{ip} agregada a lista blanca"})
        if u.path == "/api/whitelist/quitar":
            _quitar_csv(config.ARCHIVO_WHITELIST, "ip", ip)
            return self._json({"ok": True, "msg": f"{ip} quitada de lista blanca"})
        if u.path == "/api/bloquear":
            _agregar_csv(config.ARCHIVO_BLOCKLIST, ["ip", "motivo"],
                         {"ip": ip, "motivo": cuerpo.get("motivo", "bloqueo manual")})
            fw = firewall.aplicar("block", ip)   # bloqueo REAL de firewall (IPS)
            msg = f"{ip} bloqueada (firewall: {fw['msg']})" if fw["ok"] else \
                  f"{ip} marcada, pero el firewall fallo: {fw['msg']}"
            return self._json({"ok": True, "firewall": fw, "msg": msg})
        if u.path == "/api/desbloquear":
            _quitar_csv(config.ARCHIVO_BLOCKLIST, "ip", ip)
            fw = firewall.aplicar("unblock", ip)
            return self._json({"ok": True, "firewall": fw, "msg": f"{ip} desbloqueada"})
        if u.path == "/api/reportar":   # correo de abuso via RDAP/Whois
            datos = forensics.correo_abuso(ip)
            notifier.enviar_correo("Reporte de abuso solicitado", {
                "IP": ip, "Proveedor": datos.get("proveedor", "-"),
                "Pais": datos.get("pais", "-"),
                "Correos de abuso": ", ".join(datos.get("correos_abuso") or ["(no encontrados)"]),
                "Red": datos.get("red", "-")})
            return self._json({"ok": True, "forense": datos})
        return self.send_error(404)

def main():
    logger.iniciar_bd()
    notifier.iniciar_notificador()
    threatintel.iniciar()
    firewall.reaplicar_blocklist()
    srv = ThreadingHTTPServer((config.PANEL_HOST, config.PANEL_PUERTO), Manejador)
    logger.log.info("Panel %s en http://%s:%d", config.NOMBRE_SISTEMA,
                    config.PANEL_HOST, config.PANEL_PUERTO)
    srv.serve_forever()

if __name__ == "__main__":
    main()
