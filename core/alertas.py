# ============================================================
#  ATALAYA IDS - Afinacion de alertas (el cerebro de "cuando avisar")
#  - Cooldown anti-spam (mismo tipo+origen no se repite)
#  - Supresion por config/suppress.csv
#  - Correlacion de incidentes -> severidad CRITICA
#  - Etiquetado MITRE ATT&CK
#  - Evidencia PCAP del paquete que disparo la alerta
#  Recarga en caliente de whitelist/blocklist/suppress/rules.
# ============================================================
import csv
import json
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

from scapy.utils import wrpcap

from core import config
from core.logger import log, registrar_evento
from core import notifier

class GestorAlertas:
    def __init__(self):
        self._lock = threading.Lock()
        self._ultimo = {}                       # (tipo,origen) -> ts ultima alerta
        self._historial = defaultdict(lambda: deque())  # origen -> deque((ts,tipo))
        # listas (se recargan en caliente)
        self.whitelist_ips = set()
        self.whitelist_macs = set()
        self.blocklist = {}
        self.supresion = set()
        self.reglas = []
        self._mtimes = {}
        self.recargar(forzar=True)

    # ---------- Recarga en caliente ----------
    def _cambio(self, ruta):
        try:
            m = ruta.stat().st_mtime
        except FileNotFoundError:
            return False
        if self._mtimes.get(str(ruta)) != m:
            self._mtimes[str(ruta)] = m
            return True
        return False

    def recargar(self, forzar=False):
        """Relee listas y reglas si cambiaron en disco."""
        if forzar or self._cambio(config.ARCHIVO_WHITELIST):
            ips, macs = set(), set()
            try:
                for fila in csv.DictReader(open(config.ARCHIVO_WHITELIST, encoding="utf-8")):
                    if fila.get("ip", "").strip(): ips.add(fila["ip"].strip())
                    if fila.get("mac", "").strip(): macs.add(fila["mac"].strip().lower())
            except FileNotFoundError:
                pass
            self.whitelist_ips, self.whitelist_macs = ips, macs
        if forzar or self._cambio(config.ARCHIVO_BLOCKLIST):
            bl = {}
            try:
                for fila in csv.DictReader(open(config.ARCHIVO_BLOCKLIST, encoding="utf-8")):
                    if fila.get("ip", "").strip():
                        bl[fila["ip"].strip()] = fila.get("motivo", "")
            except FileNotFoundError:
                pass
            self.blocklist = bl
        if forzar or self._cambio(config.ARCHIVO_SUPRESION):
            sup = set()
            try:
                for fila in csv.DictReader(open(config.ARCHIVO_SUPRESION, encoding="utf-8")):
                    t = fila.get("tipo", "").strip()
                    if t and not t.startswith("#"):
                        sup.add((t, fila.get("ip", "").strip()))
            except FileNotFoundError:
                pass
            self.supresion = sup
        if forzar or self._cambio(config.ARCHIVO_REGLAS):
            try:
                self.reglas = json.load(open(config.ARCHIVO_REGLAS, encoding="utf-8")).get("reglas", [])
            except Exception as e:
                log.error("rules.json invalido: %s", e)

    # ---------- Supresion / cooldown ----------
    def _suprimido(self, tipo, origen):
        return (tipo, origen) in self.supresion or (tipo, "") in self.supresion

    def _en_cooldown(self, tipo, origen):
        clave = (tipo, origen)
        ahora = time.time()
        ultimo = self._ultimo.get(clave, 0)
        if ahora - ultimo < config.COOLDOWN_SEGUNDOS:
            return True
        self._ultimo[clave] = ahora
        return False

    # ---------- Correlacion de incidentes ----------
    def _correlacionar(self, origen, tipo):
        ahora = time.time()
        h = self._historial[origen]
        h.append((ahora, tipo))
        limite = ahora - config.VENTANA_CORRELACION
        while h and h[0][0] < limite:
            h.popleft()
        tipos = {t for _, t in h if t != "INCIDENTE"}
        return tipos if len(tipos) >= config.TIPOS_PARA_INCIDENTE else None

    # ---------- Evidencia PCAP ----------
    def _guardar_pcap(self, pkt, tipo, origen):
        if pkt is None:
            return ""
        nombre = f"{tipo}_{origen.replace(':','-').replace('.','_')}_{int(time.time())}.pcap"
        ruta = config.RUTA_PCAPS / nombre
        try:
            wrpcap(str(ruta), pkt)
            return nombre
        except Exception as e:
            log.error("No se pudo guardar PCAP: %s", e)
            return ""

    # ---------- Punto de entrada unico para todos los modulos ----------
    def alertar(self, tipo, severidad, origen, destino="", mac="", detalle="",
                pkt=None, correo=True, mitre_regla=None):
        """Procesa una deteccion: supresion -> cooldown -> PCAP -> log -> correo
        -> correlacion. Devuelve True si se registro (no suprimida/cooldown)."""
        with self._lock:
            if self._suprimido(tipo, origen):
                return False
            if self._en_cooldown(tipo, origen):
                return False
            tactica, tecnica = config.etiqueta_mitre(tipo, mitre_regla)
            pcap = self._guardar_pcap(pkt, tipo, origen) if severidad in ("ALTA", "CRITICA") else ""
            registrar_evento(tipo, severidad, origen, destino, mac, detalle,
                             tactica, tecnica, pcap)
            if correo and config.ADMIN_CORREO:
                ids_ip = next(iter(config.ips_y_macs_propias()[0]), "192.168.100.92")
                notifier.enviar_correo(
                    f"{severidad}: {tipo}",
                    {"Origen": origen, "Destino": destino or "-", "MAC": mac or "-",
                     "Detalle": detalle, "MITRE": f"{tactica} / {tecnica}",
                     "PCAP": pcap or "-",
                     "Fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S")},
                    ids_ip=ids_ip)
            # correlacion -> incidente critico
            tipos = self._correlacionar(origen, tipo)
            if tipos and not self._en_cooldown("INCIDENTE", origen):
                t2, c2 = config.etiqueta_mitre("INCIDENTE")
                det = "Multiples tecnicas desde un mismo origen: " + ", ".join(sorted(tipos))
                registrar_evento("INCIDENTE", "CRITICA", origen, destino, mac, det, t2, c2, pcap)
                if config.ADMIN_CORREO:
                    notifier.enviar_correo("CRITICA: INCIDENTE CORRELACIONADO",
                        {"Origen": origen, "Tecnicas": ", ".join(sorted(tipos)),
                         "MITRE": f"{t2} / {c2}"})
            return True

# Instancia global compartida por todos los modulos
gestor = GestorAlertas()
