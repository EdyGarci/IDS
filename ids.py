#!/usr/bin/env python3
# ============================================================
#  ATALAYA IDS - Orquestador principal
#  AsyncSniffer (modo promiscuo, filtro BPF, store=False) ->
#  cola -> varios workers. El callback solo encola; el trabajo
#  pesado corre en hilos para no perder paquetes.
#  Hilo aparte para recarga en caliente de listas/reglas.
# ============================================================
import queue
import threading
import time

from scapy.sendrecv import AsyncSniffer

from core import config
from core.logger import log, iniciar_bd
from core import notifier, capture
from core.alertas import gestor
from modules import whitelist, monitor, threatintel, firmas, recon
from core import firewall

# Filtro BPF aplicado en el kernel (eficiente, no perdemos paquetes en userland)
FILTRO_BPF = "ip or ip6 or arp"
NUM_WORKERS = 4
_cola = queue.Queue(maxsize=20000)
_corriendo = True
_procesados = 0

# Cadena de modulos que recibe cada paquete diseccionado
PIPELINE = [whitelist.procesar, monitor.procesar, threatintel.procesar,
            firmas.procesar, recon.procesar]

def _encolar(pkt):
    """Callback del sniffer: SOLO encola (rapido)."""
    try:
        _cola.put_nowait(pkt)
    except queue.Full:
        pass  # bajo presion preferimos descartar y no bloquear la captura

def _worker(n):
    global _procesados
    while _corriendo:
        try:
            pkt = _cola.get(timeout=1)
        except queue.Empty:
            continue
        try:
            ctx = capture.diseccionar(pkt)
            for paso in PIPELINE:
                try:
                    paso(ctx)
                except Exception as e:
                    log.error("Error en %s: %s", paso.__module__, e)
            _procesados += 1
        finally:
            _cola.task_done()

def _recargador():
    """Recarga listas/reglas y refresca el feed periodicamente."""
    while _corriendo:
        time.sleep(config.RECARGA_SEGUNDOS)
        try:
            gestor.recargar()
            threatintel.actualizar_feed()
            _escribir_estado()
        except Exception as e:
            log.error("Recargador: %s", e)

def _escribir_estado():
    """Vuelca metricas vivas a data/estado.json para el panel."""
    import json
    estado = {"procesados": _procesados, "en_cola": _cola.qsize(),
              "ts": time.time(), "interfaces": config.INTERFACES,
              "reglas": len(gestor.reglas), "blocklist": len(gestor.blocklist),
              "whitelist": len(gestor.whitelist_ips)}
    try:
        json.dump(estado, open(config.ESTADO_JSON, "w"))
    except Exception:
        pass

def main():
    global _corriendo
    log.info("=== %s v%s arrancando | interfaces=%s ===",
             config.NOMBRE_SISTEMA, config.VERSION, config.INTERFACES)
    iniciar_bd()
    notifier.iniciar_notificador()
    threatintel.iniciar()
    firewall.reaplicar_blocklist()

    for n in range(NUM_WORKERS):
        threading.Thread(target=_worker, args=(n,), daemon=True, name=f"worker-{n}").start()
    threading.Thread(target=_recargador, daemon=True, name="recargador").start()

    sniffers = []
    for interfaz in config.INTERFACES:
        s = AsyncSniffer(iface=interfaz, filter=FILTRO_BPF, prn=_encolar,
                         store=False, promisc=True)
        s.start()
        sniffers.append(s)
        log.info("Escuchando en %s (BPF: %s)", interfaz, FILTRO_BPF)

    try:
        while True:
            time.sleep(60)
            log.info("Latido: %d paquetes procesados, %d en cola", _procesados, _cola.qsize())
    except KeyboardInterrupt:
        log.info("Deteniendo ATALAYA...")
    finally:
        _corriendo = False
        for s in sniffers:
            s.stop()

if __name__ == "__main__":
    main()
