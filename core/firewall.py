# ============================================================
#  ATALAYA IDS - Puente Python -> helper de cortafuegos (IPS)
#  Valida la IP con la libreria estandar y llama al helper
#  via sudo acotado. Re-aplica la blocklist al arrancar.
# ============================================================
import ipaddress
import subprocess

from core import config
from core.logger import log

_SCRIPT = str(config.RUTA_BASE / "core" / "firewall.sh")

def _valida(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def ips_protegidas():
    """IPs que NUNCA se deben bloquear (evita auto-encierro):
    las del propio IDS, el gateway y todo lo de la lista blanca."""
    protegidas = set()
    try:
        ips_propias, _ = config.ips_y_macs_propias()
        protegidas |= ips_propias
    except Exception:
        pass
    # gateway por defecto
    try:
        r = subprocess.run(["ip", "route", "show", "default"],
                           capture_output=True, text=True, timeout=5)
        for tok in r.stdout.split():
            if _valida(tok):
                protegidas.add(tok)
    except Exception:
        pass
    # lista blanca
    import csv as _csv
    try:
        for fila in _csv.DictReader(open(config.ARCHIVO_WHITELIST, encoding="utf-8")):
            ip = (fila.get("ip") or "").strip()
            if ip:
                protegidas.add(ip)
    except FileNotFoundError:
        pass
    return protegidas

def es_protegida(ip):
    return ip in ips_protegidas()

def aplicar(accion, ip):
    """accion: 'block' | 'unblock'. Devuelve dict {ok, msg}."""
    if accion not in ("block", "unblock") or not _valida(ip):
        return {"ok": False, "msg": "parametros invalidos"}
    if accion == "block" and es_protegida(ip):
        return {"ok": False, "protegida": True,
                "msg": f"{ip} es una IP protegida (IDS/gateway/lista blanca); "
                       f"bloquearla te dejaria sin acceso. Operacion cancelada."}
    try:
        r = subprocess.run(["sudo", "-n", _SCRIPT, accion, ip],
                           capture_output=True, text=True, timeout=10)
        salida = (r.stdout or r.stderr).strip()
        log.info("Cortafuegos %s %s -> %s", accion, ip, salida)
        return {"ok": r.returncode == 0, "msg": salida}
    except Exception as e:
        log.error("Cortafuegos fallo: %s", e)
        return {"ok": False, "msg": str(e)}

def reaplicar_blocklist():
    """Al arrancar, vuelve a aplicar todas las IP de blocklist.csv
    (las reglas iptables se pierden al reiniciar la VM)."""
    import csv
    try:
        for fila in csv.DictReader(open(config.ARCHIVO_BLOCKLIST, encoding="utf-8")):
            ip = (fila.get("ip") or "").strip()
            if ip and _valida(ip):
                aplicar("block", ip)
    except FileNotFoundError:
        pass
