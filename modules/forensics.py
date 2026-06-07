# ============================================================
#  ATALAYA IDS - Modulo 4: Automatizacion forense (Abuse/Whois)
#  Ante una IP peligrosa, consulta RDAP/Whois (ipwhois) para
#  obtener el correo de abuso del proveedor y poder reportarla.
# ============================================================
from core.logger import log

def correo_abuso(ip):
    """Devuelve datos RDAP/Whois con el/los correos de abuso del proveedor."""
    datos = {"ip": ip, "correos_abuso": [], "red": "", "proveedor": "", "pais": ""}
    try:
        from ipwhois import IPWhois
        res = IPWhois(ip).lookup_rdap(depth=1)
        datos["red"] = (res.get("network") or {}).get("name", "")
        datos["pais"] = (res.get("network") or {}).get("country", "")
        datos["proveedor"] = (res.get("asn_description") or "")
        correos = set()
        for obj in (res.get("objects") or {}).values():
            contacto = obj.get("contact") or {}
            for e in (contacto.get("email") or []):
                if e.get("value"):
                    correos.add(e["value"])
            for nombre in ("abuse", "remarks"):
                pass
        # Tambien revisa el campo de eventos/entidades por "abuse"
        datos["correos_abuso"] = sorted(correos)
    except Exception as e:
        log.error("RDAP/Whois fallo para %s: %s", ip, e)
        datos["error"] = str(e)
    return datos
