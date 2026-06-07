# ============================================================
#  ATALAYA IDS - Diseccion de paquetes por capas OSI
#  Convierte un paquete crudo de Scapy en un dict "ctx"
#  con la informacion de cada capa, incluido el SNI de TLS
#  para ver dominios HTTPS sin descifrar nada.
# ============================================================
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS, DNSQR

def _extraer_sni(carga):
    """Extrae el server_name (SNI) de un ClientHello TLS. Sin descifrar."""
    try:
        if len(carga) < 43 or carga[0] != 0x16:   # 0x16 = TLS Handshake
            return None
        if carga[5] != 0x01:                       # 0x01 = ClientHello
            return None
        i = 43
        sid_len = carga[i]; i += 1 + sid_len       # session id
        cs_len = int.from_bytes(carga[i:i+2], "big"); i += 2 + cs_len   # cipher suites
        comp_len = carga[i]; i += 1 + comp_len     # compression
        i += 2                                     # longitud de extensiones
        while i + 4 <= len(carga):
            tipo = int.from_bytes(carga[i:i+2], "big")
            ln = int.from_bytes(carga[i+2:i+4], "big"); i += 4
            if tipo == 0x00:                       # extension server_name
                j = i + 5                          # saltar list/type/name length
                largo = int.from_bytes(carga[i+3:i+5], "big")
                return carga[j:j+largo].decode("idna", "ignore")
            i += ln
    except Exception:
        return None
    return None

def _texto_http(carga):
    """Parsea la primera linea + cabeceras HTTP de una carga TCP."""
    try:
        txt = carga.decode("latin-1", "ignore")
        if not txt[:8].upper().startswith(("GET ", "POST ", "PUT ", "HEAD ", "DELE",
                                           "OPTI", "PATC", "CONN", "TRAC")):
            return None
        lineas = txt.split("\r\n")
        metodo, ruta = (lineas[0].split(" ") + ["", ""])[:2]
        cab = {}
        for ln in lineas[1:]:
            if ": " in ln:
                k, v = ln.split(": ", 1); cab[k.lower()] = v
        return {"metodo": metodo, "ruta": ruta, "host": cab.get("host", ""),
                "user_agent": cab.get("user-agent", ""), "texto": txt}
    except Exception:
        return None

def diseccionar(pkt):
    """Devuelve un contexto con todas las capas relevantes del paquete."""
    ctx = {
        "pkt": pkt, "mac_origen": "", "mac_destino": "", "arp": None,
        "ip_origen": "", "ip_destino": "", "version_ip": None, "icmp": None,
        "proto": "", "puerto_origen": None, "puerto_destino": None, "flags": "",
        "carga": b"", "dns": None, "http": None, "sni": None,
    }
    # --- Capa 2: enlace (MAC / ARP) ---
    if Ether in pkt:
        ctx["mac_origen"] = (pkt[Ether].src or "").lower()
        ctx["mac_destino"] = (pkt[Ether].dst or "").lower()
    if ARP in pkt:
        a = pkt[ARP]
        ctx["arp"] = {"op": a.op, "ip_solicitada": a.pdst, "ip_origen": a.psrc,
                      "mac_origen": a.hwsrc}
        ctx["ip_origen"] = a.psrc; ctx["ip_destino"] = a.pdst
    # --- Capa 3: red (IP / IPv6 / ICMP) ---
    if IP in pkt:
        ctx["ip_origen"] = pkt[IP].src; ctx["ip_destino"] = pkt[IP].dst
        ctx["version_ip"] = 4
    elif IPv6 in pkt:
        ctx["ip_origen"] = pkt[IPv6].src; ctx["ip_destino"] = pkt[IPv6].dst
        ctx["version_ip"] = 6
    if ICMP in pkt:
        ctx["icmp"] = int(pkt[ICMP].type)   # 8=echo-request, 0=echo-reply
    # --- Capa 4: transporte (TCP / UDP) ---
    if TCP in pkt:
        t = pkt[TCP]
        ctx.update(proto="TCP", puerto_origen=int(t.sport),
                   puerto_destino=int(t.dport), flags=str(t.flags))
        if hasattr(t, "load"): ctx["carga"] = bytes(t.load)
    elif UDP in pkt:
        u = pkt[UDP]
        ctx.update(proto="UDP", puerto_origen=int(u.sport), puerto_destino=int(u.dport))
        if hasattr(u, "load"): ctx["carga"] = bytes(u.load)
    # --- Capa 7: aplicacion (DNS / HTTP / SNI) ---
    if DNS in pkt and pkt[DNS].qd is not None and pkt[DNS].qr == 0:
        try:
            ctx["dns"] = pkt[DNSQR].qname.decode("idna", "ignore").rstrip(".")
        except Exception:
            ctx["dns"] = None
    if ctx["carga"]:
        if ctx["puerto_destino"] == 80 or ctx["puerto_origen"] == 80:
            ctx["http"] = _texto_http(ctx["carga"])
        if ctx["puerto_destino"] == 443:
            ctx["sni"] = _extraer_sni(ctx["carga"])
    return ctx
