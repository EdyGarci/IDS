#!/usr/bin/env python3
# ============================================================
#  ATALAYA IDS - Banco de pruebas (genera trafico de ataque
#  simulado en localhost/red para validar cada modulo).
#  Uso: sudo venv/bin/python3 pruebas.py [escaneo|sweep|arp|firma|todo]
# ============================================================
import sys, time, random
from scapy.all import IP, TCP, ICMP, UDP, ARP, Ether, DNS, DNSQR, Raw, send, sendp, conf

DEST = "192.168.100.1"
def escaneo():
    print("[*] Simulando escaneo de puertos a", DEST)
    for p in range(20, 60):
        send(IP(dst=DEST)/TCP(dport=p, flags="S"), verbose=0)
def sweep():
    print("[*] Simulando ping sweep")
    for i in range(2, 30):
        send(IP(dst=f"192.168.100.{i}")/ICMP(), verbose=0)
def arp():
    print("[*] Simulando escaneo ARP")
    for i in range(2, 40):
        send(ARP(op=1, pdst=f"192.168.100.{i}"), verbose=0)
def firma():
    print("[*] Simulando ataques de firma (SQLi/XSS/sqlmap) por HTTP")
    cargas = [
        b"GET /login?id=1' OR 1=1-- HTTP/1.1\r\nHost: victima.local\r\n\r\n",
        b"GET /buscar?q=<script>alert(1)</script> HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: sqlmap/1.7\r\n\r\n",
        b"GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
    ]
    for c in cargas:
        send(IP(dst=DEST)/TCP(dport=80, flags="PA")/Raw(load=c), verbose=0)
        time.sleep(0.3)
acc = {"escaneo":escaneo,"sweep":sweep,"arp":arp,"firma":firma}
arg = sys.argv[1] if len(sys.argv)>1 else "todo"
if arg=="todo":
    for f in acc.values(): f(); time.sleep(1)
else:
    acc.get(arg, lambda: print("opciones:", *acc))()
print("[*] Listo. Revisa el panel y el correo.")
