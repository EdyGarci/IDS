# ATALAYA IDS — Sistema de Detección de Intrusos de red

**ATALAYA** es un IDS de red en Python + Scapy con motor de detección por capas OSI,
inteligencia de amenazas, motor de firmas estilo Snort y un **panel web SOC** en tiempo real.
Captura en **modo promiscuo sin root** (capacidades de Linux solo en el python del venv).

```
ids/
├── ids.py              # orquestador: sniffer + cola + workers
├── arrancar.sh         # arranca motor + panel
├── instalar.sh         # instalación automática (venv + setcap)
├── pruebas.py          # genera ataques simulados para validar
├── core/
│   ├── config.py       # carga .env, settings, MITRE
│   ├── logger.py       # bitácora CSV + SQLite
│   ├── notifier.py     # alertas por correo (cola asíncrona)
│   ├── capture.py      # disección por capas OSI (incluye SNI TLS)
│   └── alertas.py      # cooldown, supresión, correlación, PCAP, MITRE
├── modules/
│   ├── whitelist.py    # listas blancas IP/MAC + ping al IDS
│   ├── monitor.py      # bitácora DNS/HTTP/HTTPS(SNI)
│   ├── threatintel.py  # Feodo Tracker + AbuseIPDB + VirusTotal
│   ├── forensics.py    # RDAP/Whois correo de abuso
│   ├── recon.py        # escaneo de puertos / ping sweep / ARP
│   └── firmas.py       # motor de firmas regex (rules.json)
├── web/                # servidor + dashboard SOC
├── config/  data/  logs/  requirements.txt
```

## Instalación (Ubuntu)

```bash
cd atalaya
./instalar.sh          # crea venv, da capacidades sin root, instala libs
# revisa config/.env (interfaz, correo) — ya viene con tus datos
./arrancar.sh          # motor IDS + panel web
```

Abre el panel en **http://IP-DE-LA-MAQUINA:8080**

> Captura **sin root**: el instalador copia el binario real de Python al venv y le da
> `cap_net_raw,cap_net_admin` solo a él con `setcap`. Nunca se corre como root.

## Secretos y cifrado

Todo va en `config/.env` (cero claves en el código). Para cifrarlo con OpenSSL AES-256:

```bash
bash config/encrypt_config.sh cifrar       # genera .env.enc
shred -u config/.env                       # borra el plano
bash config/encrypt_config.sh descifrar    # lo recupera cuando lo necesites
```

El correo del administrador se cambia en **un solo lugar**: `ADMIN_CORREO` en `.env`.

## Módulos de detección

1. **Listas blancas** (`config/whitelist.csv`): IP/MAC no autorizada → correo. Detecta ping al IDS.
2. **Monitoreo de sitios**: DNS, HTTP host/ruta y HTTPS por SNI (sin descifrar).
3. **Threat Intelligence**: lista negra de **Feodo Tracker** (caché local). AbuseIPDB y
   VirusTotal **solo se consultan al pulsar "Analizar reputación"** en el panel (no gastan cuota).
4. **Forense**: RDAP/Whois para obtener el correo de abuso del proveedor de una IP.
5. **Reconocimiento**: escaneo de puertos, ping sweep y escaneo ARP por ventana de tiempo.
6. **Motor de firmas** (`config/rules.json`): SQLi, XSS, path traversal, herramientas
   ofensivas y reverse shells. Agrega reglas sin tocar el código.

## Afinación de alertas

- **Cooldown** anti-spam por (tipo+origen).
- **Supresión** de ruido conocido en `config/suppress.csv`.
- **Correlación**: varios tipos de ataque del mismo origen → **INCIDENTE CRÍTICO**.
- **MITRE ATT&CK** etiquetado en cada evento.
- **Evidencia PCAP** del paquete disparador en `logs/pcaps/`.
- **Recarga en caliente**: cambios del panel surten efecto en segundos sin reiniciar.

## Probar

```bash
sudo venv/bin/python3 pruebas.py todo      # escaneo + sweep + arp + firmas
```
Revisa el panel (eventos, KPIs, PCAP) y el correo del administrador.

## Panel SOC

KPIs, gráfica de severidad, inventario de dispositivos, filtros y buscador, tabla de
eventos en vivo con técnica MITRE y descarga de PCAP, y explorador de dispositivo con
acciones: lista blanca, bloquear/desbloquear, reportar abuso y analizar reputación.

## Control con systemd (recomendado)

Instala los servicios una vez:
```bash
sudo cp atalaya-ids.service atalaya-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now atalaya-ids atalaya-web
```

Comandos de uso diario:
```bash
sudo systemctl start  atalaya-ids atalaya-web    # levantar
sudo systemctl stop   atalaya-ids atalaya-web    # detener
sudo systemctl restart atalaya-ids atalaya-web   # reiniciar
systemctl status atalaya-ids atalaya-web         # ver estado
journalctl -u atalaya-ids -f                     # ver el motor en vivo
```

> El IPS (botón Bloquear) aplica reglas `iptables` reales vía un helper con `sudo` acotado.
> Las IPs del IDS, el gateway y la lista blanca están **protegidas**: no se pueden bloquear
> (evita que te quedes sin acceso).
