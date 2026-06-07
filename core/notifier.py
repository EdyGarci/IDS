# ============================================================
#  ATALAYA IDS - Notificador de correo
#  Envio asincrono (cola + hilo) para no frenar la captura.
#  El anti-spam/cooldown vive en core/alertas.py; aqui solo
#  se envia lo que ya fue aprobado.
# ============================================================
import queue
import smtplib
import threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from core import config
from core.logger import log

_cola_correo = queue.Queue(maxsize=200)

_PLANTILLA = """\
<html><body style="font-family:monospace;background:#0b1220;color:#d7e2ee;padding:18px">
<h2 style="color:#22d3ee">&#x1F6A8; {titulo}</h2>
<table style="color:#d7e2ee;border-collapse:collapse">{filas}</table>
<p style="color:#34d399;margin-top:14px">— {sistema} v{version} | Panel: http://{ids_ip}:{puerto}</p>
</body></html>"""

def _fila(k, v):
    return (f'<tr><td style="padding:3px 12px 3px 0;color:#7dd3fc;vertical-align:top">{k}</td>'
            f'<td style="padding:3px 0">{v}</td></tr>')

def enviar_correo(asunto, campos, ids_ip="192.168.100.92"):
    """Encola un correo. campos = dict campo->valor."""
    try:
        _cola_correo.put_nowait((asunto, campos, ids_ip))
    except queue.Full:
        log.warning("Cola de correo llena; alerta descartada: %s", asunto)

def _trabajador():
    while True:
        asunto, campos, ids_ip = _cola_correo.get()
        try:
            filas = "".join(_fila(k, v) for k, v in campos.items())
            cuerpo = _PLANTILLA.format(titulo=asunto, filas=filas,
                                       sistema=config.NOMBRE_SISTEMA, version=config.VERSION,
                                       ids_ip=ids_ip, puerto=config.PANEL_PUERTO)
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[{config.NOMBRE_SISTEMA}] {asunto}"
            msg["From"] = config.SMTP_USUARIO
            msg["To"] = config.ADMIN_CORREO
            msg.attach(MIMEText(cuerpo, "html", "utf-8"))
            with smtplib.SMTP_SSL(config.SMTP_SERVIDOR, config.SMTP_PUERTO, timeout=20) as s:
                s.login(config.SMTP_USUARIO, config.SMTP_PASSWORD)
                s.sendmail(config.SMTP_USUARIO, [config.ADMIN_CORREO], msg.as_string())
            log.info("Correo enviado al administrador: %s", asunto)
        except Exception as e:
            log.error("Fallo al enviar correo (%s): %s", asunto, e)
        finally:
            _cola_correo.task_done()

def iniciar_notificador():
    threading.Thread(target=_trabajador, daemon=True, name="notificador").start()
