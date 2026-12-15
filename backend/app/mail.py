import logging
import smtplib
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from . import config

log = logging.getLogger("signaliic")


def send(to: str, subject: str, body: str) -> bool:
    """Envoie un e-mail ; renvoie False en cas d'échec (sans journaliser le contenu, qui peut porter un jeton)."""
    if not config.SMTP_HOST:
        return False
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = config.SMTP_FROM, to, subject
    # Sans Date ni Message-ID, les serveurs de messagerie pénalisent ou rejettent le message.
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain=config.SMTP_FROM.rpartition("@")[2] or "signaliic.test")
    msg.set_content(body)
    try:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as smtp:
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException) as exc:
        log.warning("envoi e-mail impossible : %s", type(exc).__name__)
        return False
    return True
