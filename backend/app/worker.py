"""Processus de fond : échéances et e-mails toutes les 30 s. Lancement : python -m app.worker"""
import logging
import time
from pathlib import Path

from . import deadlines
from .db import SessionLocal

HEARTBEAT = Path("/tmp/worker.alive")

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    log = logging.getLogger("signaliic.worker")
    while True:
        try:
            with SessionLocal() as db:
                created = deadlines.run_checks(db)
                sent = deadlines.send_pending_emails(db)
            if created or sent:
                log.info("notifications créées=%s e-mails=%s", created, sent)
            HEARTBEAT.touch()
        except Exception:
            log.exception("cycle du worker en échec")
        time.sleep(30)
