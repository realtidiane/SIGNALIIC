"""Outils d'exploitation :
  python -m app.cli verify-audit [export.json]
  python -m app.cli export-audit > export.json
  python -m app.cli create-admin EMAIL "Nom" "Organisation"
"""
import json
import sys

from fastapi import BackgroundTasks
from sqlalchemy import select

from . import audit, config, mail
from .db import SessionLocal
from .models import Organization, Role, User
from .routers.auth import issue_token


def create_admin(db, email: str, name: str, org_name: str) -> None:
    org = db.scalar(select(Organization).where(Organization.name == org_name)) or Organization(name=org_name)
    org.is_platform = True  # le rôle admin est global : son organisation devient celle de la plateforme
    user = User(email=email.lower(), full_name=name, org=org,
                role_ref=db.scalar(select(Role).where(Role.name == "admin")))
    db.add(user)
    db.flush()
    tasks = BackgroundTasks()
    token = issue_token(db, user, "invite", tasks)
    audit.log(db, "user_invited", target=user.id, org_id=org.id, detail={"role": "admin", "via": "cli"})
    db.commit()
    for task in tasks.tasks:
        mail.send(*task.args)
    print(f"Lien d'activation (72 h, usage unique) : {config.APP_URL}/mot-de-passe#token={token}")


def main(argv: list[str]) -> int:
    command, args = (argv[0] if argv else ""), argv[1:]
    with SessionLocal() as db:
        if command == "verify-audit":
            result = audit.verify(db)
            problems = []
            if args:
                with open(args[0], encoding="utf-8") as f:
                    problems = audit.check_export(json.load(f), db)
            print(json.dumps({**result, "export_problems": problems}, ensure_ascii=False))
            return 0 if result["valid"] and not problems else 1
        if command == "export-audit":
            print(json.dumps(audit.signed_export(db), ensure_ascii=False))
            return 0
        if command == "create-admin" and len(args) == 3:
            create_admin(db, *args)
            return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
