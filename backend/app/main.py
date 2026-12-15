import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text

from . import config, security
from .db import engine
from .routers import admin, auth, dashboard, incidents

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("signaliic")

app = FastAPI(title="SignalIIC", docs_url="/api/docs" if config.DEBUG else None, redoc_url=None,
              openapi_url="/api/openapi.json" if config.DEBUG else None)
for module in (auth, incidents, dashboard, admin):
    app.include_router(module.router)

MAX_BODY = 11 * 1024 * 1024
HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    bucket = "auth" if path.startswith("/api/auth/") and request.method != "GET" else "api"
    length = request.headers.get("content-length", "0")
    if request.method in ("POST", "PUT", "PATCH") and "chunked" in request.headers.get("transfer-encoding", ""):
        response = JSONResponse({"detail": "Longueur de requête requise."}, 411)
    elif not length.isdigit() or int(length) > MAX_BODY:
        response = JSONResponse({"detail": "Requête trop volumineuse."}, 413)
    elif path != "/api/health" and security.rate_limited(security.client_ip(request), bucket):
        response = JSONResponse({"detail": "Trop de requêtes, réessayez dans une minute."}, 429,
                                headers={"Retry-After": "60"})
    else:
        try:
            response = await call_next(request)
        except Exception:
            log.exception("erreur non gérée sur %s %s", request.method, path)
            response = JSONResponse({"detail": "Erreur interne."}, 500)
    if response.status_code in (401, 403, 404, 429):
        log.warning("refus %s %s %s ip=%s", response.status_code, request.method, path, security.client_ip(request))
    response.headers.update(HEADERS)
    return response


@app.exception_handler(RequestValidationError)
async def invalid(_: Request, exc: RequestValidationError):
    # Ne renvoie jamais la valeur reçue (elle peut contenir un mot de passe).
    errors = [{"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]} for e in exc.errors()]
    return JSONResponse({"detail": "Données invalides : " + ", ".join(sorted({e["field"] for e in errors})),
                         "errors": errors}, 422)


@app.get("/api/health")
def health():
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return {"status": "ok"}
