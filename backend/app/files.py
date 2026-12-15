"""Pièces jointes : extension + contenu réel, ClamAV (fermé en cas de panne), chiffrement au repos."""
import io
import secrets
import socket
import struct
import zipfile
from pathlib import PurePosixPath

from fastapi import HTTPException

from . import config, crypto

TEXT_TYPES = {".txt": "text/plain", ".log": "text/plain", ".csv": "text/csv", ".md": "text/markdown",
              ".json": "application/json"}
BINARY_TYPES = {".pdf": ("application/pdf", b"%PDF-"), ".png": ("image/png", b"\x89PNG\r\n\x1a\n"),
                ".jpg": ("image/jpeg", b"\xff\xd8\xff"), ".jpeg": ("image/jpeg", b"\xff\xd8\xff")}
OFFICE_TYPES = {
    ".docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "word/document.xml"),
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xl/workbook.xml"),
}


def detect_mime(name: str, data: bytes) -> str:
    """Type MIME déduit du contenu ; refuse si l'extension est interdite ou ne correspond pas."""
    ext = PurePosixPath(name.lower()).suffix
    if not data:
        raise HTTPException(422, "Fichier vide.")
    if ext in BINARY_TYPES:
        mime, magic = BINARY_TYPES[ext]
        if data.startswith(magic):
            return mime
    elif ext in TEXT_TYPES:
        try:
            if "\x00" not in data.decode("utf-8"):
                return TEXT_TYPES[ext]
        except UnicodeDecodeError:
            pass
    elif ext in OFFICE_TYPES:
        mime, member = OFFICE_TYPES[ext]
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except zipfile.BadZipFile:
            names = []
        if member in names and not any(n.endswith("vbaProject.bin") for n in names):
            return mime
    else:
        raise HTTPException(422, "Extension non autorisée.")
    raise HTTPException(422, "Le contenu du fichier ne correspond pas à son extension.")


def scan(data: bytes) -> str | None:
    """Protocole INSTREAM de clamd. Renvoie le nom de la signature si infecté."""
    try:
        with socket.create_connection((config.CLAMAV_HOST, config.CLAMAV_PORT), timeout=30) as s:
            s.sendall(b"zINSTREAM\0" + struct.pack("!I", len(data)) + data + struct.pack("!I", 0))
            reply = b""
            while not reply.endswith(b"\0"):
                chunk = s.recv(4096)
                if not chunk:
                    break
                reply += chunk
    except OSError:
        raise HTTPException(503, "Antivirus indisponible : le fichier n'a pas été accepté.")
    verdict = reply.rstrip(b"\0").decode(errors="replace")
    if verdict.endswith("FOUND"):
        return verdict.removeprefix("stream: ").removesuffix(" FOUND")
    if verdict != "stream: OK":
        raise HTTPException(503, "Analyse antivirus en échec : le fichier n'a pas été accepté.")
    return None


def store(data: bytes) -> str:
    name = secrets.token_hex(24)
    config.STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    (config.STORAGE_DIR / name).write_bytes(crypto.encrypt(data, name))
    return name


def load(name: str) -> bytes:
    return crypto.decrypt((config.STORAGE_DIR / name).read_bytes(), name)


def delete(name: str) -> None:
    (config.STORAGE_DIR / name).unlink(missing_ok=True)
