import io
import zipfile

import pytest
from conftest import declare

from app import config

PDF = b"%PDF-1.4\npreuve fictive\n"
# Chaîne de test EICAR reconstituée à l'exécution (inoffensive, détectée par tout antivirus).
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()


@pytest.fixture
def draft(a):
    client = a["declarant"]
    return client, f"/api/incidents/{declare(client)['id']}"


def send(client, url, name, data):
    return client.post(url + "/attachments", files={"file": (name, data)})


def docx(*members) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for member in members:
            z.writestr(member, "<x/>")
    return buffer.getvalue()


def test_upload_is_encrypted_randomly_named_and_downloadable(draft):
    client, url = draft
    response = send(client, url, "../../preuve.pdf", PDF)
    assert response.status_code == 201, response.text
    attachment = response.json()["attachments"][0]
    assert attachment["name"] == "preuve.pdf" and attachment["mime"] == "application/pdf"
    stored = list(config.STORAGE_DIR.iterdir())
    assert all("preuve" not in f.name and len(f.name) == 48 for f in stored)
    assert all(b"preuve fictive" not in f.read_bytes() for f in stored)
    download = client.get(f"{url}/attachments/{attachment['id']}")
    assert download.content == PDF and download.headers["content-type"] == "application/octet-stream"
    assert download.headers["content-disposition"].startswith("attachment")


@pytest.mark.parametrize("name,data", [
    ("notes.txt", b"journal fictif\n"), ("capture.png", b"\x89PNG\r\n\x1a\n0000"), ("trace.log", b"INFO ok\n"),
    ("note.docx", docx("word/document.xml")),
])
def test_accepted_types(draft, name, data):
    assert send(*draft, name, data).status_code == 201


@pytest.mark.parametrize("name,data", [
    ("faux.pdf", b"MZ\x90\x00 executable"), ("outil.exe", b"MZ"), ("page.html", b"<script></script>"),
    ("vector.svg", b"<svg/>"), ("vide.txt", b""), ("binaire.log", b"\x00\x01\x02"),
    ("macro.docx", docx("word/document.xml", "word/vbaProject.bin")), ("zip.docx", docx("autre.txt")),
    ("sans-extension", b"abc"),
])
def test_rejected_types(draft, name, data):
    assert send(*draft, name, data).status_code == 422


def test_size_limit(draft):
    assert send(*draft, "gros.txt", b"a" * (10 * 1024 * 1024 + 1)).status_code == 413


def test_infected_file_is_blocked_by_clamav(draft):
    client, url = draft
    before = set(config.STORAGE_DIR.iterdir()) if config.STORAGE_DIR.exists() else set()
    response = send(client, url, "eicar.txt", EICAR)
    assert response.status_code == 422 and "infecté" in response.json()["detail"], response.text
    assert client.get(url).json()["attachments"] == []
    assert (set(config.STORAGE_DIR.iterdir()) if config.STORAGE_DIR.exists() else set()) == before
    assert "attachment_blocked" in [h["action"] for h in client.get(url + "/history").json()]


def test_antivirus_unavailable_fails_closed(draft, monkeypatch):
    monkeypatch.setattr(config, "CLAMAV_PORT", 1)
    client, url = draft
    assert send(client, url, "preuve.pdf", PDF).status_code == 503
    assert client.get(url).json()["attachments"] == []


def test_delete_only_while_draft(draft):
    client, url = draft
    first = send(client, url, "a.pdf", PDF).json()["attachments"][0]["id"]
    second = send(client, url, "b.pdf", PDF).json()["attachments"][1]["id"]
    assert client.delete(f"{url}/attachments/{first}").status_code == 200
    client.post(url + "/submit")
    assert client.delete(f"{url}/attachments/{second}").status_code == 409
    assert send(client, url, "c.pdf", PDF).status_code == 409


def test_reader_cannot_attach(a):
    url = f"/api/incidents/{declare(a['declarant'])['id']}"
    assert send(a["lecteur"], url, "a.pdf", PDF).status_code == 403
    assert send(a["admin"], url, "a.pdf", PDF).status_code == 403
