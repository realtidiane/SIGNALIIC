"""Dossier PDF institutionnel destiné au CERT national."""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import clock

GREEN = colors.HexColor("#14532d")
LIGHT = colors.HexColor("#dcfce7")
LABELS = {
    "low": "Faible", "medium": "Moyenne", "high": "Élevée", "critical": "Critique", "none": "Aucun",
    "draft": "Brouillon", "submitted": "En attente de validation", "correction_requested": "Corrections demandées",
    "validated": "Validée", "rejected": "Refusée", "transmitted": "Transmise au CERT", "closed": "Clôturée",
    "taken": "Actions entreprises", "containment": "Confinement", "remediation": "Remédiation",
    "recommendation": "Recommandations", "owner": "Responsable de l'incident", "technical": "Contact technique",
    "rssi": "Contact RSSI", "observation": "Observation", "correction": "Demande de corrections",
    "validate": "Validation", "reject": "Refus",
}


def label(value: str) -> str:
    return LABELS.get(value, value)


def fmt(value) -> str:
    return value.astimezone().strftime("%d/%m/%Y %H:%M %Z") if value else "—"


class NumberedCanvas(canvas.Canvas):
    """En-tête, pied de page et « page x / y » (le total n'est connu qu'à la fin)."""
    reference = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for page in self._pages:
            self.__dict__.update(page)
            width, height = A4
            self.setFillColor(GREEN)
            self.rect(0, height - 16 * mm, width, 16 * mm, fill=1, stroke=0)
            self.setFillColor(colors.white)
            self.setFont("Helvetica-Bold", 11)
            self.drawString(18 * mm, height - 10 * mm, "SignalIIC — Déclaration d'incident de sécurité")
            self.drawRightString(width - 18 * mm, height - 10 * mm, self.reference)
            self.setFillColor(colors.HexColor("#4b5563"))
            self.setFont("Helvetica", 8)
            self.drawString(18 * mm, 10 * mm, "DIFFUSION RESTREINTE — destinataire : CERT national")
            self.drawRightString(width - 18 * mm, 10 * mm, f"Page {self._pageNumber} / {total}")
            super().showPage()
        super().save()


def build(incident, deadline: dict, history: list) -> bytes:
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    body.fontSize, body.leading = 9, 12
    heading = styles["Heading2"]
    heading.textColor = GREEN

    def p(value) -> Paragraph:
        return Paragraph(escape(str(value if value not in (None, "") else "—")).replace("\n", "<br/>"), body)

    def table(rows, widths, header=False):
        t = Table([[p(c) for c in row] for row in rows], colWidths=widths, repeatRows=1 if header else 0)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d1d5db")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, 0) if header else (0, -1), LIGHT)]))
        return t

    full = A4[0] - 36 * mm
    pairs = [45 * mm, full - 45 * mm]
    story = [Paragraph(escape(incident.title or "Sans titre"), styles["Title"])]

    def section(title, *content):
        story.extend([Paragraph(title, heading), *content, Spacer(1, 3 * mm)])

    section("1. Informations générales", table([
        ["Référence", incident.reference], ["Organisation", incident.org.name], ["Type", incident.type],
        ["Gravité", label(incident.severity)], ["Détection", fmt(incident.detected_at)],
        ["Début estimé", fmt(incident.started_at)], ["Déclarant", incident.author.full_name]], pairs))
    section("2. Description", p(incident.description))
    section("3. Systèmes concernés", table(
        [["Système", "Type", "Adresse IP", "Applications", "Services impactés"]]
        + [[s.name, s.system_type, s.ip_address, s.applications, s.services] for s in incident.systems],
        [full / 5] * 5, header=True))
    impact = incident.impact
    section("4. Impacts", table([
        ["Disponibilité", label(impact.availability) if impact else "—"],
        ["Confidentialité", label(impact.confidentiality) if impact else "—"],
        ["Intégrité", label(impact.integrity) if impact else "—"],
        ["Utilisateurs concernés", impact.users_affected if impact else "—"],
        ["Conséquences", impact.consequences if impact else "—"]], pairs))
    actions = {a.kind: a.description for a in incident.actions}
    section("5. Mesures prises", table(
        [[label(k), actions.get(k)] for k in ("taken", "containment", "remediation", "recommendation")], pairs))
    contacts = {c.kind: c for c in incident.contacts}
    section("6. Contacts", table(
        [["Rôle", "Nom", "E-mail", "Téléphone"]]
        + [[label(k), c.name, c.email, c.phone] for k in ("owner", "technical", "rssi") if (c := contacts.get(k))],
        [full / 4] * 4, header=True))
    state = {"met": "Respecté", "missed": "Dépassé", "overdue": "Dépassé", "running": "En cours",
             "warning": "Échéance proche", "none": "Sans objet"}[deadline["state"]]
    section("7. Chronologie", table([
        ["Début estimé", fmt(incident.started_at)], ["Détection", fmt(incident.detected_at)],
        ["Déclaration créée", fmt(incident.created_at)], ["Soumission", fmt(incident.submitted_at)],
        ["Validation RSSI", fmt(incident.validated_at)], ["Transmission CERT", fmt(incident.transmitted_at)],
        ["Échéance 24 h", fmt(deadline["deadline_at"])], ["Respect du délai", state]], pairs))
    section("8. Statut de validation", p(label(incident.status)), table(
        [["Date", "Auteur", "Décision", "Commentaire"]]
        + [[fmt(v.created_at), v.user.full_name, label(v.decision), v.comment] for v in incident.validations],
        [32 * mm, 35 * mm, 32 * mm, full - 99 * mm], header=True))
    if incident.attachments:
        section("9. Pièces jointes", table(
            [["Fichier", "Taille (octets)", "SHA-256"]]
            + [[a.original_name, a.size, a.sha256] for a in incident.attachments],
            [50 * mm, 25 * mm, full - 75 * mm], header=True))
    section("10. Historique des opérations", table(
        [["Date", "Auteur", "Opération", "Empreinte d'audit"]]
        + [[fmt(h["at"]), h["user"], h["action"], h["hash"][:16]] for h in history],
        [35 * mm, 45 * mm, full - 115 * mm, 35 * mm], header=True))
    story.append(p(f"Document généré le {fmt(clock.now())}."))

    class Canvas(NumberedCanvas):
        reference = incident.reference

    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, topMargin=22 * mm, bottomMargin=18 * mm, leftMargin=18 * mm,
                      rightMargin=18 * mm, title=f"SignalIIC {incident.reference}",
                      author="SignalIIC").build(story, canvasmaker=Canvas)
    return buffer.getvalue()
