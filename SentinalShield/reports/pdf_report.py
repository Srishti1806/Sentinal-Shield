from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from sqlalchemy.orm import Session

from app.database.models import AttackLog


class PDFReport:

    @staticmethod
    def generate(db: Session):

        logs = (
            db.query(AttackLog)
            .order_by(AttackLog.id.desc())
            .all()
        )

        import os

os.makedirs("reports", exist_ok=True)

filename = os.path.join("reports", "SentinelShield_Report.pdf")

        document = SimpleDocTemplate(filename)

        styles = getSampleStyleSheet()

        story = []

        story.append(
            Paragraph(
                "<b>SentinelShield Security Report</b>",
                styles["Title"]
            )
        )

        story.append(Spacer(1, 20))

        story.append(
            Paragraph(
                f"<b>Total Attacks:</b> {len(logs)}",
                styles["BodyText"]
            )
        )

        story.append(Spacer(1, 20))

        for attack in logs:

            story.append(
                Paragraph(
                    f"""
                    <b>ID:</b> {attack.id}<br/>
                    <b>IP:</b> {attack.ip}<br/>
                    <b>Attack:</b> {attack.attack_type}<br/>
                    <b>Severity:</b> {attack.severity}<br/>
                    <b>Payload:</b> {attack.payload}<br/>
                    <b>Action:</b> {attack.action}<br/>
                    """,
                    styles["BodyText"]
                )
            )

            story.append(Spacer(1, 12))

        document.build(story)

        return filename