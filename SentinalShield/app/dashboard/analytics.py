from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database.models import AttackLog


class DashboardAnalytics:

    @staticmethod
    def get_statistics(db: Session):

        total_attacks = db.query(AttackLog).count()

        sqli = db.query(AttackLog).filter(
            AttackLog.attack_type == "sql_injection"
        ).count()

        xss = db.query(AttackLog).filter(
            AttackLog.attack_type == "xss"
        ).count()

        command = db.query(AttackLog).filter(
            AttackLog.attack_type == "command_injection"
        ).count()

        traversal = db.query(AttackLog).filter(
            AttackLog.attack_type == "directory_traversal"
        ).count()

        lfi = db.query(AttackLog).filter(
            AttackLog.attack_type == "lfi"
        ).count()

        top_ips = (
            db.query(
                AttackLog.ip,
                func.count(AttackLog.id).label("count")
            )
            .group_by(AttackLog.ip)
            .order_by(func.count(AttackLog.id).desc())
            .limit(5)
            .all()
        )

        recent = (
            db.query(AttackLog)
            .order_by(AttackLog.id.desc())
            .limit(10)
            .all()
        )

        return {
            "total_attacks": total_attacks,
            "sql_injection": sqli,
            "xss": xss,
            "command_injection": command,
            "directory_traversal": traversal,
            "lfi": lfi,
            "top_ips": [
                {
                    "ip": ip,
                    "count": count
                }
                for ip, count in top_ips
            ],
            "recent_attacks": [
                {
                    "id": attack.id,
                    "ip": attack.ip,
                    "attack": attack.attack_type,
                    "severity": attack.severity,
                    "payload": attack.payload
                }
                for attack in recent
            ]
        }