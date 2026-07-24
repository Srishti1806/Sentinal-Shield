from sqlalchemy.orm import Session

from app.database.models import AttackLog


class AttackLogger:

    @staticmethod
    def log_attack(
        db: Session,
        ip: str,
        method: str,
        endpoint: str,
        attack_type: str,
        severity: str,
        payload: str,
        user_agent: str,
        action: str = "Blocked"
    ):

        attack = AttackLog(
            ip=ip,
            method=method,
            endpoint=endpoint,
            attack_type=attack_type,
            severity=severity,
            payload=payload,
            user_agent=user_agent,
            action=action
        )

        db.add(attack)
        db.commit()
        db.refresh(attack)

        return attack