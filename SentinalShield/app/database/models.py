from sqlalchemy import Column, DateTime, Integer, String
from datetime import datetime

from app.database.db import Base


class AttackLog(Base):
    __tablename__ = "attack_logs"

    id = Column(Integer, primary_key=True, index=True)

    timestamp = Column(
        DateTime,
        default=datetime.utcnow
    )

    ip = Column(String)

    method = Column(String)

    endpoint = Column(String)

    attack_type = Column(String)

    severity = Column(String)

    action = Column(String)

    payload = Column(String)

    user_agent = Column(String)