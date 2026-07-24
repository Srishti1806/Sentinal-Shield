from fastapi import FastAPI, Request, Body, Depends, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.database.db import Base, engine, get_db
from app.database.models import AttackLog

from app.detection.detector import AttackDetector
from app.detection.behavior import BehaviorDetector

from app.dashboard.analytics import DashboardAnalytics
from app.logging.logger import AttackLogger
from app.reports.pdf_report import PDFReport
from app.limiter.rate_limiter import RateLimiter


# -------------------------------
# Initialize Components
# -------------------------------

detector = AttackDetector()
behavior_detector = BehaviorDetector()
limiter = RateLimiter()

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="SentinelShield",
    description="Advanced Intrusion Detection & Web Protection System",
    version="1.0.0"
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")

templates = Jinja2Templates(directory="app/templates")


# -------------------------------
# Home
# -------------------------------

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "title": "SentinelShield",
            "message": "SentinelShield is Running Successfully!"
        }
    )


# -------------------------------
# Health
# -------------------------------

@app.get("/health")
async def health():

    return {
        "status": "running",
        "application": "SentinelShield",
        "version": "1.0.0"
    }


# -------------------------------
# Inspect Endpoint
# -------------------------------

@app.post("/inspect")
async def inspect(
    request: Request,
    data: dict = Body(...),
    db: Session = Depends(get_db)
):

    ip = request.client.host

    # Rate Limiting
    limit = limiter.check_limit(ip)

    if limit["blocked"]:
        raise HTTPException(
            status_code=429,
            detail=limit["reason"]
        )

    payload = data.get("payload", "")

    # Signature Detection
    result = detector.detect(payload)

    # Behaviour Detection
    behaviour = behavior_detector.analyze(ip)

    if behaviour["detected"]:

        AttackLogger.log_attack(
            db=db,
            ip=ip,
            method=request.method,
            endpoint="/inspect",
            attack_type=behaviour["attack"],
            severity=behaviour["severity"],
            payload=payload,
            user_agent=request.headers.get("user-agent", "Unknown"),
            action="Flagged"
        )

        return behaviour

    if result["detected"]:

        AttackLogger.log_attack(
            db=db,
            ip=ip,
            method=request.method,
            endpoint="/inspect",
            attack_type=result["attack"],
            severity=result["severity"],
            payload=payload,
            user_agent=request.headers.get("user-agent", "Unknown"),
            action="Blocked"
        )

    return result
# -------------------------------
# Logs API
# -------------------------------

@app.get("/logs")
async def get_logs(db: Session = Depends(get_db)):

    logs = (
        db.query(AttackLog)
        .order_by(desc(AttackLog.id))
        .all()
    )

    return [
        {
            "id": log.id,
            "ip": log.ip,
            "attack": log.attack_type,
            "severity": log.severity,
            "payload": log.payload,
            "action": log.action
        }
        for log in logs
    ]


# -------------------------------
# Dashboard API
# -------------------------------

@app.get("/api/dashboard")
async def dashboard_api(db: Session = Depends(get_db)):

    return DashboardAnalytics.get_statistics(db)


# -------------------------------
# Dashboard Page
# -------------------------------

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(request: Request):

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request
        }
    )


# -------------------------------
# PDF Report
# -------------------------------

@app.get("/report")
async def generate_report(db: Session = Depends(get_db)):

    report = PDFReport.generate(db)

    return FileResponse(
        path=report,
        media_type="application/pdf",
        filename="SentinelShield_Report.pdf"
    )
# -------------------------------
# Startup Validation
# -------------------------------

import os


@app.on_event("startup")
async def startup_checks():

    # Create reports directory if it doesn't exist
    os.makedirs("reports", exist_ok=True)

    # Check dashboard template
    dashboard_template = os.path.join(
        "app",
        "templates",
        "dashboard.html"
    )

    if not os.path.exists(dashboard_template):
        print("WARNING: dashboard.html not found")

    # Check home template
    home_template = os.path.join(
        "app",
        "templates",
        "index.html"
    )

    if not os.path.exists(home_template):
        print("WARNING: index.html not found")

    print("=" * 60)
    print("SentinelShield Started Successfully")
    print("=" * 60)
    print("Available Endpoints:")
    print("GET   /")
    print("GET   /health")
    print("POST  /inspect")
    print("GET   /logs")
    print("GET   /api/dashboard")
    print("GET   /dashboard")
    print("GET   /report")
    print("=" * 60)