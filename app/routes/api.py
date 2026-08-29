from fastapi import APIRouter, Depends, HTTPException, Query, Body, WebSocket, WebSocketDisconnect
from typing import Optional, List, Dict
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, update, func, and_, desc
from sqlalchemy.dialects.postgresql import insert as pg_insert
import json

from app.database import get_db, logs, threat_alerts, ip_blacklist
from app.log_parser import LogParser
from app.threat_detector import ThreatDetector
from app.websocket_manager import manager

router = APIRouter()

# Helper function to ingest, parse, evaluate threat and persist using SQLAlchemy Core
async def process_and_ingest_log(raw_log: str | dict, conn):
    # 1. Parse log
    parsed_log = LogParser.parse_log(raw_log)

    # 2. Insert into logs table using SQLAlchemy Core
    log_stmt = pg_insert(logs).values(
        timestamp=parsed_log["timestamp"],
        source_ip=parsed_log["source_ip"],
        destination_ip=parsed_log["destination_ip"],
        event_type=parsed_log["event_type"],
        severity=parsed_log["severity"],
        raw_message=parsed_log["raw_message"],
        parsed_data=parsed_log["parsed_data"]
    ).returning(logs.c.id, logs.c.created_at)

    result = conn.execute(log_stmt)
    conn.commit()
    inserted_row = result.fetchone()
    log_id = inserted_row.id
    created_at = inserted_row.created_at

    log_response = {
        "id": log_id,
        "timestamp": parsed_log["timestamp"],
        "source_ip": parsed_log["source_ip"],
        "destination_ip": parsed_log["destination_ip"],
        "event_type": parsed_log["event_type"],
        "severity": parsed_log["severity"],
        "raw_message": parsed_log["raw_message"],
        "parsed_data": parsed_log["parsed_data"],
        "created_at": created_at
    }

    # 3. Evaluate threats using Threat Engine
    detector = ThreatDetector(conn)
    threat_score, highest_severity, matched_threats = detector.evaluate_log(parsed_log)

    persisted_alerts = []
    for threat in matched_threats:
        alert_stmt = pg_insert(threat_alerts).values(
            log_id=log_id,
            threat_type=threat["threat_type"],
            threat_score=threat["score"],
            severity=threat["severity"],
            description=threat["description"],
            is_resolved=False
        ).returning(threat_alerts.c.id, threat_alerts.c.created_at)

        res = conn.execute(alert_stmt)
        conn.commit()
        alert_row = res.fetchone()

        alert_dict = {
            "id": alert_row.id,
            "log_id": log_id,
            "threat_type": threat["threat_type"],
            "threat_score": threat["score"],
            "severity": threat["severity"],
            "description": threat["description"],
            "is_resolved": False,
            "source_ip": parsed_log["source_ip"],
            "created_at": alert_row.created_at
        }
        persisted_alerts.append(alert_dict)

        # Emit WebSocket alert immediately
        await manager.broadcast_threat_alert(alert_dict)

    # 4. Emit WebSocket new_log event
    await manager.broadcast_new_log(log_response)

    return log_response, persisted_alerts

# --- 1. Real-time Monitoring Endpoints ---

@router.post("/api/ingest/log")
async def ingest_log(payload: dict | str = Body(...), db=Depends(get_db)):
    """Accept incoming log data (raw string or JSON)."""
    log_res, alerts = await process_and_ingest_log(payload, db)
    return {
        "status": "success",
        "log": log_res,
        "threat_alerts_generated": len(alerts),
        "threats": alerts
    }

@router.get("/api/logs/recent")
def get_recent_logs(limit: int = 50, db=Depends(get_db)):
    """Retrieve recent parsed logs using SQLAlchemy Core."""
    stmt = select(logs).order_by(desc(logs.c.timestamp)).limit(limit)
    rows = db.execute(stmt).fetchall()
    
    result = []
    for r in rows:
        result.append({
            "id": r.id,
            "timestamp": r.timestamp,
            "source_ip": r.source_ip,
            "destination_ip": r.destination_ip,
            "event_type": r.event_type,
            "severity": r.severity,
            "raw_message": r.raw_message,
            "parsed_data": r.parsed_data,
            "created_at": r.created_at
        })
    return result

# --- 2. Threat Detection Endpoints ---

@router.get("/api/threats")
def get_threats(
    severity: Optional[str] = None,
    is_resolved: Optional[bool] = None,
    from_date: Optional[str] = None,
    to_date: Optional[str] = None,
    limit: int = 100,
    db=Depends(get_db)
):
    """Retrieve detected threats with filtering."""
    query = select(
        threat_alerts.c.id,
        threat_alerts.c.log_id,
        threat_alerts.c.threat_type,
        threat_alerts.c.threat_score,
        threat_alerts.c.severity,
        threat_alerts.c.description,
        threat_alerts.c.is_resolved,
        threat_alerts.c.created_at,
        logs.c.source_ip,
        logs.c.destination_ip
    ).select_from(
        threat_alerts.outerjoin(logs, threat_alerts.c.log_id == logs.c.id)
    )

    conditions = []
    if severity:
        conditions.append(threat_alerts.c.severity == severity.capitalize())
    if is_resolved is not None:
        conditions.append(threat_alerts.c.is_resolved == is_resolved)
    if from_date:
        try:
            dt_from = datetime.fromisoformat(from_date.replace("Z", "+00:00"))
            conditions.append(threat_alerts.c.created_at >= dt_from)
        except ValueError:
            pass
    if to_date:
        try:
            dt_to = datetime.fromisoformat(to_date.replace("Z", "+00:00"))
            conditions.append(threat_alerts.c.created_at <= dt_to)
        except ValueError:
            pass

    if conditions:
        query = query.where(and_(*conditions))

    query = query.order_by(desc(threat_alerts.c.created_at)).limit(limit)
    rows = db.execute(query).fetchall()

    result = []
    for r in rows:
        result.append({
            "id": r.id,
            "log_id": r.log_id,
            "threat_type": r.threat_type,
            "threat_score": r.threat_score,
            "severity": r.severity,
            "description": r.description,
            "is_resolved": r.is_resolved,
            "created_at": r.created_at,
            "source_ip": r.source_ip,
            "destination_ip": r.destination_ip
        })
    return result

@router.get("/api/threats/stats")
def get_threat_stats(db=Depends(get_db)):
    """Get aggregated threat statistics for dashboard."""
    sev_stmt = select(threat_alerts.c.severity, func.count(threat_alerts.c.id)).group_by(threat_alerts.c.severity)
    sev_rows = db.execute(sev_stmt).fetchall()
    by_severity = {r[0]: r[1] for r in sev_rows}

    type_stmt = select(threat_alerts.c.threat_type, func.count(threat_alerts.c.id)).group_by(threat_alerts.c.threat_type)
    type_rows = db.execute(type_stmt).fetchall()
    by_type = {r[0]: r[1] for r in type_rows}

    total_stmt = select(func.count(threat_alerts.c.id))
    total_count = db.execute(total_stmt).scalar() or 0

    unresolved_stmt = select(func.count(threat_alerts.c.id)).where(threat_alerts.c.is_resolved == False)
    unresolved_count = db.execute(unresolved_stmt).scalar() or 0

    return {
        "total_threats": total_count,
        "unresolved_threats": unresolved_count,
        "by_severity": {
            "Low": by_severity.get("Low", 0),
            "Medium": by_severity.get("Medium", 0),
            "High": by_severity.get("High", 0),
            "Critical": by_severity.get("Critical", 0),
        },
        "by_type": by_type
    }

@router.get("/api/threats/{threat_id}")
def get_threat_detail(threat_id: int, db=Depends(get_db)):
    """Get detailed threat information including log raw_message."""
    query = select(
        threat_alerts,
        logs.c.source_ip,
        logs.c.destination_ip,
        logs.c.raw_message,
        logs.c.parsed_data
    ).select_from(
        threat_alerts.outerjoin(logs, threat_alerts.c.log_id == logs.c.id)
    ).where(threat_alerts.c.id == threat_id)

    row = db.execute(query).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Threat alert not found")

    return {
        "id": row.id,
        "log_id": row.log_id,
        "threat_type": row.threat_type,
        "threat_score": row.threat_score,
        "severity": row.severity,
        "description": row.description,
        "is_resolved": row.is_resolved,
        "created_at": row.created_at,
        "source_ip": row.source_ip,
        "destination_ip": row.destination_ip,
        "raw_message": row.raw_message,
        "parsed_data": row.parsed_data
    }

@router.post("/api/threats/{threat_id}/resolve")
def resolve_threat(threat_id: int, db=Depends(get_db)):
    """Mark threat as resolved."""
    stmt = update(threat_alerts).where(threat_alerts.c.id == threat_id).values(is_resolved=True)
    res = db.execute(stmt)
    db.commit()

    if res.rowcount == 0:
        raise HTTPException(status_code=404, detail="Threat alert not found")

    return {"status": "success", "message": f"Threat {threat_id} resolved"}

# --- 3. Analytics Endpoints ---

@router.get("/api/analytics/timeline")
def get_timeline(interval: str = "hour", hours: int = 24, db=Depends(get_db)):
    """Get event timeline counts for charts."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    log_stmt = select(
        func.date_trunc(interval, logs.c.timestamp).label("bucket"),
        func.count(logs.c.id).label("count")
    ).where(logs.c.timestamp >= since).group_by("bucket").order_by("bucket")

    log_rows = db.execute(log_stmt).fetchall()
    log_timeline = [{"timestamp": r[0], "logs": r[1]} for r in log_rows]

    threat_stmt = select(
        func.date_trunc(interval, threat_alerts.c.created_at).label("bucket"),
        func.count(threat_alerts.c.id).label("count")
    ).where(threat_alerts.c.created_at >= since).group_by("bucket").order_by("bucket")

    threat_rows = db.execute(threat_stmt).fetchall()
    threat_timeline = [{"timestamp": r[0], "threats": r[1]} for r in threat_rows]

    return {
        "interval": interval,
        "hours": hours,
        "log_timeline": log_timeline,
        "threat_timeline": threat_timeline
    }

@router.get("/api/analytics/top-sources")
def get_top_sources(limit: int = 10, db=Depends(get_db)):
    """Get top threat source IPs."""
    stmt = select(
        logs.c.source_ip,
        func.count(threat_alerts.c.id).label("threat_count"),
        func.max(threat_alerts.c.threat_score).label("max_score")
    ).select_from(
        threat_alerts.join(logs, threat_alerts.c.log_id == logs.c.id)
    ).group_by(logs.c.source_ip).order_by(desc("threat_count")).limit(limit)

    rows = db.execute(stmt).fetchall()
    return [{"source_ip": r[0], "threat_count": r[1], "max_score": r[2]} for r in rows]

# --- 4. IP Intelligence Endpoints ---

@router.get("/api/ip/{ip_address}/info")
def get_ip_info(ip_address: str, db=Depends(get_db)):
    """Get intelligence data for an IP address."""
    bl_stmt = select(ip_blacklist).where(ip_blacklist.c.ip_address == ip_address)
    bl_row = db.execute(bl_stmt).fetchone()

    log_cnt_stmt = select(func.count(logs.c.id)).where(logs.c.source_ip == ip_address)
    total_logs = db.execute(log_cnt_stmt).scalar() or 0

    thr_stmt = select(func.count(threat_alerts.c.id)).select_from(
        threat_alerts.join(logs, threat_alerts.c.log_id == logs.c.id)
    ).where(logs.c.source_ip == ip_address)
    total_threats = db.execute(thr_stmt).scalar() or 0

    recent_stmt = select(logs).where(logs.c.source_ip == ip_address).order_by(desc(logs.c.timestamp)).limit(10)
    recent_logs = [dict(r._mapping) for r in db.execute(recent_stmt).fetchall()]

    return {
        "ip_address": ip_address,
        "is_blacklisted": bl_row is not None,
        "blacklist_reason": bl_row.reason if bl_row else None,
        "total_logs": total_logs,
        "total_threats": total_threats,
        "recent_logs": recent_logs
    }

@router.post("/api/ip/blacklist")
def add_to_blacklist(payload: dict = Body(...), db=Depends(get_db)):
    """Add IP to blacklist."""
    ip_address = payload.get("ip_address")
    reason = payload.get("reason", "Manual blacklist entry")

    if not ip_address:
        raise HTTPException(status_code=400, detail="ip_address is required")

    stmt = pg_insert(ip_blacklist).values(
        ip_address=ip_address,
        reason=reason
    ).on_conflict_do_nothing()

    db.execute(stmt)
    db.commit()

    return {"status": "success", "message": f"IP {ip_address} added to blacklist"}

@router.get("/api/ip/blacklisted")
def get_blacklisted_ips(db=Depends(get_db)):
    """Get list of blacklisted IPs."""
    stmt = select(ip_blacklist).order_by(desc(ip_blacklist.c.added_at))
    rows = db.execute(stmt).fetchall()
    return [{"id": r.id, "ip_address": r.ip_address, "reason": r.reason, "added_at": r.added_at} for r in rows]

# --- 5. PF Sense Integration Endpoints ---

@router.post("/api/ingest/pfsense")
async def ingest_pfsense_log(raw_entry: str = Body(..., media_type="text/plain"), db=Depends(get_db)):
    """Accept raw PF Sense log entry."""
    log_res, alerts = await process_and_ingest_log(raw_entry, db)
    return {
        "status": "success",
        "parsed_log": log_res,
        "threats": alerts
    }

@router.get("/api/pfsense/firewall-rules")
def get_pfsense_rule_stats(db=Depends(get_db)):
    """Get firewall rule hit statistics."""
    stmt = select(logs).where(logs.c.event_type.in_(["firewall_block", "firewall_pass"]))
    rows = db.execute(stmt).fetchall()

    rule_hits = {}
    for r in rows:
        pdata = r.parsed_data or {}
        rule_id = pdata.get("rule_id", "default")
        action = pdata.get("pfsense_action", r.event_type)
        key = f"Rule {rule_id} ({action})"
        rule_hits[key] = rule_hits.get(key, 0) + 1

    return {"rule_hits": rule_hits}

# --- 6. Log Simulation Endpoint (Demo helper) ---

@router.post("/api/simulate/log")
async def simulate_log(event_type: str = Query("failed_login"), source_ip: str = Query("192.168.1.100"), db=Depends(get_db)):
    """Helper route to trigger simulated security events."""
    if event_type == "failed_login":
        raw = f"Aug 29 11:30:00 server sshd[999]: Failed password for root from {source_ip} port 54321 ssh2"
    elif event_type == "firewall_block":
        raw = f"filterlog: 4,1,1,,1000000103,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,{source_ip},10.0.0.1,54321,22,0,S,1024,0,,"
    elif event_type == "port_scan":
        import random
        port = random.choice([21, 22, 23, 80, 443, 3306, 8080])
        raw = f"SRC={source_ip} DST=10.0.0.1 PROTO=TCP SPT=50000 DPT={port} ACTION=DROP"
    else:
        raw = f"SRC={source_ip} DST=10.0.0.1 PROTO=TCP SPT=50000 DPT=80 ACTION=CONNECT"

    log_res, alerts = await process_and_ingest_log(raw, db)
    return {"status": "simulated", "log": log_res, "alerts": alerts}
