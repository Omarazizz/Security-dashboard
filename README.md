# Real-Time Security Monitoring & Threat Intelligence System

A full-stack, real-time security log monitoring system built with **FastAPI**, **SQLAlchemy Core**, **PostgreSQL**, **Alembic**, and a **React** single-page real-time dashboard.

## Features

- 🛡️ **Multi-Format Log Parser**: Parses PF Sense firewall logs, Linux system auth logs (SSH failed logins), key-value network traffic logs, and custom JSON entries.
- ⚡ **Real-Time WebSockets**: Live event streaming (`new_log` and `threat_alert`) pushed directly to connected clients.
- 🤖 **Rule-Based Threat Engine**:
  - Authentication brute force detection (>= 5 failed logins within 1 minute).
  - Blacklisted IP tracking (+50 threat score).
  - Port scanning identification (targeting >= 4 distinct ports or sensitive ports like 21, 22, 23, 445, 3306).
  - Repeated firewall blocks (>= 3 blocks within 1 minute).
- 📊 **Statistical Anomaly Engine**: Code logic sliding-window moving average and standard deviation analysis using Pandas. Flags traffic spikes exceeding 3 standard deviations.
- 🎯 **Threat Scoring System**: Cumulative score scale (0 - 100) mapped to severity levels:
  - `0 - 30`: Low
  - `31 - 60`: Medium
  - `61 - 80`: High
  - `81 - 100`: Critical
- 🗄️ **Database with SQLAlchemy Core**: High-performance metadata schemas for `logs`, `threat_alerts`, and `ip_blacklist` using pure **SQLAlchemy Core** (no ORM models) with Alembic database migration support.
- 💻 **Interactive React Dashboard**: Dark mode glassmorphism dashboard featuring live log stream, alert resolution, threat severity breakdown, IP intelligence modal, and a built-in attack simulator.

---

## Architecture Overview

```
[ Log Sources / PFSense / Auth / Traffic / Simulator ]
                         │
                         ▼
        [ FastAPI Backend - /api/ingest/log ]
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
 [ LogParser Service ]        [ ThreatDetector Engine ]
         │                               │
         ├───────────────────────────────┤
         ▼                               ▼
 [ PostgreSQL DB (SQLAlchemy Core) ]  [ WebSocket Hub /ws/logs ]
 (logs, threat_alerts, ip_blacklist)             │
                                                 ▼
                                   [ React Frontend Dashboard ]
```

---

## Setup & Running

### 1. Prerequisites
- Python 3.10+
- PostgreSQL server running locally (or configured via `DATABASE_URL`)

### 2. Environment Setup
```bash
# Clone repository
git clone <repo_url>
cd Security-dashboard

# Create & activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Database & Migrations
Ensure PostgreSQL database `security_dashboard` exists:
```bash
PGPASSWORD=123456 psql -U postgres -h localhost -c "CREATE DATABASE security_dashboard;"
```

Apply database migrations using Alembic:
```bash
alembic upgrade head
```

### 4. Run Application Server
```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```
Open your browser and navigate to:
`http://localhost:8000`

---

## API Endpoints Reference

### Real-Time Monitoring
- `WebSocket /ws/logs`: Real-time streaming connection for logs and threat alerts.
- `POST /api/ingest/log`: Ingest raw or JSON log entries.
- `GET /api/logs/recent`: Fetch recent parsed log entries.

### Threat Detection
- `GET /api/threats`: Retrieve threat alerts (supports `severity`, `is_resolved`, `from_date`, `to_date` filters).
- `GET /api/threats/{threat_id}`: Retrieve detailed threat alert information.
- `POST /api/threats/{threat_id}/resolve`: Mark a threat alert as resolved.
- `GET /api/threats/stats`: Aggregated threat statistics by severity and type.

### Analytics
- `GET /api/analytics/timeline`: Event timeline counts over time.
- `GET /api/analytics/top-sources`: Top threat source IP addresses.

### IP Intelligence
- `GET /api/ip/{ip_address}/info`: Retrieve log history, threat count, and blacklist status for an IP.
- `POST /api/ip/blacklist`: Add an IP address to the enforced blacklist.
- `GET /api/ip/blacklisted`: List all blacklisted IP addresses.

### PF Sense Integration
- `POST /api/ingest/pfsense`: Ingest raw PFSense firewall logs.
- `GET /api/pfsense/firewall-rules`: Retrieve hit statistics for firewall rules.

---

## Testing

Run full system integration tests:
```bash
python test_system.py
```
Run threat rule evaluation tests:
```bash
python test_threat_rules.py
```
