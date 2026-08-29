from datetime import datetime, timezone, timedelta
from typing import List, Dict, Tuple, Optional
import pandas as pd
import numpy as np
from sqlalchemy import select, func, and_
from app.database import logs, threat_alerts, ip_blacklist

class ThreatDetector:
    """Rules-based and Statistical Anomaly Threat Detection Engine."""

    UNUSUAL_PORTS = {21, 22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 8080}

    def __init__(self, db_conn):
        self.conn = db_conn

    def evaluate_log(self, parsed_log: dict) -> Tuple[float, str, List[dict]]:
        """
        Evaluates incoming parsed log against all threat rules & anomaly engine.
        Returns:
            threat_score (float 0-100)
            severity_level ('Low', 'Medium', 'High', 'Critical')
            matched_threats (List of threat alert dicts to persist)
        """
        source_ip = parsed_log["source_ip"]
        event_type = parsed_log["event_type"]
        parsed_data = parsed_log.get("parsed_data") or {}
        now = datetime.now(timezone.utc)
        one_minute_ago = now - timedelta(minutes=1)

        base_score = 0.0
        threat_reasons = []
        matched_alerts = []

        # 1. Blacklist Check (Weight: +50)
        is_blacklisted = self._check_blacklisted_ip(source_ip)
        if is_blacklisted:
            base_score += 50.0
            reason = f"Connection attempt from blacklisted IP address: {source_ip}"
            threat_reasons.append(reason)
            matched_alerts.append({
                "threat_type": "blacklisted_ip",
                "score": 50.0,
                "description": reason
            })

        # 2. Authentication Rule: 5+ failed logins from same IP in 1 min (Weight: +30)
        if event_type == "failed_login":
            failed_count = self._count_recent_events(source_ip, "failed_login", one_minute_ago) + 1
            if failed_count >= 5:
                base_score += 30.0
                reason = f"Multiple failed login attempts ({failed_count} in 1 min) from IP {source_ip}"
                threat_reasons.append(reason)
                matched_alerts.append({
                    "threat_type": "brute_force_attempt",
                    "score": 30.0,
                    "description": reason
                })

        # 3. Network Traffic & Port Scanning Rules (Weight: +40 for Port Scan, +20 for unusual port)
        dest_port = parsed_data.get("destination_port") or parsed_data.get("port")
        if dest_port and int(dest_port) in self.UNUSUAL_PORTS:
            base_score += 15.0
            reason = f"Access attempt on sensitive port {dest_port} from IP {source_ip}"
            threat_reasons.append(reason)
            matched_alerts.append({
                "threat_type": "sensitive_port_access",
                "score": 15.0,
                "description": reason
            })

        # Check Port Scanning Pattern (Accessing multiple distinct ports within 1 min)
        distinct_ports = self._count_distinct_ports_recent(source_ip, one_minute_ago)
        if dest_port and dest_port not in distinct_ports:
            distinct_ports.add(int(dest_port))
        
        if len(distinct_ports) >= 4:
            base_score += 40.0
            reason = f"Port scanning pattern detected: {len(distinct_ports)} distinct ports targeted by {source_ip}"
            threat_reasons.append(reason)
            matched_alerts.append({
                "threat_type": "port_scanning",
                "score": 40.0,
                "description": reason
            })

        # 4. Firewall Rule: Repeated firewall blocks from same IP in 1 min (Weight: +20)
        if event_type == "firewall_block":
            block_count = self._count_recent_events(source_ip, "firewall_block", one_minute_ago) + 1
            if block_count >= 3:
                base_score += 20.0
                reason = f"Repeated firewall blocks ({block_count} in 1 min) for IP {source_ip}"
                threat_reasons.append(reason)
                matched_alerts.append({
                    "threat_type": "repeated_firewall_block",
                    "score": 20.0,
                    "description": reason
                })

        # 5. Statistical Anomaly Detection (3 Std Dev check) (Weight: +25)
        is_anomaly, anomaly_desc = self._check_traffic_anomaly(source_ip, now)
        if is_anomaly:
            base_score += 25.0
            threat_reasons.append(anomaly_desc)
            matched_alerts.append({
                "threat_type": "traffic_anomaly",
                "score": 25.0,
                "description": anomaly_desc
            })

        # Cap Threat Score to maximum 100
        final_score = min(100.0, base_score)
        severity = self.calculate_severity(final_score)

        # Update severity in matched alerts
        for alert in matched_alerts:
            alert["severity"] = severity
            alert["threat_score"] = final_score

        return final_score, severity, matched_alerts

    @staticmethod
    def calculate_severity(score: float) -> str:
        """Categorize threat score into severity levels."""
        if score <= 30.0:
            return "Low"
        elif score <= 60.0:
            return "Medium"
        elif score <= 80.0:
            return "High"
        else:
            return "Critical"

    def _check_blacklisted_ip(self, ip_address: str) -> bool:
        """Check if source_ip is present in ip_blacklist table using SQLAlchemy Core."""
        stmt = select(ip_blacklist.c.id).where(ip_blacklist.c.ip_address == ip_address)
        result = self.conn.execute(stmt).fetchone()
        return result is not None

    def _count_recent_events(self, source_ip: str, event_type: str, since: datetime) -> int:
        """Count events matching source_ip and event_type since timestamp using SQLAlchemy Core."""
        stmt = select(func.count(logs.c.id)).where(
            and_(
                logs.c.source_ip == source_ip,
                logs.c.event_type == event_type,
                logs.c.timestamp >= since
            )
        )
        return self.conn.execute(stmt).scalar() or 0

    def _count_distinct_ports_recent(self, source_ip: str, since: datetime) -> set:
        """Get set of distinct destination ports targeted by source_ip recently."""
        stmt = select(logs.c.parsed_data).where(
            and_(
                logs.c.source_ip == source_ip,
                logs.c.timestamp >= since
            )
        )
        rows = self.conn.execute(stmt).fetchall()
        ports = set()
        for r in rows:
            pdata = r.parsed_data or {}
            if isinstance(pdata, dict):
                pt = pdata.get("destination_port") or pdata.get("port")
                if pt:
                    try:
                        ports.add(int(pt))
                    except ValueError:
                        pass
        return ports

    def _check_traffic_anomaly(self, source_ip: str, now: datetime) -> Tuple[bool, Optional[str]]:
        """
        Statistical Anomaly Detection Engine:
        Fetches historical log count intervals using Pandas.
        Calculates moving average and standard deviation.
        Flags if current activity > 3 standard deviations from rolling mean.
        """
        five_minutes_ago = now - timedelta(minutes=5)
        stmt = select(logs.c.timestamp).where(
            and_(
                logs.c.source_ip == source_ip,
                logs.c.timestamp >= five_minutes_ago
            )
        )
        rows = self.conn.execute(stmt).fetchall()
        if len(rows) < 10:
            return False, None  # Insufficient baseline data

        timestamps = [r.timestamp for r in rows]
        df = pd.DataFrame({"ts": timestamps})
        df["ts"] = pd.to_datetime(df["ts"])
        df.set_index("ts", inplace=True)
        
        # Resample into 10-second sliding windows
        window_counts = df.resample("10s").size()
        
        if len(window_counts) < 3:
            return False, None

        mean_freq = window_counts.mean()
        std_freq = window_counts.std()

        current_window_count = window_counts.iloc[-1]

        # Flag if activity > 3 std dev above mean (with min threshold of std)
        if std_freq > 0 and (current_window_count - mean_freq) > (3 * std_freq):
            desc = (
                f"Statistical Anomaly: IP {source_ip} traffic spikes to {current_window_count} requests/10s "
                f"(>3 std dev from mean {mean_freq:.2f}, std {std_freq:.2f})"
            )
            return True, desc

        return False, None
