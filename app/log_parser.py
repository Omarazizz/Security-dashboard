import re
import json
from datetime import datetime, timezone

class LogParser:
    """Service to parse various log formats into a standardized dictionary structure."""

    @staticmethod
    def parse_log(raw_log: str | dict) -> dict:
        """Main parsing router that detects log format and extracts structured data."""
        if isinstance(raw_log, dict):
            return LogParser._normalize_dict(raw_log)

        raw_str = raw_log.strip()

        # Try parsing JSON format first
        if raw_str.startswith("{") and raw_str.endswith("}"):
            try:
                data = json.loads(raw_str)
                return LogParser._normalize_dict(data)
            except Exception:
                pass

        # Try PF Sense log format
        if "filterlog" in raw_str or re.search(r'\b\w+\,\w+\,match,', raw_str):
            return LogParser.parse_pfsense(raw_str)

        # Try System Auth log format (e.g. sshd failed logins)
        if "sshd" in raw_str or "Failed password" in raw_str or "Invalid user" in raw_str or "Accepted password" in raw_str:
            return LogParser.parse_sys_auth(raw_str)

        # Try Network Traffic log format (e.g. SRC=... DST=...)
        if "SRC=" in raw_str and "DST=" in raw_str:
            return LogParser.parse_network_traffic(raw_str)

        # Default fallback custom format parser
        return LogParser.parse_custom(raw_str)

    @staticmethod
    def parse_pfsense(raw_log: str) -> dict:
        """Parse PFSense firewall log entries."""
        timestamp = datetime.now(timezone.utc)
        source_ip = "0.0.0.0"
        destination_ip = "0.0.0.0"
        event_type = "firewall_rule"
        severity = "INFO"
        parsed_data = {}

        parts = [p.strip() for p in raw_log.split(",")]
        
        # PFSense filterlog csv format parsing
        action = "pass"
        if len(parts) >= 6:
            for p in parts:
                if p in ["block", "pass", "reject"]:
                    action = p
                    break
        
        if action == "block":
            event_type = "firewall_block"
            severity = "WARNING"
        elif action == "pass":
            event_type = "firewall_pass"
            severity = "INFO"

        # Search for IP addresses in raw_log
        ip_matches = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', raw_log)
        if len(ip_matches) >= 1:
            source_ip = ip_matches[0]
        if len(ip_matches) >= 2:
            destination_ip = ip_matches[1]

        # Extract port numbers if present
        ports = re.findall(r'\b\d{1,5}\b', raw_log)
        src_port = None
        dst_port = None
        if len(ports) >= 2:
            # Check last numeric parts which are usually ports in pfsense log
            dst_port = int(parts[-3]) if len(parts) > 3 and parts[-3].isdigit() else None
            src_port = int(parts[-4]) if len(parts) > 4 and parts[-4].isdigit() else None

        parsed_data = {
            "pfsense_action": action,
            "rule_id": parts[0] if parts else None,
            "interface": parts[5] if len(parts) > 5 else "unknown",
            "source_port": src_port,
            "destination_port": dst_port,
            "raw_parts": parts[:10]
        }

        return {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "event_type": event_type,
            "severity": severity,
            "raw_message": raw_log,
            "parsed_data": parsed_data
        }

    @staticmethod
    def parse_sys_auth(raw_log: str) -> dict:
        """Parse Linux system auth/sshd log entries."""
        timestamp = datetime.now(timezone.utc)
        source_ip = "0.0.0.0"
        destination_ip = "127.0.0.1"
        event_type = "system_auth"
        severity = "INFO"
        parsed_data = {}

        if "Failed password" in raw_log or "Invalid user" in raw_log:
            event_type = "failed_login"
            severity = "HIGH"
        elif "Accepted password" in raw_log or "Accepted publickey" in raw_log:
            event_type = "successful_login"
            severity = "INFO"

        # Extract IP
        ip_match = re.search(r'from\s+((?:[0-9]{1,3}\.){3}[0-9]{1,3})', raw_log)
        if ip_match:
            source_ip = ip_match.group(1)
        else:
            ip_matches = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', raw_log)
            if ip_matches:
                source_ip = ip_matches[0]

        # Extract User
        user_match = re.search(r'for\s+(?:invalid user\s+)?(\w+)', raw_log)
        username = user_match.group(1) if user_match else "unknown"

        # Extract Port
        port_match = re.search(r'port\s+(\d+)', raw_log)
        port = int(port_match.group(1)) if port_match else None

        parsed_data = {
            "username": username,
            "port": port,
            "service": "sshd"
        }

        return {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "event_type": event_type,
            "severity": severity,
            "raw_message": raw_log,
            "parsed_data": parsed_data
        }

    @staticmethod
    def parse_network_traffic(raw_log: str) -> dict:
        """Parse standard key-value network traffic log entries."""
        timestamp = datetime.now(timezone.utc)
        parsed_kv = {}
        for item in raw_log.split():
            if "=" in item:
                k, v = item.split("=", 1)
                parsed_kv[k.upper()] = v

        source_ip = parsed_kv.get("SRC", "0.0.0.0")
        destination_ip = parsed_kv.get("DST", "0.0.0.0")
        protocol = parsed_kv.get("PROTO", "TCP")
        spt = int(parsed_kv["SPT"]) if "SPT" in parsed_kv and parsed_kv["SPT"].isdigit() else None
        dpt = int(parsed_kv["DPT"]) if "DPT" in parsed_kv and parsed_kv["DPT"].isdigit() else None
        action = parsed_kv.get("ACTION", "CONNECT")

        event_type = f"network_{action.lower()}"
        severity = "INFO"
        if action.upper() in ["DROP", "DENY", "REJECT"]:
            severity = "WARNING"

        return {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "event_type": event_type,
            "severity": severity,
            "raw_message": raw_log,
            "parsed_data": {
                "protocol": protocol,
                "source_port": spt,
                "destination_port": dpt,
                "kv": parsed_kv
            }
        }

    @staticmethod
    def parse_custom(raw_log: str) -> dict:
        """Parse generic/unstructured log line."""
        timestamp = datetime.now(timezone.utc)
        ip_matches = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', raw_log)
        source_ip = ip_matches[0] if len(ip_matches) >= 1 else "0.0.0.0"
        destination_ip = ip_matches[1] if len(ip_matches) >= 2 else "0.0.0.0"

        severity = "INFO"
        if "error" in raw_log.lower() or "fail" in raw_log.lower():
            severity = "WARNING"
        if "critical" in raw_log.lower() or "denied" in raw_log.lower():
            severity = "HIGH"

        return {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "event_type": "custom_event",
            "severity": severity,
            "raw_message": raw_log,
            "parsed_data": {"ip_matches": ip_matches}
        }

    @staticmethod
    def _normalize_dict(data: dict) -> dict:
        """Ensure standard dict keys exist and timestamp is parsed datetime."""
        ts = data.get("timestamp")
        if isinstance(ts, str):
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except Exception:
                ts = datetime.now(timezone.utc)
        elif not isinstance(ts, datetime):
            ts = datetime.now(timezone.utc)

        return {
            "timestamp": ts,
            "source_ip": str(data.get("source_ip", "0.0.0.0")),
            "destination_ip": str(data.get("destination_ip", "0.0.0.0")),
            "event_type": str(data.get("event_type", "unknown")),
            "severity": str(data.get("severity", "INFO")),
            "raw_message": str(data.get("raw_message", json.dumps(data))),
            "parsed_data": data.get("parsed_data", data)
        }
