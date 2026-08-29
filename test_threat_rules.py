import requests

BASE_URL = "http://127.0.0.1:8000"

print("--- Testing Port Scan Threat Rule ---")
attacker_ip = "10.99.88.77"
for port in [21, 22, 23, 80, 443]:
    raw_log = f"SRC={attacker_ip} DST=10.0.0.1 PROTO=TCP SPT=45000 DPT={port} ACTION=CONNECT"
    res = requests.post(f"{BASE_URL}/api/ingest/log", json={"raw_message": raw_log, "source_ip": attacker_ip, "event_type": "network_connection", "parsed_data": {"destination_port": port}})
    threats = res.json()["threats"]
    if threats:
        print(f"Port {port} -> Triggered {len(threats)} threats: {[t['threat_type'] for t in threats]} (Score: {threats[-1]['threat_score']}, Severity: {threats[-1]['severity']})")

print("\n--- Testing Combined High/Critical Threat ---")
# Blacklist 10.99.88.77
requests.post(f"{BASE_URL}/api/ip/blacklist", json={"ip_address": attacker_ip, "reason": "Port Scan Attacker"})

# Ingest failed login from blacklisted port scanner
res_combo = requests.post(f"{BASE_URL}/api/ingest/log", json={"raw_message": f"Failed password for root from {attacker_ip} port 22", "source_ip": attacker_ip, "event_type": "failed_login", "parsed_data": {"port": 22}})
combo_threats = res_combo.json()["threats"]
print("Combined Threats:", [(t["threat_type"], t["threat_score"], t["severity"]) for t in combo_threats])

