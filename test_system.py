import sys
import time
import requests
import json
import websocket

BASE_URL = "http://127.0.0.1:8000"

def test_health_and_recent_logs():
    print("\n--- 1. Testing GET /api/logs/recent ---")
    res = requests.get(f"{BASE_URL}/api/logs/recent")
    assert res.status_code == 200, f"Failed: {res.status_code}"
    print(f"Success! Fetched {len(res.json())} recent logs.")

def test_ingest_and_rules():
    print("\n--- 2. Testing Ingestion & Rule-Based Threat Detection ---")
    
    # Test 2.1 Failed Login Brute Force Rule (5+ failed logins in 1 min)
    ip_attacker = "192.168.1.188"
    print(f"Sending 5 failed logins for IP {ip_attacker}...")
    threats_received = []
    for i in range(5):
        raw_log = f"Aug 29 11:35:00 server sshd[10{i}]: Failed password for root from {ip_attacker} port {40000+i} ssh2"
        res = requests.post(f"{BASE_URL}/api/ingest/log", json={"raw_message": raw_log, "source_ip": ip_attacker, "event_type": "failed_login"})
        assert res.status_code == 200, f"Error: {res.text}"
        data = res.json()
        if data.get("threats"):
            threats_received.extend(data["threats"])

    print(f"Threats generated from brute force test: {len(threats_received)}")
    assert len(threats_received) > 0, "Brute force rule failed to trigger threat alert!"
    bf_threat = threats_received[0]
    print(f"Brute force threat triggered: {bf_threat['threat_type']} (Score: {bf_threat['threat_score']}, Severity: {bf_threat['severity']})")

    # Test 2.2 PFSense Ingestion Endpoint
    print("\nSending PFSense log entry to POST /api/ingest/pfsense...")
    pfsense_raw = "filterlog: 4,1,1,,1000000103,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.0.0.55,10.0.0.1,54321,22,0,S,1024,0,,"
    res = requests.post(f"{BASE_URL}/api/ingest/pfsense", data=pfsense_raw, headers={"Content-Type": "text/plain"})
    assert res.status_code == 200, f"PFSense error: {res.text}"
    print("PFSense ingestion success:", res.json()["parsed_log"]["event_type"])

def test_blacklist_and_intel():
    print("\n--- 3. Testing IP Blacklist & Intelligence Endpoints ---")
    ip_bad = "198.51.100.44"
    res = requests.post(f"{BASE_URL}/api/ip/blacklist", json={"ip_address": ip_bad, "reason": "Test Malicious IP"})
    assert res.status_code == 200
    print("Blacklist POST success.")

    res_bl = requests.get(f"{BASE_URL}/api/ip/blacklisted")
    assert any(item["ip_address"] == ip_bad for item in res_bl.json()), "IP not found in blacklist!"
    print("Blacklisted list endpoint confirmed IP is present.")

    # Ingest log from blacklisted IP -> Should trigger Blacklisted IP Threat (+50 score)
    res_log = requests.post(f"{BASE_URL}/api/ingest/log", json={"raw_message": f"Connection from {ip_bad}", "source_ip": ip_bad, "event_type": "network_connection"})
    threats = res_log.json()["threats"]
    assert len(threats) > 0 and any(t["threat_type"] == "blacklisted_ip" for t in threats), "Blacklisted IP threat rule failed!"
    print(f"Blacklisted IP threat triggered! Score: {threats[0]['threat_score']}, Severity: {threats[0]['severity']}")

def test_threat_resolution_and_stats():
    print("\n--- 4. Testing Threat Resolution & Stats ---")
    res_threats = requests.get(f"{BASE_URL}/api/threats")
    assert res_threats.status_code == 200
    threat_list = res_threats.json()
    print(f"Total threats fetched via GET /api/threats: {len(threat_list)}")

    if threat_list:
        first_id = threat_list[0]["id"]
        res_res = requests.post(f"{BASE_URL}/api/threats/{first_id}/resolve")
        assert res_res.status_code == 200
        print(f"Successfully resolved threat ID #{first_id}")

    res_stats = requests.get(f"{BASE_URL}/api/threats/stats")
    assert res_stats.status_code == 200
    stats = res_stats.json()
    print("Threat Stats:", stats)

def test_analytics():
    print("\n--- 5. Testing Analytics Endpoints ---")
    res_timeline = requests.get(f"{BASE_URL}/api/analytics/timeline?interval=hour&hours=24")
    assert res_timeline.status_code == 200
    print("Timeline count buckets:", len(res_timeline.json()["log_timeline"]))

    res_top = requests.get(f"{BASE_URL}/api/analytics/top-sources")
    assert res_top.status_code == 200
    print("Top Threat Source IPs:", res_top.json())

if __name__ == "__main__":
    print("Starting System Integration Tests against FastAPI Backend...")
    try:
        test_health_and_recent_logs()
        test_ingest_and_rules()
        test_blacklist_and_intel()
        test_threat_resolution_and_stats()
        test_analytics()
        print("\n✅ ALL SYSTEM INTEGRATION TESTS PASSED SUCCESSFULLY!")
    except Exception as e:
        print(f"\n❌ Test Failed: {e}")
        sys.exit(1)
