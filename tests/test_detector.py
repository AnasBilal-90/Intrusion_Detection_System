import json
import queue
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scapy.all import ARP, Ether, ICMP, IP, Raw, TCP

from config import DetectionConfig
from dashboard import create_app
from detector import Detector
from logger import AlertLogger
from sniffer import PacketSniffer


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.alert_path = Path(self.directory.name) / "alerts.json"
        self.users_path = Path(self.directory.name) / "users.sqlite3"
        self.logger = AlertLogger(self.alert_path)
        self.app = create_app(self.alert_path, users_path=self.users_path)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.config = DetectionConfig(
            scan_unique_ports=3, scan_window_seconds=5,
            syn_flood_threshold=3, syn_window_seconds=5,
            icmp_flood_threshold=3, icmp_window_seconds=5,
            alert_cooldown_seconds=0, payload_inspection_bytes=48,
        )
        self.detector = Detector(self.logger, self.config)

    def tearDown(self):
        self.directory.cleanup()

    def alerts(self):
        if not self.alert_path.exists():
            return []
        return json.loads(self.alert_path.read_text(encoding="utf-8"))

    @staticmethod
    def csrf(client, path):
        response = client.get(path)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if not match:
            raise AssertionError("CSRF token was not rendered")
        return match.group(1).decode("ascii")

    def signup(self, client=None, username="analyst", password="correct-horse-battery"):
        client = client or self.client
        token = self.csrf(client, "/signup")
        return client.post("/signup", data={
            "csrf_token": token,
            "username": username,
            "password": password,
        })

    def test_dashboard_requires_login_and_api_returns_unauthorized(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["error"], "Authentication required.")
        login_page = self.client.get("/login")
        self.assertEqual(login_page.status_code, 200)
        self.assertIn("HttpOnly", login_page.headers["Set-Cookie"])
        self.assertIn("SameSite=Lax", login_page.headers["Set-Cookie"])
        self.assertEqual(login_page.headers["X-Frame-Options"], "DENY")
        self.assertEqual(login_page.headers["Cache-Control"], "no-store")

    def test_signup_stores_only_password_hash_and_logs_in(self):
        response = self.signup()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/")
        with closing(sqlite3.connect(str(self.users_path))) as connection:
            username, stored_hash = connection.execute(
                "SELECT username, password_hash FROM users"
            ).fetchone()
        self.assertEqual(username, "analyst")
        self.assertNotEqual(stored_hash, "correct-horse-battery")
        self.assertTrue(stored_hash.startswith("600000$"))
        self.assertEqual(self.client.get("/api/alerts").status_code, 200)
        self.assertIn(b"Signed in as analyst", self.client.get("/").data)

    def test_signup_rejects_bad_input_duplicate_username_and_missing_csrf(self):
        response = self.client.post("/signup", data={
            "username": "bad username",
            "password": "short",
            "csrf_token": self.csrf(self.client, "/signup"),
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Use 3", response.data)
        response = self.client.post("/signup", data={
            "username": "validname",
            "password": "valid-password-long",
            "csrf_token": "非ascii",
        })
        self.assertEqual(response.status_code, 400)

        response = self.client.post("/signup", data={
            "username": "validname",
            "password": "short",
            "csrf_token": self.csrf(self.client, "/signup"),
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"between 12 and 128 characters", response.data)

        response = self.signup(username="validname")
        self.assertEqual(response.status_code, 302)
        duplicate_client = self.app.test_client()
        response = self.signup(duplicate_client, username="VALIDNAME")
        self.assertEqual(response.status_code, 409)
        self.assertIn(b"username is unavailable", response.data)
        self.assertEqual(duplicate_client.post("/logout").status_code, 400)

    def test_login_errors_are_generic_and_logout_clears_session(self):
        self.signup()
        client = self.app.test_client()
        invalid_token = self.csrf(client, "/login")
        unknown = client.post("/login", data={
            "csrf_token": invalid_token,
            "username": "unknown",
            "password": "incorrect-password",
        })
        self.assertEqual(unknown.status_code, 401)
        wrong_password = client.post("/login", data={
            "csrf_token": self.csrf(client, "/login"),
            "username": "analyst",
            "password": "incorrect-password",
        })
        self.assertEqual(wrong_password.status_code, 401)
        self.assertIn(b"The username or password was not recognized", wrong_password.data)
        login_token = self.csrf(client, "/login")
        login = client.post("/login", data={
            "csrf_token": login_token,
            "username": "ANALYST",
            "password": "correct-horse-battery",
        })
        self.assertEqual(login.status_code, 302)
        dashboard_token = re.search(
            rb'name="csrf_token" value="([^"]+)"', client.get("/").data
        ).group(1).decode("ascii")
        self.assertNotEqual(login_token, dashboard_token)
        response = client.post("/logout", data={"csrf_token": dashboard_token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(client.get("/api/alerts").status_code, 401)

    def test_detects_syn_fin_and_xmas_port_probes(self):
        for port in (20, 21, 22):
            self.detector.process(Ether(src="00:11:22:33:44:55") /
                                  IP(src="192.0.2.1", dst="192.0.2.2") /
                                  TCP(dport=port, flags="S"))
        for port in (30, 31, 32):
            self.detector.process(IP(src="192.0.2.3", dst="192.0.2.2") /
                                  TCP(dport=port, flags="F"))
        for port in (40, 41, 42):
            self.detector.process(IP(src="192.0.2.4", dst="192.0.2.2") /
                                  TCP(dport=port, flags="FPU"))
        kinds = {alert["attack_type"] for alert in self.alerts()}
        self.assertIn("TCP SYN scan", kinds)
        self.assertIn("TCP FIN scan", kinds)
        self.assertIn("TCP Xmas scan", kinds)

    def test_detects_arp_mapping_change(self):
        self.detector.process(Ether() / ARP(psrc="192.0.2.5", hwsrc="00:00:00:00:00:01"))
        self.detector.process(Ether() / ARP(psrc="192.0.2.5", hwsrc="00:00:00:00:00:02"))
        self.assertEqual(self.alerts()[0]["attack_type"], "ARP spoofing / mapping change")
        self.assertEqual(self.alerts()[0]["source_mac"], "00:00:00:00:00:02")

    def test_detects_unanswered_syn_and_clears_completed_flow(self):
        for source_port in (40000, 40001, 40002):
            self.detector.process(IP(src="192.0.2.10", dst="192.0.2.20") /
                                  TCP(sport=source_port, dport=80, flags="S"))
        self.assertIn("Possible SYN flood", {a["attack_type"] for a in self.alerts()})
        self.detector.process(IP(src="192.0.2.20", dst="192.0.2.10") /
                              TCP(sport=80, dport=40002, flags="SA"))
        self.assertNotIn(("192.0.2.10", 40002),
                         self.detector._syns[("192.0.2.20", 80)])

    def test_detects_icmp_and_never_persists_payload(self):
        for _ in range(3):
            self.detector.process(IP(src="192.0.2.30", dst="192.0.2.40") /
                                  ICMP(type=8))
        secret_like = b"USER private-example PASS private-example"
        self.detector.process(IP(src="192.0.2.31", dst="192.0.2.40") /
                              TCP(dport=21) / Raw(secret_like))
        alerts = self.alerts()
        kinds = {alert["attack_type"] for alert in alerts}
        self.assertIn("Excessive ICMP Echo Requests", kinds)
        self.assertIn("Suspicious cleartext or injection-like payload", kinds)
        serialized = self.alert_path.read_text(encoding="utf-8")
        self.assertNotIn(secret_like.decode(), serialized)
        self.assertNotIn("private-example", serialized)

    def test_payload_matching_does_not_read_past_configured_prefix(self):
        body = b"x" * self.config.payload_inspection_bytes + b" USER beyond-bound"
        self.detector.process(IP(src="192.0.2.32", dst="192.0.2.40") /
                              TCP(dport=21) / Raw(body))
        self.assertEqual(self.alerts(), [])

    def test_offline_sniffer_reads_pcap_into_queue(self):
        path = Path(__file__).parent / "fixtures" / "benign-syn-probes.pcap"
        packets = queue.Queue()
        sniffer = PacketSniffer(packets, pcap_path=str(path))
        sniffer.capture()
        captured = 0
        while True:
            item = packets.get_nowait()
            if sniffer.is_stop(item):
                break
            self.assertTrue(item.haslayer(IP))
            self.detector.process(item)
            captured += 1
        self.assertEqual(captured, 3)
        self.assertIsNone(sniffer.error)
        self.assertIn("TCP SYN scan", {a["attack_type"] for a in self.alerts()})

    def test_dashboard_is_read_only_and_exposes_alert_summary(self):
        self.logger.log(self.logger.create_alert(
            "LOW", "Synthetic test", source_ip="192.0.2.1",
            destination_ip="192.0.2.2", description="benign fixture",
        ))
        before = self.alert_path.read_bytes()
        self.signup()
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Network activity", page.data)
        self.assertIn(b"Event stream", page.data)
        self.assertIn(b"prefers-reduced-motion", page.data)
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["summary"]["priority"], 0)
        self.assertEqual(data["summary"]["sources"], 1)
        self.assertEqual(data["summary"]["types"], 1)
        self.assertEqual(data["by_type"]["Synthetic test"], 1)
        self.assertEqual(self.alert_path.read_bytes(), before)

    def test_dashboard_reports_invalid_alert_file(self):
        self.alert_path.write_text("{invalid", encoding="utf-8")
        self.signup()
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.get_json()["error"], "Alert data is unavailable or invalid.")

    def test_dashboard_handles_missing_alert_file_as_empty_state(self):
        self.signup()
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["alerts"], [])
        self.assertEqual(data["summary"], {"priority": 0, "sources": 0, "types": 0})

    def test_dashboard_reads_utf8_bom_alert_file(self):
        fixture = [{
            "timestamp": "2026-01-02T03:04:05+00:00",
            "severity": "HIGH",
            "attack_type": "Synthetic fixture",
            "source_ip": "192.0.2.10",
            "source_mac": None,
            "destination_ip": "198.51.100.20",
            "destination_port": 443,
            "description": "Sanitized regression fixture",
        }]
        self.alert_path.write_bytes(
            b"\xef\xbb\xbf" + json.dumps(fixture).encode("utf-8")
        )
        self.signup()
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["summary"]["priority"], 1)
        self.assertEqual(data["by_type"]["Synthetic fixture"], 1)

    def test_logger_appends_to_utf8_bom_alert_file(self):
        existing = [{
            "timestamp": "2026-01-02T03:04:05+00:00",
            "severity": "LOW",
            "attack_type": "Sanitized existing event",
        }]
        self.alert_path.write_bytes(
            b"\xef\xbb\xbf" + json.dumps(existing).encode("utf-8")
        )
        self.logger.log(self.logger.create_alert(
            "MEDIUM", "Sanitized appended event", description="synthetic",
        ))
        raw = self.alert_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        alerts = json.loads(raw.decode("utf-8"))
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[-1]["attack_type"], "Sanitized appended event")


if __name__ == "__main__":
    unittest.main()
