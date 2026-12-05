import json
import queue
import tempfile
import unittest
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
        self.logger = AlertLogger(self.alert_path)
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
        client = create_app(self.alert_path).test_client()
        page = client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Network activity", page.data)
        self.assertIn(b"Event stream", page.data)
        self.assertIn(b"prefers-reduced-motion", page.data)
        response = client.get("/api/alerts")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["summary"]["priority"], 0)
        self.assertEqual(data["summary"]["sources"], 1)
        self.assertEqual(data["summary"]["types"], 1)
        self.assertEqual(data["by_type"]["Synthetic test"], 1)
        self.assertEqual(self.alert_path.read_bytes(), before)

    def test_dashboard_reports_invalid_alert_file(self):
        self.alert_path.write_text("{invalid", encoding="utf-8")
        response = create_app(self.alert_path).test_client().get("/api/alerts")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.get_json()["error"], "Alert data is unavailable or invalid.")

    def test_dashboard_handles_missing_alert_file_as_empty_state(self):
        response = create_app(self.alert_path).test_client().get("/api/alerts")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["alerts"], [])
        self.assertEqual(data["summary"], {"priority": 0, "sources": 0, "types": 0})


if __name__ == "__main__":
    unittest.main()
