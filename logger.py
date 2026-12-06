"""Console and durable alert logging. Packet contents are never logged."""

import csv
import json
import os
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from config import SEVERITIES


class AlertLogger:
    def __init__(self, json_path="alerts.json", csv_path=None, max_alerts=5000):
        self.json_path = Path(json_path)
        self.csv_path = Path(csv_path) if csv_path else None
        self.max_alerts = max_alerts
        self._lock = threading.Lock()

    @staticmethod
    def create_alert(severity, attack_type, source_ip=None, source_mac=None,
                     destination_ip=None, destination_port=None, description=""):
        severity = severity.upper()
        if severity not in SEVERITIES:
            raise ValueError("severity must be LOW, MEDIUM, HIGH, or CRITICAL")
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": severity,
            "attack_type": str(attack_type),
            "source_ip": source_ip,
            "source_mac": source_mac,
            "destination_ip": destination_ip,
            "destination_port": destination_port,
            "description": str(description),
        }

    def log(self, alert):
        with self._lock:
            self._write_json(alert)
            if self.csv_path:
                self._write_csv(alert)
            self._print(alert)

    def _write_json(self, alert):
        self.json_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self.json_path.open("r", encoding="utf-8-sig") as file:
                alerts = json.load(file)
            if not isinstance(alerts, list):
                raise ValueError("alerts file must contain a JSON array")
        except FileNotFoundError:
            alerts = []
        alerts.append(alert)
        alerts = alerts[-self.max_alerts:]
        fd, temporary_path = tempfile.mkstemp(
            prefix=self.json_path.name + ".", suffix=".tmp",
            dir=str(self.json_path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(alerts, file, indent=2)
                file.write("\n")
            os.replace(temporary_path, self.json_path)
        except Exception:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
            raise

    def _write_csv(self, alert):
        self.csv_path.parent.mkdir(parents=True, exist_ok=True)
        exists = self.csv_path.exists()
        with self.csv_path.open("a", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=alert.keys())
            if not exists:
                writer.writeheader()
            writer.writerow(alert)

    @staticmethod
    def _print(alert):
        colors = {"LOW": "\033[36m", "MEDIUM": "\033[33m",
                  "HIGH": "\033[31m", "CRITICAL": "\033[1;31m"}
        text = "[{severity}] {attack_type}: {description}".format(**alert)
        if sys.stdout.isatty():
            text = "{}{}{}".format(colors.get(alert["severity"], ""),
                                   text, "\033[0m")
        print(text, file=sys.stdout)
