"""Configuration defaults for the passive NIDS."""

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionConfig:
    scan_window_seconds: float = 10.0
    scan_unique_ports: int = 12
    syn_window_seconds: float = 10.0
    syn_flood_threshold: int = 100
    icmp_window_seconds: float = 10.0
    icmp_flood_threshold: int = 100
    payload_inspection_bytes: int = 2048
    alert_cooldown_seconds: float = 30.0
    queue_size: int = 10000
    ignored_ips: frozenset = frozenset()


SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
