"""Stateful, passive packet analysis for common network indicators."""

import re
from collections import defaultdict, deque
from datetime import datetime, timezone

from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.l2 import ARP, Ether


_SENSITIVE_PATTERNS = (
    re.compile(rb"\b(?:USER|PASS)\s+[^\s\r\n]{1,128}", re.IGNORECASE),
    re.compile(rb"\bauthorization\s*:\s*basic\b", re.IGNORECASE),
    re.compile(rb"\b(?:union\s+select|or\s+['\"]?1['\"]?\s*=\s*['\"]?1|"
               rb"drop\s+table|;--)", re.IGNORECASE),
)


def _packet_timestamp(packet):
    value = getattr(packet, "time", None)
    if value is not None:
        try:
            return float(value)
        except (TypeError, ValueError):
            pass
    return datetime.now(timezone.utc).timestamp()


class Detector:
    def __init__(self, alert_logger, config):
        self.logger = alert_logger
        self.config = config
        self.arp_table = {}
        self._scans = defaultdict(deque)
        self._syns = defaultdict(dict)
        self._icmp = defaultdict(deque)
        self._last_alert = {}
        self._packet_count = 0

    def process(self, packet):
        """Analyze a packet without retaining its payload or full packet."""
        timestamp = _packet_timestamp(packet)
        self._packet_count += 1
        if self._packet_count % 256 == 0:
            self._prune_state(timestamp)
        self._check_arp(packet, timestamp)
        if packet.haslayer(IP):
            ip = packet[IP]
            src, dst = ip.src, ip.dst
            if src in self.config.ignored_ips:
                return
            if packet.haslayer(TCP):
                self._check_tcp(packet, src, dst, timestamp)
            if packet.haslayer(ICMP):
                self._check_icmp(packet, src, dst, timestamp)

    def _inspectable_payload(self, tcp):
        payload = tcp.payload
        limit = self.config.payload_inspection_bytes
        for attribute in ("load", "original"):
            raw = getattr(payload, attribute, None)
            if isinstance(raw, (bytes, bytearray, memoryview)):
                return bytes(raw[:limit])
        # Avoid serializing complex/large Scapy layers; this keeps inspection
        # bounded to payload bytes directly exposed by the captured layer.
        return b""

    def _alert(self, now, cooldown_key, **fields):
        previous = self._last_alert.get(cooldown_key)
        if previous is not None and now - previous < self.config.alert_cooldown_seconds:
            return
        self._last_alert[cooldown_key] = now
        self.logger.log(self.logger.create_alert(**fields))

    def _check_arp(self, packet, now):
        if not packet.haslayer(ARP):
            return
        arp = packet[ARP]
        ip, mac = arp.psrc, arp.hwsrc.lower()
        if not ip or ip == "0.0.0.0" or not mac or ip in self.config.ignored_ips:
            return
        old_mac = self.arp_table.get(ip)
        if old_mac and old_mac != mac:
            self._alert(
                now, ("arp", ip, mac), severity="HIGH",
                attack_type="ARP spoofing / mapping change",
                source_ip=ip, source_mac=mac,
                destination_ip=None, destination_port=None,
                description="ARP sender mapping changed from {} to {}.".format(
                    old_mac, mac),
            )
        self.arp_table[ip] = mac

    def _check_tcp(self, packet, src, dst, now):
        tcp = packet[TCP]
        sport, dport, flags = int(tcp.sport), int(tcp.dport), int(tcp.flags)
        syn, ack, fin, psh, urg = (bool(flags & bit) for bit in (0x02, 0x10, 0x01, 0x08, 0x20))

        # Clear completed flows from pending SYN counts, in either handshake direction.
        if ack:
            self._syns[(src, sport)].pop((dst, dport), None)
            self._syns[(dst, dport)].pop((src, sport), None)

        if syn and not ack:
            key = (dst, dport)
            pending = self._syns[key]
            self._prune_dict(pending, now, self.config.syn_window_seconds)
            pending[(src, sport)] = now
            if len(pending) >= self.config.syn_flood_threshold:
                self._alert(
                    now, ("syn-flood", dst, dport), severity="CRITICAL",
                    attack_type="Possible SYN flood", source_ip=src,
                    source_mac=self._source_mac(packet), destination_ip=dst,
                    destination_port=dport,
                    description="{} distinct SYN flows to this host/port remain incomplete within the configured window.".format(len(pending)),
                )

        scan_kind = None
        if syn and not ack:
            scan_kind = "TCP SYN scan"
        elif fin and psh and urg and not syn:
            scan_kind = "TCP Xmas scan"
        elif fin and not syn and not ack:
            scan_kind = "TCP FIN scan"
        if scan_kind:
            self._record_scan(src, dst, dport, scan_kind, now, packet)

        payload = self._inspectable_payload(tcp)
        if payload and any(pattern.search(payload) for pattern in _SENSITIVE_PATTERNS):
            self._alert(
                now, ("payload", src, dst, dport), severity="HIGH",
                attack_type="Suspicious cleartext or injection-like payload",
                source_ip=src, source_mac=self._source_mac(packet),
                destination_ip=dst, destination_port=dport,
                description="A bounded TCP payload prefix matched a sensitive-data or injection indicator; packet contents were not retained.",
            )

    def _record_scan(self, src, dst, dport, scan_kind, now, packet):
        key = (src, scan_kind)
        events = self._scans[key]
        cutoff = now - self.config.scan_window_seconds
        while events and events[0][0] < cutoff:
            events.popleft()
        events.append((now, dport, dst))
        unique_ports = {port for _, port, _ in events}
        if len(unique_ports) >= self.config.scan_unique_ports:
            self._alert(
                now, ("scan", src, scan_kind), severity="HIGH",
                attack_type=scan_kind, source_ip=src,
                source_mac=self._source_mac(packet), destination_ip=dst,
                destination_port=dport,
                description="Observed probes to {} distinct destination ports within the configured window.".format(len(unique_ports)),
            )

    def _check_icmp(self, packet, src, dst, now):
        icmp = packet[ICMP]
        if int(icmp.type) != 8 or int(icmp.code) != 0:
            return
        events = self._icmp[src]
        cutoff = now - self.config.icmp_window_seconds
        while events and events[0] < cutoff:
            events.popleft()
        events.append(now)
        if len(events) >= self.config.icmp_flood_threshold:
            self._alert(
                now, ("icmp-flood", src), severity="HIGH",
                attack_type="Excessive ICMP Echo Requests", source_ip=src,
                source_mac=self._source_mac(packet), destination_ip=dst,
                destination_port=None,
                description="Observed {} ICMP Echo Requests from this source within the configured window.".format(len(events)),
            )

    @staticmethod
    def _prune_dict(events, now, window):
        cutoff = now - window
        for flow, timestamp in list(events.items()):
            if timestamp < cutoff:
                del events[flow]

    def _prune_state(self, now):
        scan_cutoff = now - self.config.scan_window_seconds
        for key, events in list(self._scans.items()):
            while events and events[0][0] < scan_cutoff:
                events.popleft()
            if not events:
                del self._scans[key]

        for key, events in list(self._syns.items()):
            self._prune_dict(events, now, self.config.syn_window_seconds)
            if not events:
                del self._syns[key]

        icmp_cutoff = now - self.config.icmp_window_seconds
        for source, events in list(self._icmp.items()):
            while events and events[0] < icmp_cutoff:
                events.popleft()
            if not events:
                del self._icmp[source]

        alert_cutoff = now - self.config.alert_cooldown_seconds
        for key, timestamp in list(self._last_alert.items()):
            if timestamp < alert_cutoff:
                del self._last_alert[key]

    @staticmethod
    def _source_mac(packet):
        if packet.haslayer(Ether):
            return packet[Ether].src
        return None
