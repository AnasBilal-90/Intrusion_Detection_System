"""Command-line entry point for the passive Scapy NIDS."""

import argparse
import queue
import sys
import threading

from config import DetectionConfig
from detector import Detector
from logger import AlertLogger
from sniffer import PacketSniffer


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Passive network intrusion detection")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--interface", help="authorized network interface to monitor")
    source.add_argument("--pcap", help="read an existing capture file (offline)")
    source.add_argument("--list-interfaces", action="store_true",
                        help="show interfaces recognized by Scapy/Npcap and exit")
    parser.add_argument("--alerts", default="alerts.json", help="JSON alert output path")
    parser.add_argument("--csv", help="optional CSV alert output path")
    parser.add_argument("--scan-ports", type=int, default=12)
    parser.add_argument("--scan-window", type=float, default=10.0)
    parser.add_argument("--syn-threshold", type=int, default=100)
    parser.add_argument("--syn-window", type=float, default=10.0)
    parser.add_argument("--icmp-threshold", type=int, default=100)
    parser.add_argument("--icmp-window", type=float, default=10.0)
    parser.add_argument("--payload-bytes", type=int, default=2048)
    parser.add_argument("--queue-size", type=int, default=10000)
    parser.add_argument("--ignore-ip", action="append", default=[],
                        help="ignore packets from this source IP (repeatable)")
    parser.add_argument("--dashboard", action="store_true", help="serve read-only dashboard on loopback")
    parser.add_argument("--dashboard-port", type=int, default=5000)
    args = parser.parse_args(argv)
    if not (args.interface or args.pcap or args.list_interfaces):
        parser.error("choose --interface, --pcap, or --list-interfaces")
    for name in ("scan_ports", "syn_threshold", "icmp_threshold", "payload_bytes", "queue_size"):
        if getattr(args, name) < 1:
            parser.error("--{} must be at least 1".format(name.replace("_", "-")))
    for name in ("scan_window", "syn_window", "icmp_window"):
        if getattr(args, name) <= 0:
            parser.error("--{} must be greater than 0".format(name.replace("_", "-")))
    if not 1 <= args.dashboard_port <= 65535:
        parser.error("--dashboard-port must be between 1 and 65535")
    return args


def run(argv=None):
    args = parse_args(argv)
    if args.list_interfaces:
        from scapy.all import conf
        conf.ifaces.show()
        return

    config = DetectionConfig(
        scan_unique_ports=args.scan_ports,
        scan_window_seconds=args.scan_window,
        syn_flood_threshold=args.syn_threshold,
        syn_window_seconds=args.syn_window,
        icmp_flood_threshold=args.icmp_threshold,
        icmp_window_seconds=args.icmp_window,
        payload_inspection_bytes=args.payload_bytes,
        queue_size=args.queue_size,
        ignored_ips=frozenset(args.ignore_ip),
    )
    packet_queue = queue.Queue(maxsize=config.queue_size)
    sniffer = PacketSniffer(packet_queue, interface=args.interface, pcap_path=args.pcap)
    detector = Detector(AlertLogger(args.alerts, args.csv), config)
    if args.dashboard:
        from dashboard import create_app
        dashboard_thread = threading.Thread(
            target=create_app(args.alerts).run,
            kwargs={"host": "127.0.0.1", "port": args.dashboard_port,
                    "debug": False, "use_reloader": False},
            daemon=True,
        )
        dashboard_thread.start()
        print("Dashboard available at http://127.0.0.1:{}".format(args.dashboard_port))

    capture_thread = sniffer.start()
    if args.interface:
        print("Starting live capture on {!r}. Press Ctrl+C to stop; detected suspicious activity will be reported here.".format(
            args.interface), flush=True)
    try:
        while True:
            packet = packet_queue.get()
            if sniffer.is_stop(packet):
                break
            detector.process(packet)
    except KeyboardInterrupt:
        print("Stopping capture.", file=sys.stderr)
        sniffer.stop()
        while capture_thread.is_alive():
            try:
                packet = packet_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            if not sniffer.is_stop(packet):
                detector.process(packet)
    capture_thread.join()
    if sniffer.error:
        message = "packet capture failed: {}".format(sniffer.error)
        if args.interface:
            message += " Run with --list-interfaces to see names recognized by Scapy/Npcap."
        raise RuntimeError(message) from sniffer.error
    if sniffer.dropped_packets:
        print("Warning: dropped {} packets because the analysis queue was full.".format(
            sniffer.dropped_packets), file=sys.stderr)


if __name__ == "__main__":
    try:
        run()
    except RuntimeError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
