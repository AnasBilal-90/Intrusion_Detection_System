"""Scapy capture producer and thread-safe packet handoff."""

import queue
import threading

from scapy.all import sniff


_STOP = object()


class PacketSniffer:
    def __init__(self, packet_queue, interface=None, pcap_path=None):
        if not interface and not pcap_path:
            raise ValueError("an interface or pcap_path is required")
        self.packet_queue = packet_queue
        self.interface = interface
        self.pcap_path = pcap_path
        self.dropped_packets = 0
        self.error = None
        self.stop_event = threading.Event()

    def _enqueue(self, packet):
        try:
            self.packet_queue.put_nowait(packet)
        except queue.Full:
            self.dropped_packets += 1

    def capture(self):
        try:
            if self.pcap_path:
                sniff(offline=self.pcap_path, store=False, prn=self._enqueue)
            else:
                while not self.stop_event.is_set():
                    sniff(iface=self.interface, store=False, prn=self._enqueue,
                          timeout=1)
        except Exception as error:
            self.error = error
        finally:
            self.packet_queue.put(_STOP)

    def stop(self):
        self.stop_event.set()

    @staticmethod
    def is_stop(item):
        return item is _STOP

    def start(self):
        thread = threading.Thread(target=self.capture, name="nids-capture", daemon=True)
        thread.start()
        return thread
