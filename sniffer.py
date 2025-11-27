# sniffer.py
# Clean TTL anomaly detector for demo

import threading
import time
from scapy.all import sniff, IP
from db_utils import save_packet_to_db


# Legit TTLs
LEGIT_TTLS = {64, 128, 255}

class SnifferWorker(threading.Thread):
    def __init__(self, iface=None, out_queue=None):
        super().__init__(daemon=True)

        self.iface = r"\Device\NPF_{A96BF06E-C8EC-4638-B5B5-FEE7C1361AC4}"

        self._running = threading.Event()
        self._running.set()
        self.out_queue = out_queue

    def detect(self, ttl):
        if ttl not in LEGIT_TTLS:
            return f"Suspicious TTL detected: {ttl}"
        return ""

    def _handle(self, pkt):
        try:
            if IP in pkt:
                ip = pkt[IP]
                ttl = int(ip.ttl)
                src = ip.src
                dst = ip.dst
                proto = int(ip.proto)

                reason = self.detect(ttl)
                flagged = bool(reason)

                event = {
                    "ts": time.strftime('%Y-%m-%d %H:%M:%S'),
                    "src": src,
                    "dst": dst,
                    "ttl": ttl,
                    "proto": proto,
                    "source": "sniff",
                    "flagged": flagged,
                    "reason": reason
                }

                print("[SNIFF EMIT]", event)

            # **SAVE TO DATABASE**
                save_packet_to_db(
                    src=src,
                    dst=dst,
                    ttl=ttl,
                    flagged=int(flagged),
                    reason=reason
                ) 

            # send to UI
                if self.out_queue:
                    self.out_queue.put({"type": "sniff", "event": event})

        except Exception as e:
            print("Sniffer handle error:", e)


    def run(self):
        print("[SNIFF] Starting on iface:", self.iface)
        try:
            sniff(
                iface=self.iface,
                prn=self._handle,
                store=False,
                stop_filter=lambda pkt: not self._running.is_set()
            )
        except Exception as e:
            print("Sniffer error:", e)

    def is_running(self):
        return self._running.is_set()


    def stop(self):
        self._running.clear()
