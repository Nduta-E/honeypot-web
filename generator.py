# generator.py
# Generates a mix of legitimate TTLs and spoofed TTL anomalies

import threading
import time
import random
from scapy.all import IP, ICMP, send

# Legit normal TTLs
LEGIT_TTLS = [64, 128, 255]

# Suspicious spoofed TTLs
SPOOFED_TTLS = [32, 40, 45, 80, 100, 150, 170, 200]

def choose_ttl():
    """
    60% legit traffic
    40% spoofed TTL anomalies
    """
    if random.random() < 0.6:
        return random.choice(LEGIT_TTLS)
    return random.choice(SPOOFED_TTLS)

class GeneratorWorker(threading.Thread):
    def __init__(self, dst_ip='192.168.156.3', out_queue=None, rate=1.0):
        super().__init__(daemon=True)
        self.dst_ip = dst_ip
        self.rate = float(rate)
        self.out_queue = out_queue
        self._running = threading.Event()
        self._running.set()

        self.iface = r'\\Device\\NPF_{A96BF06E-C8EC-4638-B5B5-FEE7C1361AC4}'
        self.src_ip = "192.168.156.1"

    def run(self):
        while self._running.is_set():
            try:
                ttl = choose_ttl()
                pkt = IP(src=self.src_ip, dst=self.dst_ip, ttl=ttl) / ICMP() / b"honeypot-test"
                send(pkt, iface=self.iface, verbose=False)

                print(f"[GEN] Sent: {self.src_ip} -> {self.dst_ip} TTL={ttl}")

                if self.out_queue:
                    event = {
                        "ts": time.strftime('%Y-%m-%d %H:%M:%S'),
                        "src": self.src_ip,
                        "dst": self.dst_ip,
                        "ttl": ttl,
                        "generated": True,
                        "source": "generator"
                    }
                    self.out_queue.put({"type": "gen", "event": event})

            except Exception as e:
                print("Generator error:", e)

            time.sleep(self.rate)
            
    def is_running(self):
        return self._running.is_set()

    def stop(self):
        self._running.clear()
