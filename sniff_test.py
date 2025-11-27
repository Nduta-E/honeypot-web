# test_send.py
from scapy.all import IP, ICMP, send
pkt = IP(src="192.168.156.1", dst="192.168.156.3", ttl=64)/ICMP()/b"test"
send(pkt, iface=r'\\Device\\NPF_{A96BF06E-C8EC-4638-B5B5-FEE7C1361AC4}', count=3, verbose=True)
