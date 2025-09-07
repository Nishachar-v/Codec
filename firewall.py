# Install dependency first:
# pip install scapy

from scapy.all import sniff, IP, TCP, UDP

BLOCKED_IPS = ["192.168.1.100"]
BLOCKED_PORTS = [80]

def packet_callback(packet):
    if IP in packet:
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        tcp_port = packet[TCP].sport if TCP in packet else None
        udp_port = packet[UDP].sport if UDP in packet else None

        if ip_src in BLOCKED_IPS or ip_dst in BLOCKED_IPS:
            print(f"Blocked IP Packet: {ip_src} -> {ip_dst}")
            return
        if tcp_port in BLOCKED_PORTS or udp_port in BLOCKED_PORTS:
            print(f"Blocked Port Packet: {ip_src}:{tcp_port} -> {ip_dst}:{udp_port}")
            return

        print(f"Allowed Packet: {ip_src} -> {ip_dst}")

sniff(prn=packet_callback, store=False)

