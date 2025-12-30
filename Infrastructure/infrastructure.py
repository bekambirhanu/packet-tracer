from Domain.domain import CapturedPacket
from typing import List, Optional
from dataclasses import asdict
import json
from scapy.all import IP, TCP, ICMP, UDP, DNS
from datetime import datetime

class PacketRepository:
    """Handles the persistence of captured data."""
    def __init__(self, filename: str = "packet_log.json"):
        self.filename = filename
        self._logs: List[CapturedPacket] = []

    def add(self, packet: CapturedPacket):
        self._logs.append(packet)

    def save_to_disk(self):
        if not self._logs:
            print("No packets captured to save.")
            return

        try:
            # Convert list of dataclasses to list of dicts for JSON
            data_to_save = [asdict(p) for p in self._logs]
            with open(self.filename, "w") as f:
                json.dump(data_to_save, f, indent=4)
            print(f"\n[System] Successfully saved {len(self._logs)} packets to {self.filename}")
        except Exception as e:
            print(f"Error saving logs: {e}")


class NetworkSniffer:
    """Infrastructure service to interface with Scapy."""
    @staticmethod
    def parse_packet(packet, target_protocol: str) -> Optional[CapturedPacket]:
        if IP not in packet:
            return None

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        size = len(packet)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        details = ""
        
        # Protocol logic
        if target_protocol == "TCP" and packet.haslayer(TCP):
            details = f"Port: {packet[TCP].sport} -> {packet[TCP].dport}"
        elif target_protocol == "UDP" and packet.haslayer(UDP):
            details = f"Port: {packet[UDP].sport} -> {packet[UDP].dport}"
        elif target_protocol == "ICMP" and packet.haslayer(ICMP):
            details = f"Type: {packet[ICMP].type}"
        elif target_protocol == "DNS" and packet.haslayer(DNS):
            details = f"ID: {packet[DNS].id} | Query: {packet[DNS].qd.qname.decode() if packet[DNS].qd else 'N/A'}"
        else:
            return None

        return CapturedPacket(timestamp, target_protocol, src_ip, dst_ip, size, details)

