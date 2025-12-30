from Infrastructure.infrastructure import PacketRepository, NetworkSniffer
from scapy.all import sniff

class SnifferApplication:
    def __init__(self):
        self.repository = PacketRepository()
        self.sniffer = NetworkSniffer()

    def _packet_callback(self, packet, protocol):
        domain_packet = self.sniffer.parse_packet(packet, protocol)
        if domain_packet:
            print(domain_packet)
            self.repository.add(domain_packet)

    def run_session(self, protocol: str):
        print(f"\n--- Monitoring {protocol} (Press CTRL+C to stop) ---")
        try:
            sniff(
                prn=lambda pkt: self._packet_callback(pkt, protocol), 
                store=False
            )
        except KeyboardInterrupt:
            print(f"\nStopped monitoring {protocol}.")

    def shutdown(self):
        print("\nTerminating process...")
        self.repository.save_to_disk()
        print("Goodbye.")

