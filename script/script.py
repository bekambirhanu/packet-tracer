from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS

def analyze_packet(packet, protocol):
    if IP not in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    size = len(packet)

    if protocol == "TCP" and packet.haslayer(TCP):
        print(f"[TCP] {src_ip}:{packet[TCP].sport} -> {dst_ip}:{packet[TCP].dport} | Size: {size}")

    elif protocol == "UDP" and packet.haslayer(UDP):
        print(f"[UDP] {src_ip}:{packet[UDP].sport} -> {dst_ip}:{packet[UDP].dport} | Size: {size}")

    elif protocol == "ICMP" and packet.haslayer(ICMP):
        print(f"[ICMP] {src_ip} -> {dst_ip} | Type: {packet[ICMP].type} | Size: {size}")

    elif protocol == "DNS" and packet.haslayer(DNS):
        print(f"[DNS] {src_ip} -> {dst_ip} | Query ID: {packet[DNS].id} | Size: {size}")

def start_sniffing(protocol):
    print(f"\nStarting packet analysis for protocol: {protocol}")
    print("Press CTRL+C to stop.\n")

    sniff(prn=lambda pkt: analyze_packet(pkt, protocol), store=False)

if __name__ == "__main__":
    print("Simple Packet Tracer")
    print("Supported protocols: TCP, UDP, ICMP, DNS")
    while True:
        user_protocol = input("\nEnter protocol to analyze: ").upper()
        if user_protocol == 'Q':
            print('process Terminated. Goodbye')
            break
        if user_protocol not in ["TCP", "UDP", "ICMP", "DNS"]:
            print("Unsupported protocol.")
            print("Protocol should be one of such: TCP, UDP, ICMP, DNS")
        else:
            start_sniffing(user_protocol)
