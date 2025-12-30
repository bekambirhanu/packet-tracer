from dataclasses import dataclass

@dataclass
class CapturedPacket:
    """Domain Entity representing a filtered network packet."""
    timestamp: str
    protocol: str
    src_ip: str
    dst_ip: str
    size: int
    details: str

    def __str__(self):
        return f"[{self.timestamp}] [{self.protocol}] {self.src_ip} -> {self.dst_ip} | {self.details} | Size: {self.size}"

