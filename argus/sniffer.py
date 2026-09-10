"""
Live network sniffer built on Scapy.

Scapy is imported lazily inside start_capture() so that demo mode --
and the rest of the package -- never requires Scapy or elevated
privileges to be installed/available. Live capture requires:
  - Scapy (pip install scapy)
  - Administrator/root privileges
  - On Windows: Npcap (https://npcap.com) installed
"""

import time
from typing import Callable, Optional

from .models import PacketEvent


def start_capture(on_packet: Callable[[PacketEvent], None], iface: str = None) -> None:
    """Blocking call that sniffs packets and invokes on_packet for each one
    converted to a PacketEvent. Raises ImportError with a helpful message
    if Scapy isn't installed.
    """
    try:
        from scapy.all import ARP, IP, TCP, UDP, sniff
    except ImportError as exc:
        raise ImportError(
            "Live capture requires Scapy. Install it with: pip install scapy\n"
            "On Windows you also need Npcap: https://npcap.com"
        ) from exc

    def _handle(pkt):
        event = _to_event(pkt, IP, TCP, UDP, ARP)
        if event is not None:
            on_packet(event)

    sniff(iface=iface, prn=_handle, store=False)


def _to_event(pkt, IP, TCP, UDP, ARP) -> Optional[PacketEvent]:
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return PacketEvent(
            timestamp=time.time(),
            protocol="ARP",
            src_ip=arp.psrc,
            src_mac=arp.hwsrc,
        )

    if pkt.haslayer(IP):
        ip = pkt[IP]
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            return PacketEvent(
                timestamp=time.time(),
                protocol="TCP",
                src_ip=ip.src,
                dst_ip=ip.dst,
                src_port=int(tcp.sport),
                dst_port=int(tcp.dport),
                flags=str(tcp.flags),
                length=len(pkt),
            )
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            return PacketEvent(
                timestamp=time.time(),
                protocol="UDP",
                src_ip=ip.src,
                dst_ip=ip.dst,
                src_port=int(udp.sport),
                dst_port=int(udp.dport),
                length=len(pkt),
            )

    return None
