"""
Synthetic traffic simulator.

Generates a realistic stream of PacketEvent objects -- ordinary benign
traffic interleaved with staged attack scenarios (port scan, SYN flood,
ARP spoof). This lets the full detection engine and dashboard be
demoed and tested without needing raw-socket privileges, Npcap, or a
real network to attack.
"""

import random
import time
from typing import Iterator

from .models import PacketEvent

BENIGN_PORTS = [80, 443, 22, 53, 123, 8080, 3306]
LAN_HOSTS = [f"192.168.1.{i}" for i in (10, 11, 12, 14, 20, 21, 30)]
GATEWAY_IP = "192.168.1.1"
EXTERNAL_HOSTS = [f"93.184.216.{i}" for i in (1, 34, 60)]

FAKE_MACS = [
    "AA:BB:CC:00:11:22",
    "AA:BB:CC:00:11:23",
    "AA:BB:CC:00:11:24",
    "DE:AD:BE:EF:00:01",  # attacker's real MAC, used to spoof the gateway
]


def _benign_event(now: float) -> PacketEvent:
    src = random.choice(LAN_HOSTS)
    dst = random.choice(EXTERNAL_HOSTS)
    proto = random.choice(["TCP", "TCP", "TCP", "UDP"])
    flags = random.choice(["S", "SA", "A", "PA"]) if proto == "TCP" else None
    return PacketEvent(
        timestamp=now,
        protocol=proto,
        src_ip=src,
        dst_ip=dst,
        src_port=random.randint(1024, 65535),
        dst_port=random.choice(BENIGN_PORTS),
        flags=flags,
        length=random.randint(60, 1500),
    )


def _port_scan_burst(now: float, attacker: str, target: str) -> list:
    ports = random.sample(range(1, 1024), k=25)
    return [
        PacketEvent(
            timestamp=now + i * 0.05,
            protocol="TCP",
            src_ip=attacker,
            dst_ip=target,
            src_port=random.randint(40000, 60000),
            dst_port=port,
            flags="S",
            length=60,
        )
        for i, port in enumerate(ports)
    ]



def _host_scan_burst(now: float, attacker: str) -> list:
    """Simulate a TCP SYN sweep across many hosts on one service port."""
    targets = [f"192.168.1.{host}" for host in random.sample(range(2, 255), k=18)]
    return [
        PacketEvent(
            timestamp=now + i * 0.05,
            protocol="TCP",
            src_ip=attacker,
            dst_ip=target,
            src_port=random.randint(40000, 60000),
            dst_port=22,
            flags="S",
            length=60,
        )
        for i, target in enumerate(targets)
    ]


def _syn_flood_burst(now: float, target: str) -> list:
    return [
        PacketEvent(
            timestamp=now + i * 0.01,
            protocol="TCP",
            src_ip=f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
            dst_ip=target,
            src_port=random.randint(1024, 65535),
            dst_port=80,
            flags="S",
            length=60,
        )
        for i in range(60)
    ]


def _arp_spoof_event(now: float, real_mac: str, attacker_mac: str) -> list:
    return [
        PacketEvent(timestamp=now, protocol="ARP", src_ip=GATEWAY_IP, src_mac=real_mac),
        PacketEvent(
            timestamp=now + 2.0, protocol="ARP", src_ip=GATEWAY_IP, src_mac=attacker_mac
        ),
    ]


def generate(speed: float = 1.0) -> Iterator[PacketEvent]:
    """Yield an endless stream of PacketEvent objects. `speed` scales how
    busy the simulated network is (higher = faster/more traffic).
    """
    tick = 0
    while True:
        now = time.time()

        for _ in range(random.randint(1, 3)):
            yield _benign_event(now)

        tick += 1

        if tick % random.randint(15, 25) == 0:
            scenario = random.choice(["port_scan", "host_scan", "syn_flood", "arp_spoof"])
            if scenario == "port_scan":
                attacker = f"203.0.113.{random.randint(2, 254)}"
                target = random.choice(LAN_HOSTS)
                for evt in _port_scan_burst(now, attacker, target):
                    yield evt
            elif scenario == "host_scan":
                attacker = f"203.0.113.{random.randint(2, 254)}"
                for evt in _host_scan_burst(now, attacker):
                    yield evt
            elif scenario == "syn_flood":
                target = random.choice(LAN_HOSTS)
                for evt in _syn_flood_burst(now, target):
                    yield evt
            else:
                real_mac, attacker_mac = FAKE_MACS[0], FAKE_MACS[3]
                for evt in _arp_spoof_event(now, real_mac, attacker_mac):
                    yield evt

        time.sleep(max(0.01, 0.3 / speed))
