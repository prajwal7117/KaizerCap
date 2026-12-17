"""Offline check of the automatic HTTP redirect path (no live interface)."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from kaizercap.core.forward import L2Forwarder


class FakeSender:
    def __init__(self):
        self.sent = []

    def send(self, pkt):
        self.sent.append(pkt)
        return True


def http_get(host: str, path: str = "/") -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: probe\r\n"
        "Accept: text/html,application/xhtml+xml\r\n"
        "Sec-Fetch-Dest: document\r\n"
        "Connection: close\r\n\r\n"
    ).encode()


def make_packet(payload: bytes, sport: int = 51515):
    return (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66") /
        IP(src="192.168.1.50", dst="93.184.216.34", ttl=64) /
        TCP(sport=sport, dport=80, seq=1000, ack=5000, flags="PA") /
        Raw(load=payload)
    )


def main() -> int:
    sender = FakeSender()
    fwd = L2Forwarder("fake0", "192.168.1.10", "11:22:33:44:55:66", sender,
                      our_ips=["192.168.1.10"], gateway_ip="192.168.1.1",
                      gateway_mac="00:11:22:33:44:55", cidr="192.168.1.0/24")
    fwd.prime_mac("192.168.1.1", "00:11:22:33:44:55")

    ok, msg = fwd.set_redirect("example.org/landing")
    print("arm:", ok, msg)
    assert ok and fwd.redirect_url == "http://example.org/landing"

    # 1. navigation to another host is answered with a forged 302
    result = fwd.handle(make_packet(http_get("news.example.com")))
    assert result == "dropped", result
    assert len(sender.sent) == 1, len(sender.sent)
    reply = sender.sent[0]
    body = bytes(reply[Raw].load)
    print("reply:", body.split(b"\r\n")[0].decode(), "->",
          [l for l in body.split(b"\r\n") if l.lower().startswith(b"location")])
    assert reply[IP].src == "93.184.216.34" and reply[IP].dst == "192.168.1.50"
    assert int(reply[TCP].sport) == 80 and int(reply[TCP].dport) == 51515
    assert int(reply[TCP].seq) == 5000
    assert int(reply[TCP].ack) == 1000 + len(http_get("news.example.com"))
    assert b"302 Found" in body and b"http://example.org/landing" in body

    # 2. an asset request is not a navigation and passes through
    sender.sent.clear()
    asset = make_packet((
        "GET /logo.png HTTP/1.1\r\nHost: news.example.com\r\n"
        "Accept: image/png\r\nSec-Fetch-Dest: image\r\n\r\n"
    ).encode(), sport=51516)
    result = fwd.handle(asset)
    print("asset:", result)
    assert result == "forwarded"
    assert not any(Raw in p and b"302 Found" in bytes(p[Raw].load)
                   for p in sender.sent)

    # 3. a request for the redirect target itself is never blocked
    sender.sent.clear()
    target = make_packet(http_get("example.org"), sport=51517)
    result = fwd.handle(target)
    print("target host:", result)
    assert result != "dropped"

    # 4. follow-up ACK for a redirected flow is dropped
    ack = (Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66") /
           IP(src="192.168.1.50", dst="93.184.216.34") /
           TCP(sport=51515, dport=80, seq=2000, ack=5100, flags="A"))
    result = fwd.handle(ack)
    print("follow-up:", result)
    assert result == "dropped"

    # 5. clearing releases everything
    ok, _ = fwd.set_redirect("")
    assert ok and fwd.redirect_url == ""
    result = fwd.handle(make_packet(http_get("news.example.com")))
    print("after clear:", result)
    assert result != "dropped"

    fwd.stop()
    print("redirect probe: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
