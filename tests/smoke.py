"""Smoke tests: run with `python tests/smoke.py` from the repo root."""

import sys, os, traceback
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

fails = []

def check(name, fn):
    try:
        fn()
        print(f"  ok   {name}")
    except Exception as exc:
        fails.append((name, exc))
        print(f"  FAIL {name}: {exc}")
        traceback.print_exc()

from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.packet import Raw

from kaizercap import util
from kaizercap.core import dissect, rewrite, creds, scanner
from kaizercap.core.rewrite import DnsRules, HttpRules, StreamAdjuster, process_response

def test_arp_dissect():
    p = Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc="10.0.0.5", hwsrc="aa:bb:cc:dd:ee:ff", pdst="10.0.0.1")
    info = dissect.dissect(p)
    assert info["proto"] == "ARP", info["proto"]
    assert "10.0.0.5" in info["summary"]

def test_tcp_dissect():
    p = Ether()/IP(src="10.0.0.5", dst="93.184.216.34")/TCP(sport=51000, dport=80, flags="PA")/Raw(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    info = dissect.dissect(p)
    assert info["proto"] == "HTTP", info["proto"]
    assert info["dport"] == 80
    assert info["layers"], "no layers"

def test_filter():
    p = Ether()/IP(src="10.0.0.5", dst="10.0.0.1")/TCP(sport=51000, dport=443, flags="S")
    info = dissect.dissect(p)
    assert dissect.Filter("tcp.port==443").match(info)
    assert dissect.Filter("ip.src==10.0.0.5").match(info)
    assert not dissect.Filter("udp").match(info)

def test_dns_rules():
    rules = DnsRules()
    assert rules.add("evil.test", "10.0.0.66")
    assert rules.add("*.wild.test", "10.0.0.67")
    assert rules.match("evil.test") == "10.0.0.66"
    assert rules.match("evil.test.") == "10.0.0.66"
    assert rules.match("a.b.wild.test") == "10.0.0.67"
    assert rules.match("nope.test") is None
    q = Ether(src="aa:aa:aa:aa:aa:aa", dst="bb:bb:bb:bb:bb:bb")/IP(src="10.0.0.5", dst="8.8.8.8")/UDP(sport=5555, dport=53)/DNS(id=1234, qr=0, qd=DNSQR(qname="evil.test"))
    reply = rules.build_reply(q, "10.0.0.66")
    assert reply is not None
    assert reply["DNS"].an.rdata == "10.0.0.66"
    assert reply["IP"].dst == "10.0.0.5"

def test_dns_rewrite_answers():
    rules = DnsRules(); rules.add("bank.test", "10.9.9.9")
    resp = Ether()/IP(src="8.8.8.8", dst="10.0.0.5")/UDP(sport=53, dport=5555)/DNS(id=1, qr=1, qd=DNSQR(qname="bank.test"), an=DNSRR(rrname="bank.test", type="A", ttl=60, rdata="1.2.3.4"))
    new = rules.rebuild_response(resp)
    assert new is not None, "no rebuilt packet"
    assert new["DNS"].an.rdata == "10.9.9.9", new["DNS"].an.rdata
    assert new["IP"].dst == "10.0.0.5"

def test_http_inject():
    body = b"<html><body><h1>hi</h1></body></html>"
    payload = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body)) + body
    rules = HttpRules(enabled=True, inject_js="alert(1)")
    out = process_response(payload, rules)
    assert out, "no rewrite"
    new, info = out
    assert b"<script>alert(1)</script>" in new
    assert b"Content-Length: " in new
    assert info["delta"] > 0

def test_http_headers():
    body = b"<html><body>x</body></html>"
    payload = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'\r\nStrict-Transport-Security: max-age=1\r\nContent-Length: %d\r\n\r\n" % len(body)) + body
    rules = HttpRules(enabled=True, inject_js="https://x/y.js")
    new, info = process_response(payload, rules)
    assert b"Content-Security-Policy" not in new
    assert b"Strict-Transport-Security" not in new
    assert b'<script src="https://x/y.js"></script>' in new

def test_seq_adjuster():
    adj = StreamAdjuster()
    adj.add("1.1.1.1", 80, "2.2.2.2", 5000, 10)
    tcp = TCP(seq=100, ack=200, flags="PA")
    assert adj.adjust(tcp, "1.1.1.1", 80, "2.2.2.2", 5000)
    assert tcp.seq == 110
    tcp2 = TCP(seq=5, ack=300, flags="A")
    adj.adjust(tcp2, "2.2.2.2", 5000, "1.1.1.1", 80)
    assert tcp2.ack == 310, tcp2.ack

def test_creds_http():
    payload = (b"POST /login HTTP/1.1\r\nHost: x\r\n"
               b"Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
               b"username=bob&password=s3cret")
    out = creds.extract_http(payload, "10.0.0.5", "10.0.0.9")
    users = {c.username for c in out}
    assert "user" in users and "bob" in users, users

def test_creds_ftp():
    out = creds.extract_ftp(b"USER alice\r\nPASS hunter2\r\n", "a", "b")
    assert any(c.password == "hunter2" for c in out)

def test_creds_jwt():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqb2UifQ.sig"
    payload = f"GET / HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n".encode()
    out = creds.extract_http(payload, "a", "b")
    assert any(c.proto == "JWT" and c.username == "joe" for c in out)

def test_port_spec():
    assert scanner.parse_port_spec("80,443,8000-8002") == [80, 443, 8000, 8001, 8002]
    assert len(scanner.parse_port_spec("top20")) == 20

def test_net_helpers():
    assert util.mac_norm("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert util.ip_to_int("10.0.0.1") == 167772161
    assert util.mask_to_prefix("255.255.255.0") == 24
    assert util.network_address("192.168.1.44", "255.255.255.0") == "192.168.1.0"
    assert util.is_private_ip("192.168.1.1")
    assert util.is_random_mac("02:11:22:33:44:55")

def test_pcap_roundtrip(tmpdir=None):
    import tempfile
    p = Ether()/IP(src="1.1.1.1", dst="2.2.2.2")/ICMP()
    path = os.path.join(tempfile.gettempdir(), "kaizercap_smoke.pcap")
    from scapy.utils import wrpcap, rdpcap
    wrpcap(path, [p, p])
    back = rdpcap(path)
    assert len(back) == 2
    os.remove(path)

print("KaizerCap smoke tests")
for name, fn in list(globals().items()):
    if name.startswith("test_") and callable(fn):
        check(name, fn)

print()
if fails:
    print(f"{len(fails)} failure(s)")
    sys.exit(1)
print("all good")
