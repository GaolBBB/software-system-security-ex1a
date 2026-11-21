import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest

from sniffer.capture import CaptureError, read_pcap, write_pcap
from sniffer.protocol import decode_frame


def tcp(sport=41729, dport=53452, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, 24, 42, 0x50, 0x18, 4096, 0, 0) + payload


def ipv4(payload, proto=6, src="127.0.0.1", dst="127.0.0.1", fragment=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(payload) + 20, 1, fragment,
                       64, proto, 0, ipaddress.ip_address(src).packed,
                       ipaddress.ip_address(dst).packed) + payload


def ipv6(payload, next_header=6):
    address = ipaddress.ip_address("::1").packed
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), next_header,
                       64, address, address) + payload


def decode(data, dlt=101):
    return decode_frame(data, dlt, 1700000000.123456)


class ProtocolTests(unittest.TestCase):
    def test_http_request_nonstandard_port_multiple_link_encapsulations(self):
        data = ipv4(tcp(payload=b"GET /lab1a/a HTTP/1.1\r\nHost: localhost\r\n\r\n"))
        frames = [(0, struct.pack("<I", 2) + data), (0, struct.pack(">I", 2) + data),
                  (108, struct.pack(">I", 2) + data), (101, data),
                  (1, bytes(12) + bytes.fromhex("8100000a0800") + data),
                  (113, bytes(14) + bytes.fromhex("0800") + data),
                  (276, bytes.fromhex("0800") + bytes(18) + data)]
        for dlt, frame in frames:
            with self.subTest(link=dlt):
                packet = decode(frame, dlt)
                self.assertEqual(packet["protocols"], ["IPv4", "TCP", "HTTP"])
                self.assertEqual(packet["http_target"], "/lab1a/a")
                self.assertEqual(packet["hex"], frame.hex())

    def test_http_response_and_ipv6_extension(self):
        hop_by_hop = bytes([6, 0]) + bytes(6)
        frame = ipv6(hop_by_hop + tcp(payload=b"HTTP/1.0 200 OK\r\n\r\n"), next_header=0)
        packet = decode(frame)
        self.assertEqual(packet["details"]["IPv6"]["extensions"], ["Hop-by-Hop"])
        self.assertEqual(packet["details"]["HTTP"]["status"], 200)
        self.assertEqual(packet["protocols"], ["IPv6", "TCP", "HTTP"])

    def test_flow_key_bidirectional_and_ports_disambiguate(self):
        outbound = decode(ipv4(tcp(41729, 53452), src="127.0.0.1", dst="127.0.0.2"))
        inbound = decode(ipv4(tcp(53452, 41729), src="127.0.0.2", dst="127.0.0.1"))
        another = decode(ipv4(tcp(41730, 53452), src="127.0.0.1", dst="127.0.0.2"))
        self.assertEqual(outbound["flow"], inbound["flow"])
        self.assertNotEqual(outbound["flow"], another["flow"])

    def test_http_on_port_80_requires_complete_message_line(self):
        for payload in (b"ZZZ", b"GET /test HTTP/1.", b"\x16\x03\x03", b"abc\r\nGET / HTTP/1.1\r\n"):
            self.assertNotIn("HTTP", decode(ipv4(tcp(dport=80, payload=payload)))["protocols"])

    def test_noninitial_ip_fragments_do_not_invent_transport_headers(self):
        self.assertEqual(decode(ipv4(tcp(), fragment=2))["protocols"], ["IPv4"])
        fragment = struct.pack("!BBHI", 6, 0, 16, 100)
        self.assertEqual(decode(ipv6(fragment + tcp(), 44))["protocols"], ["IPv6"])

    def test_truncation_and_ethernet_padding(self):
        self.assertIn("Decode", decode(b"\x45")["details"])
        packet = decode(ipv4(tcp()) + b"GET /fake HTTP/1.1\r\n")
        self.assertEqual(packet["protocols"], ["IPv4", "TCP"])
        self.assertEqual(decode(ipv4(tcp()[:12]))["protocols"], ["IPv4"])
        self.assertEqual(decode(b"\0" * 13, 1)["protocols"], [])

    def test_control_and_udp(self):
        echo4 = decode(ipv4(bytes.fromhex("0800000001230001"), 1))
        echo6 = decode(ipv6(bytes.fromhex("8100000001230001"), 58))
        self.assertEqual(echo4["details"]["ICMP"]["description"], "Echo request")
        self.assertEqual(echo6["details"]["ICMPv6"]["description"], "Echo reply")
        udp = struct.pack("!HHHH", 12345, 54321, 12, 0) + b"test"
        for data, name in ((ipv4(udp, 17), "IPv4"), (ipv6(udp, 17), "IPv6")):
            packet = decode(data)
            self.assertEqual(packet["protocols"], [name, "UDP"])
            self.assertEqual(packet["details"]["UDP"]["captured payload bytes"], 4)


class PcapTests(unittest.TestCase):
    def test_roundtrip_empty_and_truncated_on_wire(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.pcap"
            write_pcap(path, [])
            self.assertEqual(list(read_pcap(path)), [])
            packet = decode(ipv4(tcp()))
            packet["length"] += 5
            write_pcap(path, [packet])
            self.assertEqual(list(read_pcap(path)), [packet])

    def test_big_endian_nanoseconds(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.pcap"
            body = ipv4(tcp())
            path.write_bytes(struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 101)
                             + struct.pack(">IIII", 11, 125000000, len(body), len(body)) + body)
            self.assertEqual(next(read_pcap(path))["ts"], 11.125)

    def test_reject_mixed_linktypes_without_touching_existing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.pcap"
            path.write_bytes(b"existing")
            with self.assertRaises(CaptureError):
                write_pcap(path, [decode(ipv4(tcp())), decode(bytes(14), 1)])
            self.assertEqual(path.read_bytes(), b"existing")

    def test_reject_incomplete_pcap_record(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.pcap"
            write_pcap(path, [decode(ipv4(tcp()))])
            path.write_bytes(path.read_bytes()[:-1])
            with self.assertRaises(CaptureError):
                list(read_pcap(path))


if __name__ == "__main__":
    unittest.main()
