"""Decode protocol headers directly from captured octets.

Packet fields intentionally preserve all applicable layers, so an HTTP request
can match IPv6, TCP and HTTP independently. A truncated header stays at the
last confirmed layer instead of being inferred from a well-known port.
"""

import ipaddress
import re
import struct


HTTP_REQUEST = re.compile(rb"([A-Z][A-Z0-9!#$%&'*+.^_`|~-]*) ([^\x00-\x20\x7f]+) (HTTP/1\.[01])")
HTTP_RESPONSE = re.compile(rb"(HTTP/1\.[01]) ([0-9]{3})(?: ([^\r\n]*))?")
ETHERTYPES = {0x0800: 4, 0x86DD: 6}
TCP_FLAGS = ((0x100, "NS"), (0x080, "CWR"), (0x040, "ECE"), (0x020, "URG"),
             (0x010, "ACK"), (0x008, "PSH"), (0x004, "RST"), (0x002, "SYN"),
             (0x001, "FIN"))
IPV6_OPTIONS = {0: "Hop-by-Hop", 43: "Routing", 60: "Destination", 51: "AH"}


def u16(data, position):
    return struct.unpack_from("!H", data, position)[0]


def endpoint(address, port):
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def frame_network(data, dltype, packet):
    """Return (network version, offset) or (None, 0) for other link payloads."""
    layers = packet["details"]
    if dltype == 1:  # LINKTYPE_ETHERNET
        if len(data) < 14:
            raise ValueError("truncated Ethernet header")
        kind, offset = u16(data, 12), 14
        entry = {"source": data[6:12].hex(":"), "destination": data[:6].hex(":")}
        layers["Ethernet"] = entry
        while kind in (0x8100, 0x88A8, 0x9100):
            if len(data) < offset + 4:
                raise ValueError("truncated VLAN tag")
            entry.setdefault("VLAN IDs", []).append(u16(data, offset) & 0xFFF)
            kind = u16(data, offset + 2)
            offset += 4
        entry["EtherType"] = f"0x{kind:04x}"
        return ETHERTYPES.get(kind), offset
    if dltype in (0, 108):  # BSD NULL (host order) or LOOP (network order)
        if len(data) < 4:
            raise ValueError("truncated loopback header")
        family = int.from_bytes(data[:4], "big")
        if dltype == 0 and family not in (2, 10, 24, 28, 30):
            family = int.from_bytes(data[:4], "little")
        layers["Loopback"] = {"address family": family}
        return ({2: 4, 10: 6, 24: 6, 28: 6, 30: 6}.get(family), 4)
    if dltype in (12, 101, 228, 229):  # RAW, IPV4, IPV6
        if not data:
            raise ValueError("empty raw IP packet")
        layers["Raw IP"] = {"link type": dltype}
        return {228: 4, 229: 6}.get(dltype, data[0] >> 4), 0
    if dltype in (113, 276):  # Linux cooked v1/v2
        length, type_position = (16, 14) if dltype == 113 else (20, 0)
        if len(data) < length:
            raise ValueError("truncated Linux cooked header")
        kind = u16(data, type_position)
        layers["Linux cooked"] = {"EtherType": f"0x{kind:04x}"}
        return ETHERTYPES.get(kind), length
    layers["Link"] = {"unsupported link type": dltype}
    return None, 0


def ipv4(data, pos, packet):
    if len(data) < pos + 20 or data[pos] >> 4 != 4:
        raise ValueError("truncated or invalid IPv4 header")
    size = (data[pos] & 15) * 4
    total = u16(data, pos + 2)
    if size < 20 or size > total or pos + size > len(data):
        raise ValueError("invalid IPv4 header length")
    src = str(ipaddress.IPv4Address(data[pos + 12:pos + 16]))
    dst = str(ipaddress.IPv4Address(data[pos + 16:pos + 20]))
    fragment = u16(data, pos + 6)
    proto = data[pos + 9]
    packet.update(src=src, dst=dst, summary=f"{src} → {dst}")
    packet["protocols"].append("IPv4")
    packet["details"]["IPv4"] = {
        "source": src, "destination": dst, "TTL": data[pos + 8],
        "header bytes": size, "total bytes": total, "protocol": proto,
        "identification": u16(data, pos + 4), "fragment offset bytes": (fragment & 8191) * 8,
        "more fragments": bool(fragment & 0x2000),
    }
    if fragment & 8191:  # Continuation fragments do not start with a transport header.
        proto = None
    return proto, pos + size, min(len(data), pos + total)


def ipv6(data, pos, packet):
    if len(data) < pos + 40 or data[pos] >> 4 != 6:
        raise ValueError("truncated or invalid IPv6 header")
    src = str(ipaddress.IPv6Address(data[pos + 8:pos + 24]))
    dst = str(ipaddress.IPv6Address(data[pos + 24:pos + 40]))
    payload_length = u16(data, pos + 4)
    proto = data[pos + 6]
    fields = {"source": src, "destination": dst, "hop limit": data[pos + 7],
              "next header": proto, "payload bytes": payload_length}
    packet.update(src=src, dst=dst, summary=f"{src} → {dst}")
    packet["protocols"].append("IPv6")
    packet["details"]["IPv6"] = fields
    start = pos + 40
    end = min(len(data), start + payload_length)
    while proto in IPV6_OPTIONS or proto == 44:
        if start + 2 > end:
            raise ValueError("truncated IPv6 extension")
        if proto == 44:
            if start + 8 > end:
                raise ValueError("truncated IPv6 fragment header")
            fragment = u16(data, start + 2)
            fields.setdefault("extensions", []).append("Fragment")
            fields["fragment offset bytes"] = fragment & 0xFFF8
            fields["more fragments"] = bool(fragment & 1)
            if fragment & 0xFFF8:
                return None, start + 8, end
            ext_size = 8
        else:
            fields.setdefault("extensions", []).append(IPV6_OPTIONS[proto])
            ext_size = (data[start + 1] + 2) * 4 if proto == 51 else (data[start + 1] + 1) * 8
        if start + ext_size > end:
            raise ValueError("truncated IPv6 extension payload")
        proto, start = data[start], start + ext_size
    return proto, start, end


def http(data, packet):
    # Examine a complete HTTP/1.x start line only, regardless of port number.
    newline = data.find(b"\r\n", 0, 8192)
    if newline < 0:
        return
    first = data[:newline]
    match = HTTP_REQUEST.fullmatch(first)
    if match:
        method, target, version = (part.decode("latin-1") for part in match.groups())
        fields = {"method": method, "target": target, "version": version}
        packet.update(http_method=method, http_target=target)
    else:
        match = HTTP_RESPONSE.fullmatch(first)
        if not match:
            return
        fields = {"version": match[1].decode("ascii"), "status": int(match[2])}
    packet["protocols"].append("HTTP")
    packet["http_line"] = packet["summary"] = first.decode("latin-1")
    packet["details"]["HTTP"] = fields


def tcp(data, pos, end, packet):
    if end - pos < 20:
        raise ValueError("truncated TCP header")
    size = (data[pos + 12] >> 4) * 4
    if size < 20 or pos + size > end:
        raise ValueError("invalid TCP header length")
    sport, dport, seq, ack = struct.unpack_from("!HHII", data, pos)
    mask = ((data[pos + 12] & 1) << 8) | data[pos + 13]
    flags = ",".join(label for bit, label in TCP_FLAGS if mask & bit)
    left = endpoint(packet["src"], sport)
    right = endpoint(packet["dst"], dport)
    flow = " ↔ ".join(sorted((left, right)))
    payload = data[pos + size:end]
    packet.update(sport=sport, dport=dport, flow=flow, tcp_flags=flags, tcp_seq=seq,
                  tcp_ack=ack, payload_offset=pos + size, payload_length=len(payload),
                  summary=f"{left} → {right} [{flags}] {len(payload)} B")
    packet["protocols"].append("TCP")
    packet["details"]["TCP"] = {
        "source port": sport, "destination port": dport, "sequence": seq, "acknowledgment": ack,
        "flags": flags, "window": u16(data, pos + 14), "header bytes": size,
        "captured payload bytes": len(payload),
    }
    http(payload, packet)


def udp(data, pos, end, packet):
    if end - pos < 8:
        raise ValueError("truncated UDP header")
    sport, dport, length = struct.unpack_from("!HHH", data, pos)
    if length < 8:
        raise ValueError("invalid UDP length")
    packet["protocols"].append("UDP")
    packet.update(sport=sport, dport=dport, summary=f"{sport} → {dport} UDP ({length} B)")
    packet["details"]["UDP"] = {
        "source port": sport, "destination port": dport, "datagram bytes": length,
        "captured payload bytes": min(end - pos, length) - 8,
    }


def icmp(data, pos, end, packet, proto):
    if end - pos < 4:
        raise ValueError("truncated ICMP header")
    kind, code = data[pos:pos + 2]
    name = "ICMP" if proto == 1 else "ICMPv6"
    types = {0: "Echo reply", 8: "Echo request"} if proto == 1 else {128: "Echo request", 129: "Echo reply"}
    label = types.get(kind, f"Type {kind}")
    fields = {"type": kind, "code": code, "description": label}
    if kind in types and end - pos >= 8:
        fields["identifier"], fields["sequence"] = struct.unpack_from("!HH", data, pos + 4)
    packet["protocols"].append(name)
    packet["details"][name] = fields
    packet["summary"] = f"{name} {label} (code {code})"


def decode_frame(data, dltype, ts, wire_length=None):
    """Return a JSON-serializable record even for unknown or truncated frames."""
    packet = {
        "ts": ts, "src": "", "dst": "", "sport": None, "dport": None, "protocols": [],
        "length": len(data) if wire_length is None else wire_length, "captured": len(data),
        "summary": "Unrecognized frame", "details": {}, "hex": data.hex(), "flow": "",
        "dltype": dltype,
    }
    try:
        version, position = frame_network(data, dltype, packet)
        if version not in (4, 6):
            return packet
        parser = ipv4 if version == 4 else ipv6
        protocol, pos, end = parser(data, position, packet)
        if protocol == 6:
            tcp(data, pos, end, packet)
        elif protocol == 17:
            udp(data, pos, end, packet)
        elif (version, protocol) in ((4, 1), (6, 58)):
            icmp(data, pos, end, packet, protocol)
    except ValueError as exc:
        packet["details"]["Decode"] = {"note": str(exc)}
        packet["summary"] += f" · {exc}"
    return packet
