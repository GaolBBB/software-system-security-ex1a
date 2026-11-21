"""Generate identifiable HTTP, UDP and ICMP traffic on macOS loopback.

Run with --wait to print the ports before starting capture. All socket
endpoints are loopback addresses. A successful run verifies the exchanges
at the endpoints, independently of the sniffer being tested.
"""

import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from secrets import token_hex
import socket
import subprocess
from threading import Thread


class EchoPath(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.path.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class IPv6Server(HTTPServer):
    address_family = socket.AF_INET6


def check_exchanges(address, http_port, udp_receiver, marker, ping):
    path = f"/lab1a/{marker}"
    client = HTTPConnection(address, http_port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        if response.status != 200 or response.read() != path.encode("ascii"):
            raise RuntimeError(f"HTTP response mismatch on {address}")
    finally:
        client.close()
    print(f"PASS HTTP {address} port={http_port} GET {path}")

    data = f"lab1a-udp-{marker}".encode("ascii")
    with socket.socket(udp_receiver.family, socket.SOCK_DGRAM) as sender:
        sender.bind((address, 0))
        sender.settimeout(5)
        sender.sendto(data, udp_receiver.getsockname())
        received, peer = udp_receiver.recvfrom(512)
        if peer != sender.getsockname() or received != data:
            raise RuntimeError(f"UDP request mismatch on {address}")
        udp_receiver.sendto(received, peer)
        echoed, peer = sender.recvfrom(512)
        if peer != udp_receiver.getsockname() or echoed != data:
            raise RuntimeError(f"UDP response mismatch on {address}")
    print(f"PASS UDP {address} port={udp_receiver.getsockname()[1]} echo={data.decode()}")

    subprocess.run([ping, "-c", "1", "-s", "56", "-p", marker, address], stdout=subprocess.DEVNULL,
                   check=True, timeout=5)
    print(f"PASS {'ICMPv6' if ':' in address else 'ICMP'} echo {address}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wait", action="store_true",
                        help="wait for Enter after printing the test ports")
    args = parser.parse_args()
    marker = token_hex(4)
    targets = (("127.0.0.1", HTTPServer, "/sbin/ping"),
               ("::1", IPv6Server, "/sbin/ping6"))
    with ExitStack() as resources:
        fixtures = []
        for address, server_type, ping in targets:
            server = resources.enter_context(server_type((address, 0), EchoPath))
            udp = resources.enter_context(socket.socket(server.address_family, socket.SOCK_DGRAM))
            udp.bind((address, 0))
            udp.settimeout(5)
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            resources.callback(worker.join)
            resources.callback(server.shutdown)
            fixtures.append((address, server.server_port, udp, marker, ping))
            print(f"READY {address} HTTP={server.server_port} UDP={udp.getsockname()[1]} MARK={marker}",
                  flush=True)
        if args.wait:
            input("Start capture on lo0, then press Enter.\n")
        for fixture in fixtures:
            check_exchanges(*fixture)


if __name__ == "__main__":
    main()
