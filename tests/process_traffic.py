"""Create three known simultaneous local TCP flows for PID attribution tests."""

import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import multiprocessing
import os
from pathlib import Path
import socket
import threading
import time


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = self.path.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class IPv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def _request(client, path):
    client.request("GET", path)
    response = client.getresponse()
    if response.status != 200 or response.read() != path.encode("ascii"):
        raise RuntimeError("local HTTP exchange failed")


def _client(label, hosts, port, channel, finish):
    with ExitStack() as resources:
        clients = []
        flows = []
        for index, host in enumerate(hosts, start=1):
            connection = HTTPConnection(host, port, timeout=4)
            resources.callback(connection.close)
            path = f"/lab1a/process-{label}/{index}"
            _request(connection, path)
            clients.append((connection, path))
            flows.append({"label": label, "pid": os.getpid(), "address": host,
                          "client_port": connection.sock.getsockname()[1], "server_port": port,
                          "path": path})
        channel.send(flows)
        channel.close()
        while not finish.wait(0.24):
            for connection, path in clients:
                _request(connection, path)


def _short_request(port):
    connection = HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        connection.connect()
        local = connection.sock.getsockname()[1]
        path = "/lab1a/process-short"
        t0 = time.time()
        _request(connection, path)
    finally:
        connection.close()
    return {"pid": os.getpid(), "address": "127.0.0.1", "client_port": local,
            "server_port": port, "path": path, "duration_ms": round((time.time() - t0) * 1000, 2)}


def _publish(result, filename):
    if filename:
        path = Path(filename)
        tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hold", type=float, default=4, help="seconds to keep all flows active")
    parser.add_argument("--port", type=int, default=0, help="shared IPv4/IPv6 server port (0 = choose)")
    parser.add_argument("--wait", action="store_true", help="wait for Enter after reporting port")
    parser.add_argument("--json", type=Path, help="write expected PIDs, client ports and paths")
    args = parser.parse_args()
    if not (0 <= args.port <= 65535 and args.hold >= 0):
        parser.error("provide a valid TCP port and a nonnegative hold time")
    ctx = multiprocessing.get_context("spawn")
    finish = ctx.Event()
    with ExitStack() as resources:
        v4 = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", args.port), Handler))
        port = v4.server_port
        v6 = resources.enter_context(IPv6Server(("::1", port), Handler))
        for server in (v4, v6):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            resources.callback(thread.join)
            resources.callback(server.shutdown)
        print("READY " + json.dumps({"port": port, "server_pid": os.getpid()}), flush=True)
        if args.wait:
            input()
        jobs = []
        flows = []
        try:
            for label, hosts in (("A", ("127.0.0.1", "::1")), ("B", ("127.0.0.1",))):
                receive, send = ctx.Pipe(duplex=False)
                with receive, send:
                    process = ctx.Process(target=_client, args=(label, hosts, port, send, finish))
                    process.start()
                    jobs.append(process)
                    if not receive.poll(8):
                        raise RuntimeError(f"client {label} did not start")
                    flows.extend(receive.recv())
            result = {"server_pid": os.getpid(), "server_port": port, "flows": flows,
                      "short": _short_request(port)}
            _publish(result, args.json)
            print("EXPECTED " + json.dumps(result), flush=True)
            time.sleep(args.hold)
        finally:
            finish.set()
            for process in jobs:
                process.join(6)
                if process.is_alive():
                    process.terminate()
                    process.join()
        if any(process.exitcode != 0 for process in jobs):
            raise RuntimeError("client exited abnormally")


if __name__ == "__main__":
    main()
