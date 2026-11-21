"""Local packet analysis workbench. Run with python3 app.py."""
import argparse
import json
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from sniffer.capture import interfaces, write_pcap
from sniffer.session import Session, MAX_BYTES

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "samples" / "loopback.pcap"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/filters.js": ("filters.js", "text/javascript; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8")}


class Workbench(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port):
        super().__init__(("127.0.0.1", port), Handler)
        self.session = Session()
        self.change = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, data, mime="application/json", code=200, filename=None):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
        if filename:
            self.send_header("Content-Disposition", 'attachment; filename="' + filename + '"')
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, code=200):
        self.respond(json.dumps(obj, ensure_ascii=False).encode(), code=code)

    def local_request(self):
        addr = "127.0.0.1:" + str(self.server.server_port)
        if self.headers.get("Host") != addr:
            self.send_json({"error": "仅接受本机请求"}, 403)
            return False
        if self.command == "POST" and (self.headers.get("X-Workbench") != "1" or
                self.headers.get("Origin", "http://" + addr) != "http://" + addr):
            self.send_json({"error": "请求来源不匹配"}, 403)
            return False
        return True

    def do_GET(self):
        if not self.local_request():
            return
        route = urlsplit(self.path).path
        try:
            session = self.server.session
            if route in STATIC:
                filename, mime = STATIC[route]
                self.respond((ROOT / "web" / filename).read_bytes(), mime)
            elif route == "/api/interfaces":
                self.send_json(interfaces())
            elif route == "/api/state":
                self.send_json(session.snapshot())
            elif route.startswith("/api/packet/"):
                i = int(route.split("/")[-1])
                with session.lock:
                    if not 1 <= i <= len(session.rows):
                        raise ValueError("未找到此数据包")
                    self.send_json(session.rows[i - 1])
            elif route == "/api/export":
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "capture.pcap"
                    with session.lock:
                        if not session.rows:
                            raise ValueError("没有可导出的数据包")
                        write_pcap(path, session.rows)
                    self.respond(path.read_bytes(), "application/octet-stream",
                                 filename="capture.pcap")
            else:
                self.send_json({"error": "路径不存在"}, 404)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:
            self.send_json({"error": str(exc)}, 400)

    def do_POST(self):
        if not self.local_request():
            return
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 <= n <= MAX_BYTES + 100000:
                raise ValueError("文件过大")
            body = self.rfile.read(n)
            route = urlsplit(self.path).path
            with self.server.change:
                self.mutate(route, body)
            self.send_json({"ok": True})
        except Exception as exc:
            self.send_json({"error": str(exc)}, 400)

    def mutate(self, route, body):
        previous = self.server.session
        if route == "/api/stop":
            previous.stop()
            return
        if previous.status == "采集中":
            raise ValueError("请先停止当前采集")
        if route == "/api/start":
            opts = json.loads(body)
            interface = opts["interface"]
            if interface not in interfaces():
                raise ValueError("请选择可用网卡")
            control_port = self.server.server_port
            guard = f"not (tcp port {control_port} and host 127.0.0.1)"
            expr = opts.get("filter", "").strip()
            current = Session()
            current.run(interface, f"({expr}) and ({guard})" if expr else guard)
        elif route == "/api/sample":
            current = Session.from_pcap(SAMPLE, "本机验收样本", SAMPLE.with_suffix(".json"))
        elif route == "/api/import":
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "capture.pcap"
                path.write_bytes(body)
                current = Session.from_pcap(path, "导入的 PCAP")
        else:
            raise ValueError("未知操作")
        self.server.session = current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    with Workbench(args.port) as srv:
        url = f"http://127.0.0.1:{srv.server_port}/"
        print(url, flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.session.stop()


if __name__ == "__main__":
    main()
