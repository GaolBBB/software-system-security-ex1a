"""Verify the normal application API against owned IPv4/IPv6 loopback traffic on macOS."""
import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sniffer.capture import read_pcap


def launch(stack, *args):
    proc = subprocess.Popen([sys.executable, "-u", *map(str, args)], cwd=ROOT,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    def cleanup():
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=8)
    stack.callback(cleanup)
    return proc


def run(folder):
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / "loopback.pcap"
    if any((folder / n).exists() for n in ("loopback.pcap", "loopback.json", "acceptance.json")):
        raise ValueError("Choose an empty output directory")
    with ExitStack() as jobs:
        web = launch(jobs, "app.py", "--no-browser", "--port", "0")
        base = web.stdout.readline().strip().rstrip("/")
        def api(path, data=None, raw=False):
            req = urllib.request.Request(base + "/api/" + path, data=data,
                                         headers={"X-Workbench": "1"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                payload = resp.read()
            return payload if raw else json.loads(payload)
        assert "lo0" in api("interfaces")
        basic = launch(jobs, "tests/loopback_traffic.py", "--wait")
        ports = [re.search(r"HTTP=(\d+) UDP=(\d+) MARK=(\w+)", basic.stdout.readline()).groups()
                 for _ in range(2)]
        workload = launch(jobs, "tests/process_traffic.py", "--hold", "2", "--wait")
        ready = json.loads(workload.stdout.readline().split(" ", 1)[1])
        terms = [f"((tcp port {t}) or (udp port {u}))" for t, u, _ in ports]
        mark = ports[0][2]
        terms += [f"tcp port {ready['port']}", f"(icmp and icmp[36:4] = 0x{mark})",
                  f"(icmp6 and ip6[76:4] = 0x{mark})"]
        expr = ("((src host 127.0.0.1 and dst host 127.0.0.1) or "
                "(src host ::1 and dst host ::1)) and (" + " or ".join(terms) + ")")
        api("start", json.dumps({"interface": "lo0", "filter": expr}).encode())
        first, _ = basic.communicate(input="\n", timeout=12)
        assert basic.returncode == 0 and first.count("PASS ") == 6, first
        second, _ = workload.communicate(input="\n", timeout=14)
        assert workload.returncode == 0, second
        expected = json.loads(next(line[9:] for line in second.splitlines()
                                   if line.startswith("EXPECTED ")))
        time.sleep(0.25)
        api("stop", b"")
        snap = api("state")
        rows = snap["rows"]
        assert not snap["error"] and snap["status"] == "已停止", snap["error"]
        archive.write_bytes(api("export", raw=True))
        frames = list(read_pcap(archive))
        assert len(frames) == len(rows)
        assert all(r["src"] == r["dst"] and r["src"] in ("127.0.0.1", "::1") for r in rows)
        counts = Counter(p for r in rows for p in r["protocols"])
        for key in ("IPv4", "IPv6", "TCP", "UDP", "ICMP", "ICMPv6", "HTTP"):
            assert counts[key] > 0, key
        assert counts["ICMP"] == counts["ICMPv6"] == 2
        for r, p in zip(rows, frames):
            assert r["summary"] == p["summary"] and r["length"] == p["length"]
        marker = re.search(r"GET /lab1a/(\w+)", first)[1]
        for host in ("127.0.0.1", "::1"):
            assert any(r["src"] == host and r["http_target"] == "/lab1a/" + marker for r in rows)
            assert any(r["src"] == host and "UDP" in r["protocols"] and
                       ("lab1a-udp-" + marker).encode() in bytes.fromhex(p["hex"])
                       for r, p in zip(rows, frames))
        results = []
        for f in expected["flows"]:
            packets = [r for r in rows if r["src"] == f["address"] and
                       {r["sport"], r["dport"]} == {f["client_port"], f["server_port"]}]
            streams = {r["stream"] for r in packets}
            assert len(streams) == 1 and None not in streams
            assert {r["sport"] for r in packets} == {f["client_port"], f["server_port"]}
            assert any(r["http_target"] == f["path"] for r in packets)
            endpoint_hits = 0
            for r in packets:
                for owner in r["owners"]:
                    port = r["sport"] if owner["side"] == "src" else r["dport"]
                    intended = f["pid"] if port == f["client_port"] else expected["server_pid"]
                    assert owner["pid"] == intended, (r, intended)
                    endpoint_hits += int(owner["pid"] == f["pid"])
            assert endpoint_hits > 0, f
            results.append(dict(f, stream=streams.pop(), packets=len(packets),
                                client_confirmed_packets=endpoint_hits))
        assert len({f["stream"] for f in results}) == 3
        short = expected["short"]
        short_rows = [r for r in rows if r["src"] == short["address"] and
                      {r["sport"], r["dport"]} == {short["client_port"],short["server_port"]}]
        assert short_rows and all(o["pid"] == short["pid"] for r in short_rows for o in r["owners"])
        sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        owners = {r["id"]: r["owners"] for r in rows if r["owners"]}
        (folder/"loopback.json").write_text(json.dumps({"sha256": sha, "owners": owners},
                                               ensure_ascii=False, indent=1), encoding="utf-8")
        report = dict(sha256=sha, packets=len(rows), counts=dict(counts), wire_bytes=snap["bytes"],
                      tcp_streams=len({r["stream"] for r in rows if r["stream"]}),
                      http_requests=sum(bool(r["http_target"]) for r in rows),
                      marker=marker, capture_filter=expr, flows=results, server_pid=expected["server_pid"],
                      short=dict(short, packets=len(short_rows), confirmed=sum(bool(r["owners"]) for r in short_rows)))
        (folder/"acceptance.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
        api("import", archive.read_bytes())
        offline = api("state")
        assert len(offline["rows"]) == len(rows) and not any(r["owners"] for r in offline["rows"])
        print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    run(parser.parse_args().out)
