"""Cross-check the application's decoded HTTP requests with the Wireshark plug-in."""

import argparse
import hashlib
from collections import defaultdict
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sniffer.session import Session


def endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def analyzer_records(pcap):
    rows, tcp_frames = [], {}
    session = Session.from_pcap(pcap, pcap.name)
    for packet in session.rows:
        frame = packet["id"]
        if packet["stream"] is not None:
            tcp_frames[frame] = packet["stream"]
        if packet.get("http_method"):
            rows.append({
                "frame": frame, "method": packet["http_method"],
                "target": packet["http_target"],
                "client": endpoint(packet["src"], packet["sport"]),
                "server": endpoint(packet["dst"], packet["dport"]),
                "flow": packet["stream"],
            })
    return rows, tcp_frames


def plugin_records(pcap, tshark, ports):
    plugin = Path(__file__).with_name("lab_http_flow.lua")
    command = [tshark, "-n", "-X", f"lua_script:{plugin}", "-r", str(pcap)]
    for port in ports:
        command.extend(["-d", f"tcp.port=={port},http"])
    command.extend(["-Y", "tcp", "-T", "json"])
    fields = ("frame.number", "tcp.stream", "labhttp.stream", "labhttp.method", "labhttp.target",
              "labhttp.client", "labhttp.server", "labhttp.source")
    for field in fields:
        command.extend(["-e", field])
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    if result.returncode or "Lua Error" in result.stderr or "Lua: Error" in result.stderr:
        raise ValueError(f"TShark plug-in failed: {result.stderr.strip()}")
    rows, tcp_frames = [], {}
    for record in json.loads(result.stdout):
        layer = record["_source"]["layers"]
        frame = int(layer["frame.number"][0])
        tcp_frames[frame] = int(layer["tcp.stream"][0])
        if "labhttp.method" not in layer:
            continue
        names = ("stream", "method", "target", "client", "server", "source")
        values = [layer["labhttp." + name] for name in names]
        if len({len(values_for_field) for values_for_field in values}) != 1:
            raise ValueError(f"Incomplete plug-in record: {layer}")
        for fields_for_request in zip(*values):
            row = dict(zip(names, fields_for_request))
            row["frame"] = frame
            row["stream"] = int(row["stream"])
            if row["stream"] != tcp_frames[frame]:
                raise ValueError(f"Plug-in stream differs from native tcp.stream in frame {frame}")
            rows.append(row)
    return rows, tcp_frames


def compare(pcap, tshark, ports):
    actual, app_frames = analyzer_records(pcap)
    reference, ws_frames = plugin_records(pcap, tshark, ports)
    if app_frames.keys() != ws_frames.keys():
        delta = sorted(app_frames.keys() ^ ws_frames.keys())
        raise ValueError(f"TCP frame membership differs in frames {delta[:20]}")
    if not actual and not reference:
        raise ValueError("No HTTP requests found; use a capture containing the test requests.")
    if len(actual) != len(reference):
        raise ValueError(f"HTTP request count differs: application {len(actual)}, "
                         f"Wireshark plug-in {len(reference)}.")
    flows = defaultdict(set)
    streams = defaultdict(set)
    for app, ws in zip(actual, reference):
        for field in ("frame", "method", "target", "client", "server"):
            if app[field] != ws[field]:
                raise ValueError(f"Frame {app['frame']} field {field}: "
                                 f"{app[field]!r} differs from {ws[field]!r}")
    for frame, app_stream in app_frames.items():
        ws_stream = ws_frames[frame]
        flows[app_stream].add(ws_stream)
        streams[ws_stream].add(app_stream)
    if any(len(values) != 1 for values in list(flows.values()) + list(streams.values())):
        raise ValueError("TCP packets have different connection partitions.")
    version = subprocess.check_output([tshark, "--version"], text=True).splitlines()[0]
    return {"pcap": pcap.name, "sha256": hashlib.sha256(pcap.read_bytes()).hexdigest(),
            "tshark": version, "tcp_frames": len(app_frames), "tcp_streams": len(flows),
            "http_requests": len(actual), "request_flows": len({r["flow"] for r in actual}),
            "stream_mapping": {str(ours): next(iter(theirs)) for ours, theirs in flows.items()},
            "matches": reference}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--tshark", default="tshark", help="path to the TShark executable")
    parser.add_argument("--port", action="append", type=int, default=[],
                        help="decode a dynamic TCP server port as HTTP (repeatable)")
    args = parser.parse_args()
    try:
        report = compare(args.pcap, args.tshark, args.port)
    except (OSError, ValueError, KeyError, IndexError) as error:
        parser.exit(1, f"ERROR: {error}\n")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
