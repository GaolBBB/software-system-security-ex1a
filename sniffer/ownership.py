"""Attribute local TCP endpoints to processes using corroborated socket samples."""

from dataclasses import dataclass
import ipaddress
import os
import shutil
import subprocess
import threading
import time


def _address(text):
    # BPF packet headers do not carry the interface-zone suffix shown by lsof.
    # Scoped IPv6 addresses can be ambiguous; leave them unattributed.
    if "%" in text:
        raise ValueError("scoped IPv6")
    address = ipaddress.ip_address(text)
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.version == 6 and address.is_link_local:
        raise ValueError("ambiguous link-local IPv6")
    return str(address)


def _endpoint(text):
    ip, port = text.rsplit(":", 1)
    return _address(ip.strip("[]")), int(port)


def _parse_lsof(output):
    """Each entry identifies a directed endpoint, owner and kernel socket."""
    entries = set()
    pid = None
    name = device = inode = ""
    for line in output.splitlines():
        tag, value = line[:1], line[1:]
        if tag == "p":
            pid = int(value) if value.isdigit() else None
            name = ""
        elif tag == "c":
            name = value
        elif tag == "f":
            device = inode = ""
        elif tag == "d":
            device = value
        elif tag == "i":
            inode = value
        elif tag == "n" and "->" in value and pid and name and (device or inode):
            local, peer = value.split("->", 1)
            try:
                entry = (_endpoint(local), _endpoint(peer), pid, name, device, inode)
            except ValueError:
                continue
            entries.add(entry)
    return entries


@dataclass
class _Interval:
    first: float
    last: float
    pid: int
    name: str


class OwnerTracker:
    """Call owners(packet) after a later sample, including after stop().

    Only times bracketed by consecutive observations of the same PID and
    kernel socket identity qualify. A closed/replaced socket or a polling
    failure ends the interval. Packet files do not embed these observations.
    """

    def __init__(self, interval=0.12):
        if interval <= 0:
            raise ValueError("interval must be positive")
        self.interval = interval
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker = None
        self._history = {}
        self._previous = set()
        self._previous_end = 0.0
        self._continuous = {}
        self.last_error = ""

    def start(self):
        if self._worker is not None and self._worker.is_alive():
            return
        with self._lock:
            self._history.clear()
            self._continuous.clear()
            self._previous.clear()
            self._previous_end = 0.0
            self.last_error = ""
        self._stop.clear()
        self._worker = threading.Thread(target=self._poll, name="local-tcp-owners", daemon=True)
        self._worker.start()

    def stop(self):
        self._stop.set()
        if self._worker is not None:
            self._worker.join()

    def _poll(self):
        tool = shutil.which("lsof")
        if not tool and os.path.isfile("/usr/sbin/lsof"):
            tool = "/usr/sbin/lsof"
        if not tool or not hasattr(os, "getuid"):
            self.last_error = "当前系统没有可用的同用户 lsof 进程采样接口。"
            return
        args = [tool, "-nP", "+c", "0", "-a", "-u", str(os.getuid()),
                "-iTCP", "-sTCP:ESTABLISHED", "-Fpcfdin"]
        while not self._stop.is_set():
            beginning = time.time()
            try:
                result = subprocess.run(args, capture_output=True, timeout=2.5,
                                        text=True, errors="replace")
                # lsof exits 1 without diagnostic text when no sockets match.
                if result.returncode and not (result.returncode == 1 and not result.stderr.strip()):
                    raise RuntimeError(result.stderr.strip() or f"lsof exit {result.returncode}")
                current = _parse_lsof(result.stdout)
                self.last_error = ""
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                current = set()
                self.last_error = str(exc)
            self._record(current, beginning, time.time())
            self._stop.wait(self.interval)

    def _record(self, current, beginning, end):
        with self._lock:
            continuing = {}
            gap = beginning - self._previous_end
            if 0 <= gap <= max(1.0, self.interval * 4) and end >= beginning:
                for entry in self._previous & current:
                    source, target, pid, name, _, _ = entry
                    span = self._continuous.get(entry)
                    if span is None:
                        span = _Interval(self._previous_end, beginning, pid, name)
                        self._history.setdefault((source, target), []).append(span)
                    else:
                        span.last = beginning
                    continuing[entry] = span
            self._previous = current
            self._previous_end = end
            self._continuous = continuing

    def owners(self, packet):
        if "TCP" not in packet.get("protocols", ()):
            return []
        try:
            src = (_address(packet["src"]), int(packet["sport"]))
            dst = (_address(packet["dst"]), int(packet["dport"]))
            timestamp = float(packet["ts"])
        except (KeyError, TypeError, ValueError):
            return []
        result = []
        with self._lock:
            for endpoints, side in (((src, dst), "src"), ((dst, src), "dst")):
                for span in self._history.get(endpoints, ()):
                    if span.first <= timestamp <= span.last:
                        result.append({"pid": span.pid, "name": span.name, "side": side})
        return sorted(result, key=lambda item: (item["side"], item["pid"]))
