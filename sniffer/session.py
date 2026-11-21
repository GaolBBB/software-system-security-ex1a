"""A bounded capture session shared by the local viewer and the acceptance tests."""
import hashlib
import json
import threading
from pathlib import Path

from .capture import capture_live, read_pcap
from .ownership import OwnerTracker

MAX_PACKETS = 4000
MAX_BYTES = 16 * 1024 * 1024
ROW_FIELDS = ("id", "ts", "src", "dst", "sport", "dport", "protocols",
              "length", "summary", "stream", "owners", "http_target")


class Session:
    def __init__(self, source="尚未采集"):
        self.source = source
        self.status = "就绪"
        self.error = ""
        self.rows = []
        self.bytes = 0
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.thread = None
        self.tracker = None
        self.streams = {}
        self.stream_count = 0

    def _assign_stream(self, pkt):
        key = pkt.get("flow")
        if not key:
            return None
        state = self.streams.get(key)
        flags = pkt.get("tcp_flags", "")
        # tcp_flags can be a readable string or a bit mask.
        if isinstance(flags, int):
            syn, ack = bool(flags & 2), bool(flags & 16)
        else:
            syn, ack = "SYN" in flags, "ACK" in flags
        opening = (pkt["src"], pkt["sport"], pkt.get("tcp_seq"))
        # A retransmitted first SYN retains its stream. Reuse starts a new one.
        if state is None or (syn and not ack and state[1] != opening):
            self.stream_count += 1
            state = (self.stream_count, opening if syn and not ack else None)
            self.streams[key] = state
        return state[0]

    def add(self, pkt):
        with self.lock:
            size = len(pkt["hex"]) // 2
            if len(self.rows) >= MAX_PACKETS or self.bytes + size > MAX_BYTES:
                self.stop_event.set()
                raise ValueError("本次会话达到 4000 包或 16 MiB 上限，请导出后开始新会话。")
            pkt["id"] = len(self.rows) + 1
            pkt["stream"] = self._assign_stream(pkt)
            pkt["owners"] = []
            self.rows.append(pkt)
            self.bytes += size

    def run(self, interface, capture_filter):
        self.source = interface
        self.status = "采集中"
        def worker():
            try:
                self.tracker = OwnerTracker()
                self.tracker.start()
                capture_live(interface, self.add, self.stop_event, self.ready,
                             capture_filter=capture_filter)
            except Exception as exc:
                self.error = str(exc)
            finally:
                if self.tracker:
                    self.tracker.stop()
                self.refresh_owners()
                self.status = "已停止"
        self.thread = threading.Thread(target=worker, name="capture", daemon=True)
        self.thread.start()
        for _ in range(100):
            if self.ready.wait(0.05):
                return
            if not self.thread.is_alive():
                raise ValueError(self.error or "抓包启动失败")
        self.stop()
        raise ValueError("网卡打开超时")

    def stop(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(5)
            if self.thread.is_alive():
                raise ValueError("设备仍在停止，请稍后重试")

    def refresh_owners(self):
        if self.tracker is None:
            return
        with self.lock:
            for row in self.rows:
                if row["stream"]:
                    row["owners"] = self.tracker.owners(row)

    def snapshot(self):
        if self.status == "采集中":
            self.refresh_owners()
        with self.lock:
            return dict(source=self.source, status=self.status, error=self.error,
                        owner_warning=self.tracker.last_error if self.tracker else "",
                        bytes=self.bytes, rows=[{k: r.get(k) for k in ROW_FIELDS}
                                                for r in self.rows])

    @classmethod
    def from_pcap(cls, path, label, metadata=None):
        obj = cls(label)
        for pkt in read_pcap(path):
            obj.add(pkt)
        if metadata:
            meta = json.loads(Path(metadata).read_text("utf-8"))
            if meta["sha256"] != hashlib.sha256(Path(path).read_bytes()).hexdigest():
                raise ValueError("样本与进程证据的摘要不一致")
            for key, owners in meta["owners"].items():
                obj.rows[int(key) - 1]["owners"] = owners
        obj.status = "离线"
        return obj
