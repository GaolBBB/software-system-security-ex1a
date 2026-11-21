"""Passive live acquisition via libpcap/Npcap and classic PCAP file I/O."""

import ctypes as C
import ctypes.util
from functools import lru_cache
import math
import os
from pathlib import Path
import struct
import sys
import tempfile

from .protocol import decode_frame


SNAPLEN = 262144
MAX_RECORD = 4 * 1024 * 1024
ERROR_BUFFER_SIZE = 256
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class CaptureError(RuntimeError):
    pass


class Timeval(C.Structure):
    _fields_ = [("seconds", C.c_long),
                ("microseconds", C.c_int if sys.platform == "darwin" else C.c_long)]


class PacketHeader(C.Structure):
    _fields_ = [("timestamp", Timeval), ("captured", C.c_uint32), ("wire", C.c_uint32)]


class Device(C.Structure):
    pass


Device._fields_ = [
    ("next", C.POINTER(Device)), ("name", C.c_char_p), ("description", C.c_char_p),
    ("addresses", C.c_void_p), ("flags", C.c_uint32),
]


class BpfProgram(C.Structure):
    _fields_ = [("length", C.c_uint), ("instructions", C.c_void_p)]


def message(raw):
    return (raw or b"unknown libpcap error").decode(errors="replace")


@lru_cache(maxsize=1)
def _library():
    if os.name == "nt":
        library_name = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap" / "wpcap.dll"
    else:
        library_name = ctypes.util.find_library("pcap")
    if not library_name:
        raise CaptureError("找不到系统 libpcap。Windows 请安装 Npcap；离线 PCAP 可直接读取。")
    try:
        lib = C.CDLL(str(library_name))
    except OSError as exc:
        raise CaptureError(f"无法加载抓包库 {library_name}: {exc}") from exc
    ptr = C.c_void_p
    signatures = {
        "pcap_create": (ptr, [C.c_char_p, C.c_char_p]),
        "pcap_set_snaplen": (C.c_int, [ptr, C.c_int]),
        "pcap_set_promisc": (C.c_int, [ptr, C.c_int]),
        "pcap_set_timeout": (C.c_int, [ptr, C.c_int]),
        "pcap_activate": (C.c_int, [ptr]),
        "pcap_setnonblock": (C.c_int, [ptr, C.c_int, C.c_char_p]),
        "pcap_geterr": (C.c_char_p, [ptr]),
        "pcap_datalink": (C.c_int, [ptr]),
        "pcap_next_ex": (C.c_int, [ptr, C.POINTER(C.POINTER(PacketHeader)), C.POINTER(ptr)]),
        "pcap_close": (None, [ptr]),
        "pcap_findalldevs": (C.c_int, [C.POINTER(C.POINTER(Device)), C.c_char_p]),
        "pcap_freealldevs": (None, [C.POINTER(Device)]),
        "pcap_compile": (C.c_int, [ptr, C.POINTER(BpfProgram), C.c_char_p, C.c_int, C.c_uint32]),
        "pcap_setfilter": (C.c_int, [ptr, C.POINTER(BpfProgram)]),
        "pcap_freecode": (None, [C.POINTER(BpfProgram)]),
    }
    if hasattr(lib, "pcap_set_immediate_mode"):
        signatures["pcap_set_immediate_mode"] = (C.c_int, [ptr, C.c_int])
    for name, (rtype, args) in signatures.items():
        routine = getattr(lib, name)
        routine.argtypes = args
        routine.restype = rtype
    return lib


def interfaces():
    lib = _library()
    result = C.POINTER(Device)()
    err = C.create_string_buffer(ERROR_BUFFER_SIZE)
    if lib.pcap_findalldevs(C.byref(result), err) < 0:
        raise CaptureError(message(err.value))
    try:
        names = []
        current = result
        while current:
            device = current.contents
            if device.name:
                names.append(os.fsdecode(device.name))
            current = device.next
        return names
    finally:
        if result:
            lib.pcap_freealldevs(result)


def capture_live(interface, on_packet, stop_event, ready_event, capture_filter=None):
    """Capture until stop_event is set, emitting decoded records on this thread.

    ready_event signals successful activation *after* any BPF filter has been
    installed. The caller owns the thread and handles CaptureError on failure.
    """
    lib = _library()
    err = C.create_string_buffer(ERROR_BUFFER_SIZE)
    handle = lib.pcap_create(os.fsencode(interface), err)
    if not handle:
        raise CaptureError(message(err.value))
    try:
        setters = [(lib.pcap_set_snaplen, SNAPLEN), (lib.pcap_set_promisc, 0),
                   (lib.pcap_set_timeout, 50)]
        if hasattr(lib, "pcap_set_immediate_mode"):
            setters.append((lib.pcap_set_immediate_mode, 1))
        for setter, argument in setters:
            if setter(handle, argument) < 0:
                raise CaptureError(message(lib.pcap_geterr(handle)))
        if lib.pcap_activate(handle) < 0:
            raise CaptureError(message(lib.pcap_geterr(handle)))
        dltype = lib.pcap_datalink(handle)
        if dltype < 0:
            raise CaptureError(message(lib.pcap_geterr(handle)))
        if capture_filter:
            program = BpfProgram()
            if lib.pcap_compile(handle, C.byref(program), capture_filter.encode(), 1, 0xFFFFFFFF) < 0:
                raise CaptureError(message(lib.pcap_geterr(handle)))
            try:
                if lib.pcap_setfilter(handle, C.byref(program)) < 0:
                    raise CaptureError(message(lib.pcap_geterr(handle)))
            finally:
                lib.pcap_freecode(C.byref(program))
        if lib.pcap_setnonblock(handle, 1, err) < 0:
            raise CaptureError(message(err.value))
        header = C.POINTER(PacketHeader)()
        octets = C.c_void_p()
        ready_event.set()
        while not stop_event.is_set():
            status = lib.pcap_next_ex(handle, C.byref(header), C.byref(octets))
            if status == 0:
                stop_event.wait(0.015)
                continue
            if status < 0:
                raise CaptureError(message(lib.pcap_geterr(handle)))
            info = header.contents
            timestamp = info.timestamp.seconds + info.timestamp.microseconds / 1_000_000
            frame = C.string_at(octets, info.captured)
            on_packet(decode_frame(frame, dltype, timestamp, info.wire))
    finally:
        lib.pcap_close(handle)


def read_pcap(path):
    """Iterate classic PCAP (little/big endian, microsecond/nanosecond).

    Supports offline analysis without loading a system capture library.
    """
    with open(path, "rb") as source:
        global_header = source.read(24)
        if len(global_header) != 24 or global_header[:4] not in MAGIC:
            raise CaptureError("需要 classic PCAP 格式（.pcap）；请将其他格式转换后再导入。")
        order, precision = MAGIC[global_header[:4]]
        major, minor, _, _, snaplen, kind = struct.unpack(order + "HHiIII", global_header[4:])
        if (major, minor) != (2, 4) or not snaplen:
            raise CaptureError("PCAP 版本或快照长度无效。")
        dltype = kind & 0xFFFF
        header = struct.Struct(order + "IIII")
        while True:
            raw = source.read(header.size)
            if not raw:
                break
            if len(raw) != header.size:
                raise CaptureError("PCAP 最后一条记录头不完整。")
            sec, fraction, captured, wire = header.unpack(raw)
            if captured > min(snaplen, MAX_RECORD, wire) or fraction >= precision:
                raise CaptureError("PCAP 记录的时间戳或长度无效。")
            data = source.read(captured)
            if len(data) != captured:
                raise CaptureError("PCAP 数据帧不完整。")
            yield decode_frame(data, dltype, sec + fraction / precision, wire)


def write_pcap(path, packets):
    """Atomically save records from a single link type, preserving frame bytes."""
    destination = Path(path)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".pcap-", delete=False) as output:
            temp_path = Path(output.name)
            dlt = None
            snaplen = SNAPLEN
            output.write(bytes(24))
            for packet in packets:
                # On macOS, Linux and Windows DLT_RAW 12 maps to LINKTYPE_RAW 101 on disk.
                kind = packet["dltype"]
                kind = 101 if kind == 12 else kind
                if dlt is not None and kind != dlt:
                    raise CaptureError("classic PCAP 只能保存同一种链路类型。")
                dlt = kind
                raw = bytes.fromhex(packet["hex"])
                wire = int(packet["length"])
                if len(raw) > min(wire, MAX_RECORD) or wire > 0xFFFFFFFF:
                    raise CaptureError("待保存帧的长度无效。")
                ts = float(packet["ts"])
                if not math.isfinite(ts) or ts < 0:
                    raise CaptureError("待保存帧的时间戳无效。")
                seconds, micros = divmod(round(ts * 1_000_000), 1_000_000)
                if seconds > 0xFFFFFFFF:
                    raise CaptureError("时间戳超出 classic PCAP 表示范围。")
                snaplen = max(snaplen, len(raw))
                output.write(struct.pack("<IIII", seconds, micros, len(raw), wire))
                output.write(raw)
            output.seek(0)
            output.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                     snaplen, 1 if dlt is None else dlt))
        os.replace(temp_path, destination)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()
