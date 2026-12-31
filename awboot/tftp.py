"""RFC 1350 / RFC 2348 (blksize/tsize) read-only TFTP server for awboot chainloaders."""
from __future__ import annotations

import logging
import socket
import struct
import threading
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

logger = logging.getLogger("awboot.tftp")

OP_RRQ = 1
OP_WRQ = 2
OP_DATA = 3
OP_ACK = 4
OP_ERROR = 5
OP_OACK = 6


def _error_pkt(code: int, message: str) -> bytes:
    return struct.pack("!HH", OP_ERROR, code) + message.encode("ascii", errors="ignore") + b"\x00"


def _parse_rrq(pkt: bytes) -> Optional[Tuple[str, str, Dict[str, str]]]:
    if len(pkt) < 4:
        return None
    op = struct.unpack("!H", pkt[:2])[0]
    if op != OP_RRQ:
        return None
    parts = pkt[2:].split(b"\x00")
    if len(parts) < 2:
        return None
    filename = parts[0].decode("ascii", errors="ignore").lstrip("/")
    mode = parts[1].decode("ascii", errors="ignore").lower()
    options: Dict[str, str] = {}
    i = 2
    while i + 1 < len(parts):
        k = parts[i].decode("ascii", errors="ignore").lower()
        v = parts[i + 1].decode("ascii", errors="ignore")
        if k:
            options[k] = v
        i += 2
    return filename, mode, options


class TFTPServer:
    """Minimal, path-jailed, read-only TFTP UDP server with RFC 2348 blksize/tsize."""

    def __init__(
        self,
        root_dir: Path | str,
        *,
        bind_host: str = "0.0.0.0",
        port: int = 69,
        on_event: Optional[Callable[[str, str, Dict[str, object]], None]] = None,
    ):
        self.root_dir = Path(root_dir).resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.bind_host = bind_host
        self.port = port
        self.on_event = on_event
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _resolve_safe(self, filename: str) -> Optional[Path]:
        if not filename or ".." in filename or "\\" in filename:
            return None
        candidate = (self.root_dir / filename).resolve()
        try:
            candidate.relative_to(self.root_dir)
        except ValueError:
            return None
        if not candidate.is_file():
            return None
        return candidate

    def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.port))
        sock.settimeout(0.5)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="awboot-tftp", daemon=True)
        self._thread.start()
        return self.port

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                pkt, addr = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            op = struct.unpack("!H", pkt[:2])[0] if len(pkt) >= 2 else 0
            if op == OP_WRQ:
                self._sock.sendto(_error_pkt(2, "read-only TFTP server"), addr)
                continue
            parsed = _parse_rrq(pkt)
            if not parsed:
                continue
            filename, _mode, options = parsed
            threading.Thread(
                target=self._serve_file,
                args=(filename, options, addr),
                daemon=True,
            ).start()

    def _serve_file(self, filename: str, options: Dict[str, str], addr: Tuple[str, int]) -> None:
        xfer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        xfer.settimeout(3.0)
        try:
            target = self._resolve_safe(filename)
            if target is None:
                xfer.sendto(_error_pkt(1, f"file not found: {filename}"), addr)
                return
            data = target.read_bytes()
            blksize = 512
            oack_parts = bytearray()
            if "blksize" in options:
                try:
                    req_blk = int(options["blksize"])
                    if 8 <= req_blk <= 65464:
                        blksize = req_blk
                        oack_parts += b"blksize\x00" + str(blksize).encode("ascii") + b"\x00"
                except ValueError:
                    pass
            if "tsize" in options:
                oack_parts += b"tsize\x00" + str(len(data)).encode("ascii") + b"\x00"

            if oack_parts:
                oack_pkt = struct.pack("!H", OP_OACK) + bytes(oack_parts)
                oack_acked = False
                for _attempt in range(3):
                    xfer.sendto(oack_pkt, addr)
                    try:
                        ack, peer = xfer.recvfrom(512)
                        if peer != addr:
                            continue
                        if len(ack) >= 4 and struct.unpack("!HH", ack[:4]) == (OP_ACK, 0):
                            oack_acked = True
                            break
                    except socket.timeout:
                        continue
                if not oack_acked:
                    return

            block = 1
            offset = 0
            while True:
                chunk = data[offset : offset + blksize]
                pkt = struct.pack("!HH", OP_DATA, block & 0xFFFF) + chunk
                acked = False
                for _attempt in range(3):
                    xfer.sendto(pkt, addr)
                    try:
                        ack, peer = xfer.recvfrom(512)
                        if peer != addr:
                            continue
                        if len(ack) >= 4 and struct.unpack("!HH", ack[:4]) == (OP_ACK, block & 0xFFFF):
                            acked = True
                            break
                    except socket.timeout:
                        continue
                if not acked:
                    return
                offset += len(chunk)
                block += 1
                if len(chunk) < blksize:
                    break
            if self.on_event:
                self.on_event("-", "tftp_served", {"file": filename, "bytes": len(data), "peer": addr[0]})
        except OSError:
            return
        finally:
            xfer.close()

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)
