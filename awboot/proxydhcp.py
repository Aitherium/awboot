"""RFC 2131 / PXE 2.1 ProxyDHCP responder (UDP 4011 / 67) for x86_64 and aarch64 UEFI PXE/HTTP Boot.

Does NOT hand out IP leases (yiaddr = 0.0.0.0) so it safely coexists with any
router or existing DHCP server on the LAN.
"""
from __future__ import annotations

import logging
import socket
import struct
import threading
from typing import Callable, Dict, Optional

from .models import (
    ARCH_BY_PXE_CODE,
    HTTP_BOOT_ARCH_CODES,
    Arch,
    normalize_mac,
)

logger = logging.getLogger("awboot.proxydhcp")

DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
BOOTREQUEST = 1
BOOTREPLY = 2
DHCPDISCOVER = 1
DHCPOFFER = 2
DHCPREQUEST = 3
DHCPACK = 5


def parse_dhcp_options(data: bytes) -> Dict[int, bytes]:
    opts: Dict[int, bytes] = {}
    i = 0
    n = len(data)
    while i < n:
        code = data[i]
        i += 1
        if code == 0:
            continue
        if code == 255:
            break
        if i >= n:
            break
        length = data[i]
        i += 1
        opts[code] = data[i : i + length]
        i += length
    return opts


def parse_pxe_packet(pkt: bytes) -> Optional[Dict[str, object]]:
    """Parse a DHCP/PXE request packet; return None if not a valid PXE/HTTPClient request."""
    if len(pkt) < 240:
        return None
    op, htype, hlen, hops = struct.unpack("!BBBB", pkt[0:4])
    if op != BOOTREQUEST or hlen != 6:
        return None
    if pkt[236:240] != DHCP_MAGIC_COOKIE:
        return None
    xid = pkt[4:8]
    flags = struct.unpack("!H", pkt[10:12])[0]
    chaddr = pkt[28:34]
    mac = normalize_mac(chaddr.hex())
    opts = parse_dhcp_options(pkt[240:])
    opt53 = opts.get(53, b"")
    msg_type = opt53[0] if opt53 else 0
    if msg_type not in (DHCPDISCOVER, DHCPREQUEST):
        return None
    vendor = opts.get(60, b"").decode("ascii", errors="ignore")
    if not (vendor.startswith("PXEClient") or vendor.startswith("HTTPClient")):
        return None
    arch_code = struct.unpack("!H", opts[93][:2])[0] if 93 in opts and len(opts[93]) >= 2 else 0
    arch = ARCH_BY_PXE_CODE.get(arch_code, Arch.X86_64)
    is_http_boot = vendor.startswith("HTTPClient") or arch_code in HTTP_BOOT_ARCH_CODES
    is_ipxe = (175 in opts) or (b"iPXE" in opts.get(77, b""))
    return {
        "xid": xid,
        "flags": flags,
        "mac": mac,
        "chaddr": chaddr,
        "msg_type": msg_type,
        "vendor": vendor,
        "arch_code": arch_code,
        "arch": arch,
        "is_http_boot": is_http_boot,
        "is_ipxe": is_ipxe,
    }


def build_proxy_reply(
    req: Dict[str, object],
    *,
    server_ip: str,
    bootfile: str,
) -> bytes:
    """Build a valid ProxyDHCP DHCPOFFER / DHCPACK packet (yiaddr=0.0.0.0)."""
    bootfile_bytes = bootfile.encode("ascii")
    if len(bootfile_bytes) > 255:
        raise ValueError(
            f"bootfile exceeds DHCP Option 67 255-byte limit ({len(bootfile_bytes)} bytes)"
        )
    reply_type = DHCPOFFER if req["msg_type"] == DHCPDISCOVER else DHCPACK
    is_http = bool(req["is_http_boot"])
    siaddr = socket.inet_aton(server_ip)
    file_bytes = bootfile_bytes[:127].ljust(128, b"\x00")
    chaddr16 = bytes(req["chaddr"]).ljust(16, b"\x00")

    header = bytearray(236)
    header[0] = BOOTREPLY
    header[1] = 1  # Ethernet
    header[2] = 6  # MAC len
    header[3] = 0
    header[4:8] = bytes(req["xid"])
    header[10:12] = struct.pack("!H", int(req["flags"]))
    # ciaddr (12:16) = 0, yiaddr (16:20) = 0 (ProxyDHCP never leases IPs)
    header[20:24] = siaddr  # next-server (TFTP/HTTP)
    header[28:44] = chaddr16
    header[108:236] = file_bytes

    vendor_class = b"HTTPClient" if is_http else b"PXEClient"
    opts = bytearray()
    opts += bytes([53, 1, reply_type])
    opts += bytes([54, 4]) + siaddr
    opts += bytes([60, len(vendor_class)]) + vendor_class
    opts += bytes([67, len(bootfile_bytes)]) + bootfile_bytes
    if not is_http:
        # Option 43 sub-option 6 (PXE_DISCOVERY_CONTROL = 0x08 -> use bootfile directly)
        v43 = bytes([6, 1, 0x08, 255])
        opts += bytes([43, len(v43)]) + v43
    opts += b"\xff"

    return bytes(header) + DHCP_MAGIC_COOKIE + bytes(opts)


class ProxyDHCPServer:
    """Threaded UDP ProxyDHCP responder for UEFI PXE (x86_64 + aarch64) and HTTP Boot."""

    def __init__(
        self,
        *,
        bind_host: str = "0.0.0.0",
        port: int = 4011,
        server_ip: str = "127.0.0.1",
        http_base_url: str = "http://127.0.0.1:8141",
        bootfile_resolver: Optional[Callable[[Dict[str, object]], str]] = None,
        on_event: Optional[Callable[[str, str, Dict[str, object]], None]] = None,
    ):
        self.bind_host = bind_host
        self.port = port
        self.server_ip = server_ip
        self.http_base_url = http_base_url.rstrip("/")
        self.bootfile_resolver = bootfile_resolver or self._default_bootfile
        self.on_event = on_event
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _default_bootfile(self, req: Dict[str, object]) -> str:
        arch: Arch = req["arch"]  # type: ignore[assignment]
        mac = str(req["mac"])
        if req["is_http_boot"] or req.get("is_ipxe"):
            return f"{self.http_base_url}/boot/{mac}.ipxe"
        if arch == Arch.AARCH64:
            return "ipxe-arm64.efi"
        return "ipxe-x86_64.efi"

    def start(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        sock.bind((self.bind_host, self.port))
        sock.settimeout(0.5)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="awboot-proxydhcp", daemon=True)
        self._thread.start()
        return self.port

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                pkt, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                req = parse_pxe_packet(pkt)
                if not req:
                    continue
                bootfile = self.bootfile_resolver(req)
                reply = build_proxy_reply(req, server_ip=self.server_ip, bootfile=bootfile)
            except Exception as exc:  # noqa: BLE001 - one bad UDP packet must not kill server
                logger.warning("proxydhcp ignored malformed packet from %s: %s", addr, exc)
                continue
            # RFC 2131: DHCPDISCOVER arrives from 0.0.0.0:68; sending back to
            # 0.0.0.0 routes to loopback on Linux instead of broadcasting on LAN.
            dest = ("255.255.255.255", addr[1] or 68) if addr[0] in ("0.0.0.0", "") else addr
            try:
                self._sock.sendto(reply, dest)
                print(f"[proxydhcp] reply mac={req['mac']} arch={req['arch'].value} ipxe={bool(req.get('is_ipxe'))} dest={dest[0]}:{dest[1]} bootfile={bootfile}", flush=True)
            except OSError as exc:
                logger.warning("proxydhcp send failed to %s: %s", dest, exc)
                continue
            if self.on_event:
                self.on_event(
                    str(req["mac"]),
                    "proxydhcp_reply",
                    {
                        "peer": f"{addr[0]}:{addr[1]}",
                        "arch": req["arch"].value,  # type: ignore[union-attr]
                        "http_boot": bool(req["is_http_boot"]),
                        "bootfile": bootfile,
                    },
                )

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)
