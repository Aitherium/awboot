"""Core data models, RFC 4578 PXE architecture codes, and MAC validation for awboot."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

# RFC 4578 / IANA Processor Architecture Types (DHCP Option 93)
PXE_ARCH_X86_BIOS = 0x0000
PXE_ARCH_X86_64_UEFI = 0x0007
PXE_ARCH_X86_64_UEFI_ALT = 0x0009
PXE_ARCH_AARCH64_UEFI = 0x000B
PXE_ARCH_X86_64_HTTP = 0x0010
PXE_ARCH_AARCH64_HTTP = 0x0013


class Arch(str, Enum):
    X86_64 = "x86_64"
    AARCH64 = "aarch64"

    @classmethod
    def parse(cls, value: str) -> "Arch":
        v = (value or "").strip().lower()
        if v in ("x86_64", "amd64", "x64"):
            return cls.X86_64
        if v in ("aarch64", "arm64", "arm64v8"):
            return cls.AARCH64
        raise ValueError(f"unsupported arch {value!r}; expected x86_64 or aarch64")


ARCH_BY_PXE_CODE: Dict[int, Arch] = {
    PXE_ARCH_X86_BIOS: Arch.X86_64,
    PXE_ARCH_X86_64_UEFI: Arch.X86_64,
    PXE_ARCH_X86_64_UEFI_ALT: Arch.X86_64,
    PXE_ARCH_X86_64_HTTP: Arch.X86_64,
    PXE_ARCH_AARCH64_UEFI: Arch.AARCH64,
    PXE_ARCH_AARCH64_HTTP: Arch.AARCH64,
}

HTTP_BOOT_ARCH_CODES = frozenset({PXE_ARCH_X86_64_HTTP, PXE_ARCH_AARCH64_HTTP})


class HostState(str, Enum):
    ENROLLED = "enrolled"
    STAGED = "staged"
    PXE_ONCE = "pxe_once"
    INSTALLING = "installing"
    LOCALBOOT = "localboot"
    FAILED = "failed"

    @classmethod
    def _missing_(cls, value: object) -> Optional["HostState"]:
        if isinstance(value, str) and value.strip().lower() == "armed":
            return cls.PXE_ONCE
        return None


_MAC_RE = re.compile(r"^[0-9a-f]{12}$")


def normalize_mac(raw: str) -> str:
    """Normalize any MAC representation (colons, hyphens, dots, upper/lower) to aa:bb:cc:dd:ee:ff."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", raw or "").lower()
    if not _MAC_RE.match(cleaned):
        raise ValueError(f"invalid MAC address: {raw!r}")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


@dataclass
class BootImage:
    name: str
    arch: Arch
    layer: str = "awnix"
    kernel: str = ""
    initrd: str = ""
    rootfs_url: str = ""
    oci_ref: str = ""
    kernel_args: str = ""
    sha256: str = ""
    secure_boot_signed: bool = False
    notes: str = ""
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "arch": self.arch.value,
            "layer": self.layer,
            "kernel": self.kernel,
            "initrd": self.initrd,
            "rootfs_url": self.rootfs_url,
            "oci_ref": self.oci_ref,
            "kernel_args": self.kernel_args,
            "sha256": self.sha256,
            "secure_boot_signed": self.secure_boot_signed,
            "notes": self.notes,
            "created_at": self.created_at,
        }


@dataclass
class HostRecord:
    mac: str
    hostname: str
    arch: Arch
    serial: str = ""
    image_name: str = ""
    state: HostState = HostState.LOCALBOOT
    ssh_authorized_keys: List[str] = field(default_factory=list)
    tailscale_auth_key_ref: str = ""
    wifi_ssid: str = ""
    extra_kargs: str = ""
    secure_boot_note: str = ""
    last_ip: str = ""
    last_ack_at: str = ""
    last_ack_verdict: str = ""
    updated_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mac": self.mac,
            "hostname": self.hostname,
            "arch": self.arch.value,
            "serial": self.serial,
            "image_name": self.image_name,
            "state": self.state.value,
            "ssh_authorized_keys_count": len(self.ssh_authorized_keys),
            "tailscale_auth_key_ref": self.tailscale_auth_key_ref,
            "wifi_ssid": self.wifi_ssid,
            "extra_kargs": self.extra_kargs,
            "secure_boot_note": self.secure_boot_note,
            "last_ip": self.last_ip,
            "last_ack_at": self.last_ack_at,
            "last_ack_verdict": self.last_ack_verdict,
            "updated_at": self.updated_at,
        }


@dataclass
class BootEvent:
    id: int
    ts: str
    mac: str
    event_type: str
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "mac": self.mac,
            "event_type": self.event_type,
            "detail": self.detail,
        }
