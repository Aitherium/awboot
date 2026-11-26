"""awboot — Verifiable PXE, iPXE, UEFI HTTP Boot, and in-place bootc bare-metal provisioning."""

from .models import (
    ARCH_BY_PXE_CODE,
    PXE_ARCH_AARCH64_HTTP,
    PXE_ARCH_AARCH64_UEFI,
    PXE_ARCH_X86_64_HTTP,
    PXE_ARCH_X86_64_UEFI,
    PXE_ARCH_X86_BIOS,
    Arch,
    BootEvent,
    BootImage,
    HostRecord,
    HostState,
    normalize_mac,
)
from .store import BootStore

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ARCH_BY_PXE_CODE",
    "PXE_ARCH_AARCH64_HTTP",
    "PXE_ARCH_AARCH64_UEFI",
    "PXE_ARCH_X86_64_HTTP",
    "PXE_ARCH_X86_64_UEFI",
    "PXE_ARCH_X86_BIOS",
    "Arch",
    "BootEvent",
    "BootImage",
    "BootStore",
    "HostRecord",
    "HostState",
    "normalize_mac",
]
