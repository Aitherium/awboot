"""iPXE script rendering and verified first-boot awnix-seed.json generation."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Optional

from .models import BootImage, HostRecord, HostState


def _safe_line(value: str) -> str:
    """Strip CR/LF/NUL so an interpolated value can never inject a new iPXE command."""
    return " ".join(str(value or "").replace("\x00", "").splitlines()).strip()


def render_ipxe(
    host: Optional[HostRecord],
    image: Optional[BootImage],
    *,
    base_url: str,
    allow_unknown: bool = False,
    default_image: Optional[BootImage] = None,
    default_mac: str = "",
) -> str:
    """Render a deterministic #!ipxe script for a host.

    Hosts in localboot/enrolled/failed/installing (or unknown hosts when
    allow_unknown=False and no default_image is configured) exit cleanly to
    local disk so bare-metal machines never get trapped in a PXE boot loop.
    """
    base = _safe_line(base_url).rstrip("/")
    if host is None:
        if default_image is not None and default_mac:
            short = default_mac.replace(":", "")[-6:]
            host = HostRecord(
                mac=default_mac,
                hostname=f"awnix-{short}",
                arch=default_image.arch,
                image_name=default_image.name,
                state=HostState.PXE_ONCE,
            )
            image = default_image
        else:
            if not allow_unknown:
                return (
                    "#!ipxe\n"
                    "echo awboot: unknown MAC -- exiting to local disk\n"
                    "exit 0\n"
                )
            return (
                "#!ipxe\n"
                "echo awboot: unknown MAC -- chainloading discovery\n"
                f"chain {base}/boot/${{net0/mac}}.ipxe || exit 0\n"
            )

    hostname = _safe_line(host.hostname)
    mac = _safe_line(host.mac)
    if host.state not in (HostState.PXE_ONCE, HostState.STAGED):
        return (
            "#!ipxe\n"
            f"echo awboot: {hostname} ({mac}) state={host.state.value} -- booting local disk\n"
            "exit 0\n"
        )

    if image is None or not _safe_line(image.kernel):
        return (
            "#!ipxe\n"
            f"echo awboot: {hostname} ({mac}) missing boot image/kernel -- exiting to local disk\n"
            "exit 0\n"
        )

    img_kernel = _safe_line(image.kernel)
    img_initrd = _safe_line(image.initrd)
    img_name = _safe_line(image.name)
    kernel_url = (
        img_kernel
        if img_kernel.startswith(("http://", "https://"))
        else f"{base}/artifacts/{img_kernel.lstrip('/')}"
    )
    initrd_url = ""
    if img_initrd:
        initrd_url = (
            img_initrd
            if img_initrd.startswith(("http://", "https://"))
            else f"{base}/artifacts/{img_initrd.lstrip('/')}"
        )

    seed_url = f"{base}/seed/{mac}.json"
    ack_url = f"{base}/api/v1/boot/ack"

    kargs = [
        f"awnix.hostname={hostname}",
        f"awnix.mac={mac}",
        f"awnix.seed={seed_url}",
        f"awnix.ack={ack_url}",
    ]
    img_rootfs = _safe_line(image.rootfs_url)
    if img_rootfs:
        rurl = (
            img_rootfs
            if img_rootfs.startswith(("http://", "https://"))
            else f"{base}/artifacts/{img_rootfs.lstrip('/')}"
        )
        kargs.append(f"awnix.rootfs={rurl}")
    if _safe_line(image.sha256):
        kargs.append(f"awnix.sha256={_safe_line(image.sha256)}")
    if _safe_line(image.oci_ref):
        kargs.append(f"awnix.oci={_safe_line(image.oci_ref)}")
    if _safe_line(image.kernel_args):
        kargs.append(_safe_line(image.kernel_args))
    if _safe_line(host.extra_kargs):
        kargs.append(_safe_line(host.extra_kargs))

    lines = [
        "#!ipxe",
        f"echo awboot: provisioning {hostname} ({mac}, {host.arch.value}) -> {img_name}",
    ]
    if initrd_url:
        initrd_name = initrd_url.rsplit("/", 1)[-1]
        kargs.insert(0, f"initrd={initrd_name}")
        lines.append(f"initrd {initrd_url} || goto failed")
    lines.append(f"kernel {kernel_url} {' '.join(kargs)} || goto failed")
    lines.append("boot || goto failed")
    lines.append(":failed")
    lines.append("echo awboot: netboot failed -- falling back to local disk")
    lines.append("exit 1")
    return "\n".join(lines) + "\n"


def render_seed(
    host: HostRecord,
    image: Optional[BootImage],
    *,
    base_url: str,
    tailscale_auth_key: str = "",
    seed_defaults: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Render a deterministic, verifiable first-boot awnix-seed.json payload."""
    base = base_url.rstrip("/")
    defaults = dict(seed_defaults or {})
    default_keys = list(defaults.get("ssh_keys") or [])
    merged_keys = list(dict.fromkeys([*host.ssh_authorized_keys, *default_keys]))
    payload: Dict[str, Any] = {
        "schema": 1,
        "generator": "awboot",
        "hostname": host.hostname,
        "mac": host.mac,
        "arch": host.arch.value,
        "serial": host.serial,
        "image": {
            "name": image.name if image else host.image_name,
            "layer": image.layer if image else "",
            "oci_ref": image.oci_ref if image else "",
            "sha256": image.sha256 if image else "",
        },
        "ssh": {
            "permit_root_login": "prohibit-password",
            "authorized_keys": merged_keys,
        },
        "network": {
            "interface_agnostic_nm": True,
            "wifi_ssid": host.wifi_ssid,
            "selinux_restorecon_paths": [
                "/etc/NetworkManager/system-connections",
                "/var/lib/tailscale",
                "/var/roothome/.ssh",
            ],
        },
        "callbacks": {
            "greenboot_ack_url": f"{base}/api/v1/boot/ack",
        },
    }
    admin_cfg = dict(defaults.get("admin") or {})
    if admin_cfg.get("name"):
        admin_entry: Dict[str, Any] = {
            "name": str(admin_cfg["name"]),
            "ssh_keys": list(dict.fromkeys([*(admin_cfg.get("ssh_keys") or []), *merged_keys])),
        }
        if admin_cfg.get("password_hash"):
            admin_entry["password_hash"] = str(admin_cfg["password_hash"])
        if admin_cfg.get("github_user"):
            admin_entry["github_user"] = str(admin_cfg["github_user"])
        payload["admin"] = admin_entry
    if "disk" in defaults:
        payload["disk"] = str(defaults["disk"])
    if "wipe" in defaults:
        payload["wipe"] = bool(defaults["wipe"])
    if defaults.get("llm_url"):
        payload["llm_url"] = str(defaults["llm_url"])
    if defaults.get("timezone"):
        payload["timezone"] = str(defaults["timezone"])
    if "turnkey_oobe" in defaults:
        payload["turnkey_oobe"] = bool(defaults["turnkey_oobe"])
    if tailscale_auth_key:
        payload["tailscale"] = {"auth_key": tailscale_auth_key, "rejoin": True}
    elif host.tailscale_auth_key_ref:
        payload["tailscale"] = {"auth_key_ref": host.tailscale_auth_key_ref, "rejoin": True}

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload
