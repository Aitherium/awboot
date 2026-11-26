"""awboot CLI — manage PXE/iPXE/HTTP Boot hosts, verified images, servers, and remote bootc reimages."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path
from typing import List, Optional

from .http_server import BootHTTPServer
from .models import Arch, BootImage, HostRecord, HostState
from .proxydhcp import ProxyDHCPServer
from .reimage import ReimageSpec, build_remote_reimage_script, run_remote_reimage
from .store import BootStore, sha256_file
from .tftp import TFTPServer

DEFAULT_STATE_DIR = Path(os.environ.get("AWBOOT_STATE_DIR", Path.home() / ".awboot"))


def _store_for(args: argparse.Namespace) -> BootStore:
    state_dir = Path(args.state_dir)
    return BootStore(state_dir / "awboot.db")


def _print(obj: object, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, indent=2))
    elif isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2))


def cmd_host_add(args: argparse.Namespace) -> int:
    store = _store_for(args)
    keys: List[str] = list(args.ssh_key or [])
    if args.ssh_key_file:
        for line in Path(args.ssh_key_file).read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                keys.append(s)
    rec = HostRecord(
        mac=args.mac,
        hostname=args.hostname,
        arch=Arch.parse(args.arch),
        serial=args.serial or "",
        image_name=args.image or "",
        state=HostState(args.state),
        ssh_authorized_keys=keys,
        tailscale_auth_key_ref=args.tailscale_key_ref or "",
        wifi_ssid=args.wifi_ssid or "",
        extra_kargs=args.extra_kargs or "",
    )
    saved = store.upsert_host(rec)
    _print(saved.to_dict(), args.json)
    return 0


def cmd_host_list(args: argparse.Namespace) -> int:
    store = _store_for(args)
    hosts = [h.to_dict() for h in store.list_hosts()]
    _print({"hosts": hosts}, args.json)
    return 0


def cmd_host_pxe_once(args: argparse.Namespace) -> int:
    store = _store_for(args)
    updated = store.set_host_state(args.mac, HostState.PXE_ONCE, image_name=args.image, reason="cli pxe-once")
    _print(updated.to_dict(), args.json)
    return 0


def cmd_host_localboot(args: argparse.Namespace) -> int:
    store = _store_for(args)
    updated = store.set_host_state(args.mac, HostState.LOCALBOOT, reason="cli localboot")
    _print(updated.to_dict(), args.json)
    return 0


def cmd_image_register(args: argparse.Namespace) -> int:
    store = _store_for(args)
    digest = args.sha256 or ""
    if not digest and args.rootfs_url and Path(args.rootfs_url).is_file():
        digest = sha256_file(Path(args.rootfs_url))
    img = BootImage(
        name=args.name,
        arch=Arch.parse(args.arch),
        layer=args.layer,
        kernel=args.kernel or "",
        initrd=args.initrd or "",
        rootfs_url=args.rootfs_url or "",
        oci_ref=args.oci_ref or "",
        kernel_args=args.kernel_args or "",
        sha256=digest,
        secure_boot_signed=bool(args.secure_boot_signed),
        notes=args.notes or "",
    )
    saved = store.register_image(img)
    _print(saved.to_dict(), args.json)
    return 0


def cmd_image_list(args: argparse.Namespace) -> int:
    store = _store_for(args)
    _print({"images": [i.to_dict() for i in store.list_images()]}, args.json)
    return 0


def cmd_image_verify(args: argparse.Namespace) -> int:
    store = _store_for(args)
    artifacts_dir = Path(args.artifacts_dir or (Path(args.state_dir) / "artifacts"))
    res = store.verify_image_files(args.name, artifacts_dir)
    _print(res, args.json)
    return 0 if res.get("ok") else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    tftp_dir = Path(args.tftp_dir or (state_dir / "tftp"))
    artifacts_dir = Path(args.artifacts_dir or (state_dir / "artifacts"))
    store = _store_for(args)

    checks = {
        "state_dir": str(state_dir),
        "db_exists": (state_dir / "awboot.db").is_file(),
        "tftp_dir": str(tftp_dir),
        "artifacts_dir": str(artifacts_dir),
        "chainloaders": {
            "x86_64": (tftp_dir / "ipxe-x86_64.efi").is_file(),
            "aarch64": (tftp_dir / "ipxe-arm64.efi").is_file(),
        },
        "hosts_enrolled": len(store.list_hosts()),
        "images_registered": len(store.list_images()),
        "ports_bindable": {},
    }
    for label, proto, port in (
        ("http_8141", socket.SOCK_STREAM, 8141),
        ("proxydhcp_4011", socket.SOCK_DGRAM, 4011),
        ("tftp_69", socket.SOCK_DGRAM, 69),
    ):
        s = socket.socket(socket.AF_INET, proto)
        try:
            s.bind(("0.0.0.0", port))
            checks["ports_bindable"][label] = "free"
        except PermissionError:
            checks["ports_bindable"][label] = "needs_root_or_cap_net_bind_service"
        except OSError as exc:
            checks["ports_bindable"][label] = f"in_use_or_err:{exc.errno}"
        finally:
            s.close()

    _print(checks, args.json)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    store = _store_for(args)
    artifacts_dir = Path(args.artifacts_dir or (state_dir / "artifacts"))
    tftp_dir = Path(args.tftp_dir or (state_dir / "tftp"))

    http_srv = BootHTTPServer(
        store,
        artifacts_dir,
        bind_host=args.bind,
        port=args.http_port,
        public_base_url=args.public_url,
    )
    http_port = http_srv.start()

    proxy_srv: Optional[ProxyDHCPServer] = None
    tftp_srv: Optional[TFTPServer] = None
    if not args.no_proxydhcp:
        proxy_srv = ProxyDHCPServer(
            bind_host=args.bind,
            port=args.proxydhcp_port,
            server_ip=args.server_ip,
            http_base_url=http_srv.base_url,
            on_event=store.record_event,
        )
        proxy_srv.start()
    if not args.no_tftp:
        tftp_srv = TFTPServer(
            tftp_dir,
            bind_host=args.bind,
            port=args.tftp_port,
            on_event=store.record_event,
        )
        tftp_srv.start()

    print(
        json.dumps(
            {
                "status": "serving",
                "http": http_srv.base_url,
                "http_port": http_port,
                "proxydhcp_port": proxy_srv.port if proxy_srv else None,
                "tftp_port": tftp_srv.port if tftp_srv else None,
                "artifacts_dir": str(artifacts_dir),
                "tftp_dir": str(tftp_dir),
            }
        ),
        flush=True,
    )

    stop = False

    def _handle(_sig: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)
    try:
        while not stop:
            time.sleep(0.5)
    finally:
        http_srv.stop()
        if proxy_srv:
            proxy_srv.stop()
        if tftp_srv:
            tftp_srv.stop()
    return 0


def cmd_reimage(args: argparse.Namespace) -> int:
    spec = ReimageSpec(
        ssh_target=args.target,
        image=args.image,
        confirm_serial=args.confirm_serial or "",
        ssh_key=args.ssh_key or "",
        reboot=bool(args.reboot),
        dry_run=not bool(args.apply),
    )
    if args.print_script:
        print(build_remote_reimage_script(spec))
        return 0
    res = run_remote_reimage(spec)
    _print(res, args.json)
    return 0 if res["ok"] else 1


def cmd_events(args: argparse.Namespace) -> int:
    store = _store_for(args)
    events = [e.to_dict() for e in store.list_events(mac=args.mac, limit=args.limit)]
    _print({"events": events}, args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="awboot", description="Verifiable PXE, iPXE, UEFI HTTP Boot & bootc provisioning.")
    p.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR), help="State directory (default: ~/.awboot)")
    p.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    sub = p.add_subparsers(dest="cmd", required=True)

    # host
    ph = sub.add_parser("host", help="Manage bare-metal hosts by MAC")
    ph_sub = ph.add_subparsers(dest="host_cmd", required=True)

    pha = ph_sub.add_parser("add", help="Enroll or update a bare-metal host")
    pha.add_argument("mac")
    pha.add_argument("--hostname", required=True)
    pha.add_argument("--arch", required=True, choices=["x86_64", "aarch64"])
    pha.add_argument("--serial", default="")
    pha.add_argument("--image", default="")
    pha.add_argument("--state", default="localboot", choices=[s.value for s in HostState])
    pha.add_argument("--ssh-key", action="append")
    pha.add_argument("--ssh-key-file")
    pha.add_argument("--tailscale-key-ref", default="")
    pha.add_argument("--wifi-ssid", default="")
    pha.add_argument("--extra-kargs", default="")
    pha.set_defaults(func=cmd_host_add)

    phl = ph_sub.add_parser("list", help="List enrolled hosts")
    phl.set_defaults(func=cmd_host_list)

    php = ph_sub.add_parser("pxe-once", help="Arm one-shot PXE provisioning for a host")
    php.add_argument("mac")
    php.add_argument("--image")
    php.set_defaults(func=cmd_host_pxe_once)

    phlb = ph_sub.add_parser("localboot", help="Return host to localboot")
    phlb.add_argument("mac")
    phlb.set_defaults(func=cmd_host_localboot)

    # image
    pi = sub.add_parser("image", help="Manage verified boot images")
    pi_sub = pi.add_subparsers(dest="image_cmd", required=True)

    pir = pi_sub.add_parser("register", help="Register a boot image")
    pir.add_argument("name")
    pir.add_argument("--arch", required=True, choices=["x86_64", "aarch64"])
    pir.add_argument("--layer", default="awnix")
    pir.add_argument("--kernel", default="")
    pir.add_argument("--initrd", default="")
    pir.add_argument("--rootfs-url", default="")
    pir.add_argument("--oci-ref", default="")
    pir.add_argument("--kernel-args", default="")
    pir.add_argument("--sha256", default="")
    pir.add_argument("--secure-boot-signed", action="store_true")
    pir.add_argument("--notes", default="")
    pir.set_defaults(func=cmd_image_register)

    pil = pi_sub.add_parser("list", help="List registered images")
    pil.set_defaults(func=cmd_image_list)

    piv = pi_sub.add_parser("verify", help="Verify local artifacts and SHA-256 for an image")
    piv.add_argument("name")
    piv.add_argument("--artifacts-dir")
    piv.set_defaults(func=cmd_image_verify)

    # serve
    ps = sub.add_parser("serve", help="Run HTTP Boot + ProxyDHCP + TFTP servers")
    ps.add_argument("--bind", default="0.0.0.0")
    ps.add_argument("--server-ip", default="127.0.0.1")
    ps.add_argument("--public-url")
    ps.add_argument("--http-port", type=int, default=8141)
    ps.add_argument("--proxydhcp-port", type=int, default=4011)
    ps.add_argument("--tftp-port", type=int, default=69)
    ps.add_argument("--artifacts-dir")
    ps.add_argument("--tftp-dir")
    ps.add_argument("--no-proxydhcp", action="store_true")
    ps.add_argument("--no-tftp", action="store_true")
    ps.set_defaults(func=cmd_serve)

    # reimage
    pr = sub.add_parser("reimage", help="Remote in-place bootc reimage over SSH")
    pr.add_argument("target", help="SSH target (user@host)")
    pr.add_argument("--image", required=True, help="Staged OCI image (e.g. localhost/awnix-hypr-gpu:arm64)")
    pr.add_argument("--confirm-serial", default="")
    pr.add_argument("--ssh-key", default="")
    pr.add_argument("--apply", action="store_true", help="Apply reimage (default is read-only preflight)")
    pr.add_argument("--reboot", action="store_true", help="Reboot host after staging and verification")
    pr.add_argument("--print-script", action="store_true", help="Print the remote script without running SSH")
    pr.set_defaults(func=cmd_reimage)

    # doctor
    pd = sub.add_parser("doctor", help="Check ports, chainloaders, and state health")
    pd.add_argument("--tftp-dir")
    pd.add_argument("--artifacts-dir")
    pd.set_defaults(func=cmd_doctor)

    # events
    pe = sub.add_parser("events", help="Show append-only boot audit events")
    pe.add_argument("--mac")
    pe.add_argument("--limit", type=int, default=50)
    pe.set_defaults(func=cmd_events)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
