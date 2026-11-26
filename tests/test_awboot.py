"""Unit and live protocol integration tests for awboot and AitherBoot."""
from __future__ import annotations

import hashlib
import json
import socket
import struct
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

# Make standalone awboot importable even without editable install
PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from awboot.cli import main as cli_main  # noqa: E402
from awboot.http_server import BootHTTPServer  # noqa: E402
from awboot.ipxe import render_ipxe, render_seed  # noqa: E402
from awboot.models import (  # noqa: E402
    PXE_ARCH_AARCH64_HTTP,
    PXE_ARCH_AARCH64_UEFI,
    PXE_ARCH_X86_64_UEFI,
    Arch,
    BootImage,
    HostRecord,
    HostState,
    normalize_mac,
)
from awboot.proxydhcp import (  # noqa: E402
    BOOTREQUEST,
    DHCP_MAGIC_COOKIE,
    DHCPDISCOVER,
    DHCPOFFER,
    ProxyDHCPServer,
    parse_dhcp_options,
)
from awboot.reimage import ReimageSpec, build_remote_reimage_script  # noqa: E402
from awboot.store import BootStore, sha256_file  # noqa: E402
from awboot.tftp import OP_ACK, OP_DATA, OP_ERROR, OP_OACK, OP_RRQ, OP_WRQ, TFTPServer  # noqa: E402


def _make_pxe_discover(mac_hex: str, arch_code: int, vendor: str = "PXEClient:Arch:00011:UNDI:003000") -> bytes:
    header = bytearray(236)
    header[0] = BOOTREQUEST
    header[1] = 1
    header[2] = 6
    header[4:8] = b"\x11\x22\x33\x44"
    header[28:34] = bytes.fromhex(mac_hex)
    vbytes = vendor.encode("ascii")
    opts = bytearray()
    opts += bytes([53, 1, DHCPDISCOVER])
    opts += bytes([60, len(vbytes)]) + vbytes
    opts += bytes([93, 2]) + struct.pack("!H", arch_code)
    opts += b"\xff"
    return bytes(header) + DHCP_MAGIC_COOKIE + bytes(opts)


def test_mac_normalization_and_arch_mismatch(tmp_path: Path) -> None:
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    with pytest.raises(ValueError):
        normalize_mac("not-a-mac")

    store = BootStore(tmp_path / "awboot.db")
    store.register_image(BootImage(name="x86-img", arch=Arch.X86_64, kernel="vmlinuz"))
    store.upsert_host(HostRecord(mac="02:00:5e:00:53:01", hostname="spark-1", arch=Arch.AARCH64))

    with pytest.raises(ValueError, match="arch mismatch"):
        store.set_host_state("02:00:5e:00:53:01", HostState.PXE_ONCE, image_name="x86-img")


def test_image_verify_sha256(tmp_path: Path) -> None:
    art = tmp_path / "artifacts"
    art.mkdir()
    (art / "vmlinuz").write_bytes(b"kernel-bytes")
    (art / "initrd.img").write_bytes(b"initrd-bytes")
    rootfs = art / "awnix-aarch64.raw"
    rootfs.write_bytes(b"raw-disk-image-payload")
    good_sha = sha256_file(rootfs)

    store = BootStore(tmp_path / "awboot.db")
    store.register_image(
        BootImage(
            name="awnix-hypr-gpu",
            arch=Arch.AARCH64,
            kernel="vmlinuz",
            initrd="initrd.img",
            rootfs_url="awnix-aarch64.raw",
            sha256=good_sha,
        )
    )
    ok_res = store.verify_image_files("awnix-hypr-gpu", art)
    assert ok_res["ok"] is True

    # Tamper rootfs -> verify MUST fail
    rootfs.write_bytes(b"tampered")
    bad_res = store.verify_image_files("awnix-hypr-gpu", art)
    assert bad_res["ok"] is False


def test_live_proxydhcp_udp_x86_aarch64_and_http_boot() -> None:
    srv = ProxyDHCPServer(
        bind_host="127.0.0.1",
        port=0,
        server_ip="192.168.1.10",
        http_base_url="http://192.168.1.10:8141",
    )
    port = srv.start()
    try:
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli.settimeout(2.0)

        # 1. aarch64 UEFI PXE (0x000B) -> ipxe-arm64.efi
        cli.sendto(_make_pxe_discover("02005e005301", PXE_ARCH_AARCH64_UEFI), ("127.0.0.1", port))
        rep, _ = cli.recvfrom(2048)
        assert rep[16:20] == b"\x00\x00\x00\x00"  # yiaddr=0 (ProxyDHCP never leases IP)
        opts = parse_dhcp_options(rep[240:])
        assert opts[53] == bytes([DHCPOFFER])
        assert opts[67] == b"ipxe-arm64.efi"

        # 2. x86_64 UEFI PXE (0x0007) -> ipxe-x86_64.efi
        cli.sendto(_make_pxe_discover("02005e005302", PXE_ARCH_X86_64_UEFI, "PXEClient:Arch:00007"), ("127.0.0.1", port))
        rep2, _ = cli.recvfrom(2048)
        opts2 = parse_dhcp_options(rep2[240:])
        assert opts2[67] == b"ipxe-x86_64.efi"

        # 3. aarch64 UEFI HTTP Boot (0x0013) -> HTTP URL
        cli.sendto(_make_pxe_discover("02005e005303", PXE_ARCH_AARCH64_HTTP, "HTTPClient:Arch:00019"), ("127.0.0.1", port))
        rep3, _ = cli.recvfrom(2048)
        opts3 = parse_dhcp_options(rep3[240:])
        assert opts3[60] == b"HTTPClient"
        assert opts3[67] == b"http://192.168.1.10:8141/boot/02:00:5e:00:53:03.ipxe"

        # 4. Non-PXE regular DHCPDISCOVER must be ignored (no reply)
        cli.settimeout(0.25)
        cli.sendto(_make_pxe_discover("02005e005304", 0, "dhcpcd-9.4"), ("127.0.0.1", port))
        with pytest.raises(socket.timeout):
            cli.recvfrom(2048)
        cli.close()
    finally:
        srv.stop()


def test_live_tftp_udp_transfer_oack_and_path_jail(tmp_path: Path) -> None:
    tftp_root = tmp_path / "tftp"
    tftp_root.mkdir()
    payload = b"IPXE-ARM64-EFI-" * 200  # 3000 bytes (multi-block)
    (tftp_root / "ipxe-arm64.efi").write_bytes(payload)
    (tmp_path / "secret.txt").write_bytes(b"DO_NOT_SERVE")

    srv = TFTPServer(tftp_root, bind_host="127.0.0.1", port=0)
    port = srv.start()
    try:
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli.settimeout(2.0)

        # 1. RRQ with RFC 2348 blksize=1024 + tsize=0
        rrq = struct.pack("!H", OP_RRQ) + b"ipxe-arm64.efi\x00octet\x00blksize\x001024\x00tsize\x000\x00"
        cli.sendto(rrq, ("127.0.0.1", port))
        oack, server_tid = cli.recvfrom(2048)
        assert struct.unpack("!H", oack[:2])[0] == OP_OACK
        assert f"tsize\x00{len(payload)}".encode() in oack
        cli.sendto(struct.pack("!HH", OP_ACK, 0), server_tid)

        received = bytearray()
        while True:
            pkt, tid = cli.recvfrom(2048)
            op, blk = struct.unpack("!HH", pkt[:4])
            assert op == OP_DATA
            chunk = pkt[4:]
            received.extend(chunk)
            cli.sendto(struct.pack("!HH", OP_ACK, blk), tid)
            if len(chunk) < 1024:
                break
        assert bytes(received) == payload

        # 2. Path traversal refused with OP_ERROR
        bad_rrq = struct.pack("!H", OP_RRQ) + b"../secret.txt\x00octet\x00"
        cli.sendto(bad_rrq, ("127.0.0.1", port))
        err_pkt, _ = cli.recvfrom(2048)
        assert struct.unpack("!H", err_pkt[:2])[0] == OP_ERROR

        # 3. WRQ refused (read-only)
        wrq = struct.pack("!H", OP_WRQ) + b"pwn.efi\x00octet\x00"
        cli.sendto(wrq, ("127.0.0.1", port))
        err2, _ = cli.recvfrom(2048)
        assert struct.unpack("!H", err2[:2])[0] == OP_ERROR
        cli.close()
    finally:
        srv.stop()


def test_live_http_boot_pxe_once_seed_and_ack_lifecycle(tmp_path: Path) -> None:
    store = BootStore(tmp_path / "awboot.db")
    art = tmp_path / "artifacts"
    art.mkdir()
    (art / "vmlinuz-arm64").write_bytes(b"LINUX-ARM64-KERNEL")
    (art / "initrd-arm64.img").write_bytes(b"INITRD-IMG")

    store.register_image(
        BootImage(
            name="awnix-hypr-gpu-arm64",
            arch=Arch.AARCH64,
            layer="hypr-gpu",
            kernel="vmlinuz-arm64",
            initrd="initrd-arm64.img",
            oci_ref="localhost/awnix-hypr-gpu:arm64",
            sha256="abc123",
        )
    )
    store.upsert_host(
        HostRecord(
            mac="02:00:5e:00:53:10",
            hostname="spark-test",
            arch=Arch.AARCH64,
            image_name="awnix-hypr-gpu-arm64",
            state=HostState.PXE_ONCE,
            ssh_authorized_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@example"],
        )
    )

    srv = BootHTTPServer(store, art, bind_host="127.0.0.1", port=0)
    port = srv.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # 1. First iPXE fetch serves kernel+initrd and transitions pxe_once -> installing
        ipxe1 = urllib.request.urlopen(f"{base}/boot/02:00:5e:00:53:10.ipxe").read().decode()
        assert ipxe1.startswith("#!ipxe")
        assert f"{base}/artifacts/vmlinuz-arm64" in ipxe1
        assert f"{base}/seed/02:00:5e:00:53:10.json" in ipxe1
        assert store.get_host("02:00:5e:00:53:10").state == HostState.INSTALLING

        # 2. Second iPXE fetch MUST exit to local disk (zero boot-loop!)
        ipxe2 = urllib.request.urlopen(f"{base}/boot/02:00:5e:00:53:10.ipxe").read().decode()
        assert "exit 0" in ipxe2
        assert "vmlinuz-arm64" not in ipxe2

        # 3. Seed endpoint returns valid JSON with sha256 & ssh key
        seed = json.loads(urllib.request.urlopen(f"{base}/seed/02:00:5e:00:53:10.json").read().decode())
        assert seed["hostname"] == "spark-test"
        assert seed["sha256"]
        assert len(seed["ssh"]["authorized_keys"]) == 1

        # 4. Artifact download works; path traversal rejected
        assert urllib.request.urlopen(f"{base}/artifacts/vmlinuz-arm64").read() == b"LINUX-ARM64-KERNEL"
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/artifacts/../awboot.db")
        assert exc_info.value.code in (400, 403, 404)

        # 5. greenboot ack flips host to localboot
        ack_req = urllib.request.Request(
            f"{base}/api/v1/boot/ack",
            data=json.dumps({"mac": "02:00:5e:00:53:10", "status": "ok", "kernel": "6.19.14-101.fc42.aarch64"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        ack_res = json.loads(urllib.request.urlopen(ack_req).read().decode())
        assert ack_res["ok"] is True
        assert ack_res["host"]["state"] == "localboot"
        assert store.get_host("02:00:5e:00:53:10").last_ack_verdict == "ok"
    finally:
        srv.stop()


def test_remote_reimage_script_encodes_network_selinux_and_sb_checks() -> None:
    script = build_remote_reimage_script(
        ReimageSpec(
            ssh_target="ops@100.64.0.10",
            image="localhost/awnix-hypr-gpu:arm64",
            confirm_serial="SER123",
            dry_run=False,
            reboot=False,
        )
    )
    assert "mokutil --sb-state" in script
    assert "podman save \"$IMAGE\" | sudo -n podman load" in script
    assert "bootc install to-existing-root --acknowledge-destructive" in script
    assert "netplan-NM-*.nmconnection" in script
    assert "grep -v '^interface-name='" in script
    assert "awboot-firstboot-relabel.service" in script
    assert "chown -R 0:0" in script


def test_cli_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sd = str(tmp_path / "state")
    assert cli_main(["--state-dir", sd, "--json", "image", "register", "hypr-arm64", "--arch", "aarch64", "--kernel", "vmlinuz"]) == 0
    assert cli_main(["--state-dir", sd, "--json", "host", "add", "02:00:5e:00:53:99", "--hostname", "node-99", "--arch", "aarch64", "--image", "hypr-arm64"]) == 0
    assert cli_main(["--state-dir", sd, "--json", "host", "pxe-once", "02:00:5e:00:53:99"]) == 0
    assert cli_main(["--state-dir", sd, "--json", "doctor"]) == 0
    out = capsys.readouterr().out
    assert "node-99" in out
    assert "pxe_once" in out


def test_aitherboot_fastapi_service(tmp_path: Path) -> None:
    fastapi_testclient = pytest.importorskip("fastapi.testclient")
    services_mesh = Path(__file__).resolve().parents[3] / "services" / "mesh"
    if str(services_mesh) not in sys.path:
        sys.path.insert(0, str(services_mesh))
    from AitherBoot import create_app

    app = create_app(state_dir=tmp_path / "boot-svc", public_base_url="http://127.0.0.1:8141", enable_proxydhcp=False, enable_tftp=False)
    client = fastapi_testclient.TestClient(app)

    assert client.get("/health").json()["service"] == "AitherBoot"
    r = client.post(
        "/api/v1/images",
        json={"name": "awnix-hypr-gpu", "arch": "aarch64", "layer": "hypr-gpu", "kernel": "vmlinuz", "initrd": "initrd.img"},
    )
    assert r.status_code == 200
    r = client.post(
        "/api/v1/hosts",
        json={"mac": "02:00:5e:00:53:aa", "hostname": "spark-fleet", "arch": "aarch64", "image_name": "awnix-hypr-gpu"},
    )
    assert r.status_code == 200
    r = client.post("/api/v1/hosts/02:00:5e:00:53:aa/pxe-once", json={"reason": "test"})
    assert r.status_code == 200 and r.json()["host"]["state"] == "pxe_once"

    ipxe = client.get("/boot/02:00:5e:00:53:aa.ipxe")
    assert ipxe.status_code == 200 and "vmlinuz" in ipxe.text
    # Second fetch exits cleanly to localboot
    ipxe2 = client.get("/boot/02:00:5e:00:53:aa.ipxe")
    assert "exit 0" in ipxe2.text

    ack = client.post("/api/v1/boot/ack", json={"mac": "02:00:5e:00:53:aa", "status": "ok", "kernel": "6.19.14"})
    assert ack.status_code == 200 and ack.json()["host"]["state"] == "localboot"
