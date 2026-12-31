"""Unit and live protocol integration tests for awboot and AitherBoot."""
from __future__ import annotations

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

from awboot.cli import build_pxe_kickstart  # noqa: E402
from awboot.cli import main as cli_main  # noqa: E402
from awboot.http_server import BootHTTPServer  # noqa: E402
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
    if services_mesh.is_dir() and str(services_mesh) not in sys.path:
        sys.path.insert(0, str(services_mesh))
    aitherboot = pytest.importorskip("AitherBoot")
    create_app = aitherboot.create_app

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


def test_host_state_armed_alias_and_sqlite_compat(tmp_path: Path) -> None:
    assert HostState("armed") == HostState.PXE_ONCE
    assert HostState("ARMED") == HostState.PXE_ONCE

    db_path = tmp_path / "awboot.db"
    store = BootStore(db_path)
    store.upsert_host(HostRecord(mac="02:00:5e:00:53:b1", hostname="legacy-box", arch=Arch.X86_64))
    with store._connect() as conn:
        conn.execute("UPDATE hosts SET state = 'armed' WHERE mac = '02:00:5e:00:53:b1'")
    loaded = store.get_host("02:00:5e:00:53:b1")
    assert loaded is not None
    assert loaded.state == HostState.PXE_ONCE


def test_default_image_unknown_mac_auto_enroll_and_seed(tmp_path: Path) -> None:
    store = BootStore(tmp_path / "awboot.db")
    art = tmp_path / "artifacts"
    art.mkdir()
    (art / "vmlinuz").write_bytes(b"K")
    (art / "initrd.img").write_bytes(b"I")
    store.register_image(
        BootImage(name="awnix-hypr", arch=Arch.X86_64, layer="desktop-hypr", kernel="vmlinuz", initrd="initrd.img")
    )
    defaults = {
        "admin": {"name": "awnix"},
        "disk": "auto",
        "wipe": True,
        "timezone": "America/Los_Angeles",
        "llm_url": "http://127.0.0.1:10000/v1",
        "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@example"],
    }
    srv = BootHTTPServer(store, art, bind_host="127.0.0.1", port=0, default_image="awnix-hypr", seed_defaults=defaults)
    port = srv.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # Unknown MAC gets provisioning script on first boot & auto-enrolls as INSTALLING
        ipxe1 = urllib.request.urlopen(f"{base}/boot/aa:bb:cc:dd:ee:01.ipxe").read().decode()
        assert f"{base}/artifacts/vmlinuz" in ipxe1
        assert f"{base}/seed/aa:bb:cc:dd:ee:01.json" in ipxe1
        enrolled = store.get_host("aa:bb:cc:dd:ee:01")
        assert enrolled is not None
        assert enrolled.state == HostState.INSTALLING
        assert enrolled.hostname == "awnix-ddee01"

        # Second fetch exits to local disk (zero boot-loop)
        ipxe2 = urllib.request.urlopen(f"{base}/boot/aa:bb:cc:dd:ee:01.ipxe").read().decode()
        assert "exit 0" in ipxe2
        assert "vmlinuz" not in ipxe2

        # /seed/default.json and /seed/<mac>.json return generic seed payload
        seed_def = json.loads(urllib.request.urlopen(f"{base}/seed/default.json").read().decode())
        assert seed_def["admin"]["name"] == "awnix"
        assert seed_def["wipe"] is True
        assert seed_def["timezone"] == "America/Los_Angeles"
        seed_mac = json.loads(urllib.request.urlopen(f"{base}/seed/aa:bb:cc:dd:ee:02.json").read().decode())
        assert seed_mac["hostname"] == "awnix-ddee02"
        assert seed_mac["llm_url"] == "http://127.0.0.1:10000/v1"
    finally:
        srv.stop()


def test_build_pxe_kickstart_generic_turnkey_oobe() -> None:
    osbuild_base = "ostreecontainer --url=/run/install/repo/container --transport=oci\n"
    osbuild_ks = (
        "%include /run/install/repo/osbuild-base.ks\n"
        "text\nlang en_US.UTF-8\nkeyboard us\ntimezone Etc/UTC --utc\n"
        "%pre --interpreter=/usr/bin/python3\nopen('/tmp/awnix-storage.ks','w').close()\n%end\n"
        "%include /tmp/awnix-storage.ks\n%include /tmp/awnix-user.ks\n"
    )
    ks = build_pxe_kickstart(
        name="awnix-hypr",
        base_url="http://10.0.0.5:8141",
        osbuild_base_txt=osbuild_base,
        osbuild_txt=osbuild_ks,
        default_user="awnix",
        unattended=True,
        timezone="America/Los_Angeles",
    )
    assert "systemctl set-default graphical.target" in ks
    assert "/mnt/sysroot/boot/loader/entries" in ks
    assert "awnix\\.seed=" in ks
    assert "[initial_session]" in ks
    assert "awnix-browser https://aitherium.com/os/" in ks
    assert "http://127.0.0.1:10000/v1" in ks
    assert "timezone America/Los_Angeles --utc" in ks
    assert "wzns" not in ks
    assert "firefox" not in ks
    assert "192.0.2.112" not in ks
    assert "%post --nochroot --log=/tmp/awnix-ack.log" in ks
    assert "http://10.0.0.5:8141/api/v1/boot/ack" in ks
    assert "awnix.ack=*" in ks
    # HTTP seed %pre must come AFTER osbuild.ks's %pre (before %include)
    assert ks.index("open('/tmp/awnix-storage.ks','w').close()") < ks.index("awnix\\.seed=")
    assert ks.index("awnix\\.seed=") < ks.index("%include /tmp/awnix-storage.ks")


def test_build_pxe_kickstart_hardening_guards() -> None:
    osbuild_base = "ostreecontainer --url=/run/install/repo/container --transport=oci\n"
    osbuild_ks = (
        "%include /run/install/repo/osbuild-base.ks\n"
        "text\nlang en_US.UTF-8\ntimezone --utc Etc/UTC\n"
        "%include /tmp/awnix-storage.ks\n%include /tmp/awnix-user.ks\n"
    )
    # 1. Pubkey with shell metacharacters is base64-encoded (no raw quote injection)
    ks_key = build_pxe_kickstart(
        name="awnix-hypr",
        base_url="http://10.0.0.5:8141",
        osbuild_base_txt=osbuild_base,
        osbuild_txt=osbuild_ks,
        pubkey='ssh-ed25519 AAAA... "$(touch /tmp/pwn)"',
        unattended=True,
    )
    assert "base64 -d >> /root/.ssh/authorized_keys" in ks_key
    assert '$(touch /tmp/pwn)' not in ks_key.split("%pre --interpreter=/usr/bin/python3")[0]

    # 2. Never pins UTC when timezone omitted; sets non-UTC fallback + tz-auto
    assert "timezone America/Los_Angeles --utc" in ks_key
    assert "timedatectl set-timezone America/Los_Angeles" in ks_key

    # 3. Missing USER/STORAGE guarded with os.path.exists; DEFAULT_TZ validated; no blind clearpart
    assert "os.path.exists(USER)" in ks_key
    assert "os.path.exists(STORAGE)" in ks_key
    assert "if DEFAULT_TZ and '..' not in DEFAULT_TZ" in ks_key
    assert "clearpart --all --initlabel\n" not in ks_key
    assert "seed.get('disk')" in ks_key


def test_build_pxe_kickstart_rejects_disallowed_parameters() -> None:
    """build_pxe_kickstart rejects whitespace, quotes, backslash, $, backtick, and control chars."""
    osbuild_base = "ostreecontainer --url=/run/install/repo/container --transport=oci\n"
    osbuild_ks = (
        "%include /run/install/repo/osbuild-base.ks\n"
        "text\nlang en_US.UTF-8\ntimezone --utc Etc/UTC\n"
        "%include /tmp/awnix-storage.ks\n%include /tmp/awnix-user.ks\n"
    )
    valid_ks = build_pxe_kickstart(
        name="awnix-hypr",
        base_url="http://192.0.2.112:8141",
        osbuild_base_txt=osbuild_base,
        osbuild_txt=osbuild_ks,
        oobe_url="https://aitherium.com/os/",
        llm_url="http://127.0.0.1:10000/v1",
        ssh_password="awnix",
    )
    post_headers = [ln for ln in valid_ks.splitlines() if ln.strip().startswith("%post")]
    assert post_headers == [
        "%post --nochroot --log=/tmp/awnix-pxe-nochroot.log",
        "%post --log=/tmp/awnix-pxe-post.log",
        "%post --nochroot --log=/tmp/awnix-ack.log",
    ]
    # Empty ssh_password disables sshpw cleanly
    ks_no_pw = build_pxe_kickstart(
        name="awnix-hypr",
        base_url="http://192.0.2.112:8141",
        osbuild_base_txt=osbuild_base,
        osbuild_txt=osbuild_ks,
        ssh_password="",
    )
    assert "sshpw " not in ks_no_pw

    bad_cases = [
        {"llm_url": "http://x\n%post\nid"},
        {"ssh_password": "awnix\n%post\nid"},
        {"oobe_url": "https://aitherium.com/os/\n%post\nid"},
        {"name": "awnix\n%post"},
        {"base_url": "http://x\n%post"},
        {"llm_url": 'http://x"y'},
        {"oobe_url": "https://x'y"},
        {"ssh_password": "a\\b"},
        {"name": "awnix$id"},
        {"base_url": "http://x`id`"},
        {"llm_url": "http://x y"},
        {"ssh_password": "pw\x00"},
    ]
    for overrides in bad_cases:
        kwargs = {
            "name": "awnix-hypr",
            "base_url": "http://192.0.2.112:8141",
            "osbuild_base_txt": osbuild_base,
            "osbuild_txt": osbuild_ks,
            "oobe_url": "https://aitherium.com/os/",
            "llm_url": "http://127.0.0.1:10000/v1",
            "ssh_password": "awnix",
            **overrides,
        }
        with pytest.raises(ValueError):
            build_pxe_kickstart(**kwargs)


def test_build_pxe_kickstart_pre_rejects_pubkey_pwhash_and_llm_url_injection(
    tmp_path: Path,
) -> None:
    """%pre seed parser rejects injection in SSH keys/hashes/URLs and trailing-newline users."""
    import http.server
    import re
    import shlex
    import subprocess
    import threading

    osbuild_base = "ostreecontainer --url=/run/install/repo/container --transport=oci\n"
    osbuild_ks = (
        "%include /run/install/repo/osbuild-base.ks\n"
        "text\nlang en_US.UTF-8\ntimezone --utc Etc/UTC\n"
        "%include /tmp/awnix-storage.ks\n%include /tmp/awnix-user.ks\n"
    )
    evil_key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest " $(id)\n%post\nid'
    trailing_bs_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest trailingbs\\"
    dollar_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest $(id)"
    backtick_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest `id`"
    good_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGood alice@awnix"
    evil_pwhash = "$6$salt$hash\n%post\nid"
    evil_llm = "http://127.0.0.1:10000/v1\n%post\nid"

    ks = build_pxe_kickstart(
        name="awnix-hypr",
        base_url="http://10.0.0.5:8141",
        osbuild_base_txt=osbuild_base,
        osbuild_txt=osbuild_ks,
        pubkey=evil_key,
        default_user="alice",
        default_password_hash=evil_pwhash,
        llm_url="http://127.0.0.1:10000/v1",
    )
    post_headers = [ln for ln in ks.splitlines() if ln.strip().startswith("%post")]
    assert post_headers == [
        "%post --nochroot --log=/tmp/awnix-pxe-nochroot.log",
        "%post --log=/tmp/awnix-pxe-post.log",
        "%post --nochroot --log=/tmp/awnix-ack.log",
    ]
    # Extract the http_seed_pre Python body
    pre_start = ks.index("%pre --interpreter=/usr/bin/python3 --log=/tmp/awnix-pxe-seed.log\n")
    pre_body_start = ks.index("\n", pre_start) + 1
    pre_end = ks.index("\n%end\n", pre_body_start)
    pre_py = ks[pre_body_start:pre_end]

    # Verify USER_RE extracted from %pre rejects trailing newline
    user_re_match = re.search(r"USER_RE = re\.compile\(r'([^']+)'\)", pre_py)
    assert user_re_match is not None
    user_re = re.compile(user_re_match.group(1))
    assert user_re.match("alice") is not None
    assert user_re.match("alice\n") is None

    seed_payload = json.dumps({
        "schema": 1,
        "admin": {
            "name": "alice",
            "ssh_keys": [evil_key, trailing_bs_key, dollar_key, backtick_key, good_key],
            "password_hash": evil_pwhash,
        },
        "llm_url": evil_llm,
        "timezone": "America/Los_Angeles",
    }).encode("utf-8")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(seed_payload)

        def log_message(self, format: str, *args: object) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        user_ks = tmp_path / "awnix-user.ks"
        storage_ks = tmp_path / "awnix-storage.ks"
        copy_dir = tmp_path / "seed-copy"
        cmdline_file = tmp_path / "cmdline"
        cmdline_file.write_text(
            f"quiet awnix.seed=http://127.0.0.1:{port}/seed/test.json\n",
            encoding="utf-8",
        )
        patched_py = (
            pre_py.replace(
                "STORAGE, USER, COPY = '/tmp/awnix-storage.ks', '/tmp/awnix-user.ks', '/tmp/awnix-seed-copy'",
                f"STORAGE, USER, COPY = {str(storage_ks)!r}, {str(user_ks)!r}, {str(copy_dir)!r}",
            )
            .replace("open('/proc/cmdline')", f"open({str(cmdline_file)!r})")
        )
        proc = subprocess.run(
            [sys.executable, "-c", patched_py],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert user_ks.is_file()
        user_txt = user_ks.read_text(encoding="utf-8")
        assert "%post" not in user_txt
        assert "$(id)" not in user_txt
        assert "trailingbs" not in user_txt
        assert "`id`" not in user_txt
        assert good_key in user_txt
        sshkey_lines = [ln for ln in user_txt.splitlines() if ln.startswith("sshkey ")]
        assert len(sshkey_lines) == 1
        for ln in sshkey_lines:
            parts = shlex.split(ln)
            assert len(parts) == 3 and parts[2] == good_key
        assert "user --name=alice --groups=wheel --lock" in user_txt
        assert not (copy_dir / "llm_url").exists()
    finally:
        srv.shutdown()
        srv.server_close()


def test_build_pxe_kickstart_seeds_setup_json_v2() -> None:
    ks = build_pxe_kickstart(
        name="awnix-hypr",
        base_url="http://192.0.2.112:8141",
        osbuild_base_txt="ostreecontainer --url=/run/install/repo/container --transport=oci\n",
        osbuild_txt="%include /run/install/repo/osbuild-base.ks\ntext\nlang en_US.UTF-8\n",
    )
    assert "/etc/awnix/setup.json" in ks
    assert '"version": 2' in ks
    assert "chmod 0644 /etc/awnix/setup.json" in ks


def test_verify_image_files_blocks_sibling_prefix_and_rootfs_traversal(tmp_path: Path) -> None:
    art = tmp_path / "artifacts"
    sibling = tmp_path / "artifacts_evil"
    art.mkdir()
    sibling.mkdir()
    (sibling / "secret").write_bytes(b"SECRET")
    store = BootStore(tmp_path / "awboot.db")
    store.register_image(
        BootImage(
            name="evil",
            arch=Arch.X86_64,
            kernel="../artifacts_evil/secret",
            rootfs_url="../artifacts_evil/secret",
            sha256="0" * 64,
        )
    )
    res = store.verify_image_files("evil", art)
    assert res["ok"] is False
    errors = {c["artifact"]: c.get("error") for c in res["checks"]}
    assert errors["kernel"] == "path escapes artifacts_dir"
    assert errors["rootfs"] == "path escapes artifacts_dir"


def test_claim_pxe_once_is_atomic(tmp_path: Path) -> None:
    store = BootStore(tmp_path / "awboot.db")
    store.register_image(BootImage(name="img1", arch=Arch.X86_64, kernel="vmlinuz"))
    store.upsert_host(
        HostRecord(
            mac="02:00:5e:00:53:cc",
            hostname="atomic-box",
            arch=Arch.X86_64,
            image_name="img1",
            state=HostState.PXE_ONCE,
        )
    )
    first = store.claim_pxe_once("02:00:5e:00:53:cc", last_ip="10.0.0.5")
    second = store.claim_pxe_once("02:00:5e:00:53:cc", last_ip="10.0.0.6")
    assert first is not None and first.state == HostState.INSTALLING
    assert second is None


def test_ipxe_sanitizes_newlines_and_reimage_blocks_ssh_option_injection() -> None:
    from awboot.ipxe import render_ipxe

    host = HostRecord(
        mac="02:00:5e:00:53:dd",
        hostname="box\nchain http://evil.example/boot.ipxe",
        arch=Arch.X86_64,
        image_name="img1",
        state=HostState.PXE_ONCE,
        extra_kargs="quiet\nshell",
    )
    img = BootImage(name="img1", arch=Arch.X86_64, kernel="vmlinuz")
    script = render_ipxe(host, img, base_url="http://127.0.0.1:8141")
    for ln in script.splitlines():
        assert not ln.startswith("chain http://evil.example")
        assert ln != "shell"

    from awboot.reimage import ReimageSpec, run_remote_reimage

    with pytest.raises(ValueError, match="invalid ssh_target"):
        run_remote_reimage(ReimageSpec(ssh_target="-oProxyCommand=id", image="img:latest"))


def test_proxydhcp_empty_opt53_and_long_bootfile() -> None:
    from awboot.proxydhcp import DHCP_MAGIC_COOKIE, build_proxy_reply, parse_pxe_packet

    hdr = bytearray(236)
    hdr[0] = 1  # BOOTREQUEST
    hdr[1] = 1
    hdr[2] = 6
    # Option 53 with length 0 must not raise IndexError
    pkt = bytes(hdr) + DHCP_MAGIC_COOKIE + bytes([53, 0, 255])
    assert parse_pxe_packet(pkt) is None

    with pytest.raises(ValueError, match="255-byte"):
        build_proxy_reply(
            {
                "msg_type": 1,
                "is_http_boot": True,
                "xid": b"\x01\x02\x03\x04",
                "flags": 0,
                "chaddr": b"\x02\x00\x5e\x00\x53\xee",
            },
            server_ip="127.0.0.1",
            bootfile="a" * 260,
        )


def test_reimage_script_syntax_and_nmconnection_quoting_with_spaces_and_quotes(
    tmp_path: Path,
) -> None:
    import os
    import subprocess

    # Zero SyntaxWarning on fresh import
    warn_proc = subprocess.run(
        [sys.executable, "-W", "error::SyntaxWarning", "-c", "import awboot.reimage"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert warn_proc.returncode == 0, warn_proc.stderr

    script = build_remote_reimage_script(
        ReimageSpec(ssh_target="ops@100.64.0.10", image="localhost/awnix:latest", dry_run=False)
    )
    # Entire rendered bash script must parse cleanly with bash -n
    bash_check = subprocess.run(
        ["bash", "-n"],
        input=script,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert bash_check.returncode == 0, bash_check.stderr

    # Execute the exact rendered nmconnection sh -c line on a filename with spaces
    # AND a single quote
    grep_lines = [ln.strip() for ln in script.splitlines() if "grep -v '^interface-name='" in ln]
    assert len(grep_lines) == 1
    assert r'\"\$1\"' in grep_lines[0] and r'\"\$2\"' in grep_lines[0]

    src_dir = tmp_path / "src"
    deploy_dir = tmp_path / "deploy"
    (deploy_dir / "etc" / "NetworkManager" / "system-connections").mkdir(parents=True)
    (deploy_dir / "etc" / "ssh" / "sshd_config.d").mkdir(parents=True)
    src_dir.mkdir()
    nm_name = "Bob's Wired connection 1.nmconnection"
    src_file = src_dir / nm_name
    src_file.write_text(
        "[connection]\nid=Wired\ninterface-name=eth0\ntype=ethernet\n", encoding="utf-8"
    )

    cmd_grep = grep_lines[0].removeprefix("sudo -n ")
    run_grep = subprocess.run(
        ["bash", "-c", cmd_grep],
        env={
            "PATH": os.environ.get("PATH", ""),
            "src": str(src_file),
            "base": nm_name,
            "DEPLOY": str(deploy_dir),
        },
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert run_grep.returncode == 0, run_grep.stderr
    dst_file = deploy_dir / "etc" / "NetworkManager" / "system-connections" / nm_name
    assert dst_file.is_file()
    out_txt = dst_file.read_text(encoding="utf-8")
    assert "interface-name=" not in out_txt
    assert "type=ethernet" in out_txt
    assert (dst_file.stat().st_mode & 0o777) == 0o600

    # Execute the exact rendered sshd_config printf line and verify two clean lines
    ssh_lines = [
        ln.strip()
        for ln in script.splitlines()
        if "99-awboot-ssh.conf" in ln and "printf" in ln
    ]
    assert len(ssh_lines) == 1
    cmd_ssh = ssh_lines[0].removeprefix("sudo -n ")
    run_ssh = subprocess.run(
        ["bash", "-c", cmd_ssh],
        env={"PATH": os.environ.get("PATH", ""), "DEPLOY": str(deploy_dir)},
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert run_ssh.returncode == 0, run_ssh.stderr
    ssh_conf = (
        deploy_dir / "etc" / "ssh" / "sshd_config.d" / "99-awboot-ssh.conf"
    ).read_text(encoding="utf-8")
    assert ssh_conf == "PermitRootLogin prohibit-password\nPubkeyAuthentication yes\n"

