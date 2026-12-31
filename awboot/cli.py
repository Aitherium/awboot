"""awboot CLI — manage PXE/iPXE/HTTP Boot hosts, verified images, servers,
and remote bootc reimages.
"""
from __future__ import annotations

import argparse
import contextlib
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
    updated = store.set_host_state(
        args.mac, HostState.PXE_ONCE, image_name=args.image, reason="cli pxe-once"
    )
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


def _build_seed_defaults(args: argparse.Namespace) -> Optional[dict]:
    defaults: dict = {}
    seed_file = getattr(args, "seed_file", None)
    if seed_file:
        p = Path(seed_file).expanduser()
        if p.is_file():
            defaults.update(json.loads(p.read_text(encoding="utf-8")))
    keys: List[str] = list(defaults.get("ssh_keys") or [])
    pubkey_arg = getattr(args, "default_ssh_pubkey", "") or ""
    if pubkey_arg:
        pk = Path(pubkey_arg).expanduser()
        if pk.is_file():
            for ln in pk.read_text(encoding="utf-8").splitlines():
                s = ln.strip()
                if s and not s.startswith("#"):
                    keys.append(s)
        else:
            keys.append(pubkey_arg.strip())
    if keys:
        defaults["ssh_keys"] = list(dict.fromkeys(keys))
    admin_name = getattr(args, "default_admin", "") or ""
    pw_hash = getattr(args, "default_password_hash", "") or ""
    if admin_name or pw_hash:
        adm = dict(defaults.get("admin") or {})
        if admin_name:
            adm["name"] = admin_name
        if pw_hash:
            adm["password_hash"] = pw_hash
        if keys:
            adm["ssh_keys"] = list(dict.fromkeys([*(adm.get("ssh_keys") or []), *keys]))
        defaults["admin"] = adm
    if getattr(args, "default_wipe", False):
        defaults["disk"] = defaults.get("disk") or "auto"
        defaults["wipe"] = True
    tz = getattr(args, "default_timezone", "") or ""
    if tz:
        defaults["timezone"] = tz
    llm_url = getattr(args, "default_llm_url", "") or ""
    if llm_url:
        defaults["llm_url"] = llm_url
    return defaults or None


def cmd_serve(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    store = _store_for(args)
    artifacts_dir = Path(args.artifacts_dir or (state_dir / "artifacts"))
    tftp_dir = Path(args.tftp_dir or (state_dir / "tftp"))

    public_url = args.public_url or (
        f"http://{args.server_ip}:{args.http_port}"
        if args.server_ip and args.server_ip not in ("0.0.0.0", "127.0.0.1")
        else None
    )
    seed_defaults = _build_seed_defaults(args)
    http_srv = BootHTTPServer(
        store,
        artifacts_dir,
        bind_host=args.bind,
        port=args.http_port,
        public_base_url=public_url,
        default_image=getattr(args, "default_image", None) or None,
        seed_defaults=seed_defaults,
    )
    http_port = http_srv.start()

    proxy_srv: Optional[ProxyDHCPServer] = None
    tftp_srv: Optional[TFTPServer] = None
    if not args.no_proxydhcp:
        def _resolve_bootfile(req: dict) -> str:
            if req.get("is_ipxe"):
                return f"{http_srv.base_url}/boot/{req['mac']}.ipxe"
            if req.get("is_http_boot"):
                iso = artifacts_dir / "awnix-ai-x86_64.iso"
                if iso.is_file():
                    return f"{http_srv.base_url}/artifacts/awnix-ai-x86_64.iso"
                return f"{http_srv.base_url}/boot/{req['mac']}.ipxe"
            return "ipxe-arm64.efi" if str(req.get("arch")) == "Arch.AARCH64" else "ipxe-x86_64.efi"

        proxy_srv = ProxyDHCPServer(
            bind_host=args.bind,
            port=args.proxydhcp_port,
            server_ip=args.server_ip,
            http_base_url=http_srv.base_url,
            bootfile_resolver=_resolve_bootfile,
            on_event=store.record_event,
        )
        proxy_srv.start()
    if not args.no_tftp:
        autoexec = tftp_dir / "autoexec.ipxe"
        if not autoexec.exists():
            autoexec.write_text(
                "#!ipxe\n"
                "dhcp\n"
                f"chain {http_srv.base_url}/boot/${{net0/mac}}.ipxe || "
                f"chain {http_srv.base_url}/boot/${{mac}}.ipxe\n",
                encoding="utf-8",
            )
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


def cmd_usb_write(args: argparse.Namespace) -> int:
    """Flash an ISO onto a Windows USB PhysicalDrive with a strict BusType=USB guard."""
    import base64
    import subprocess

    def _to_win(p: str) -> str:
        if p.startswith("/var/mnt/"):
            d = p[len("/var/mnt/") : len("/var/mnt/") + 1].upper()
            return f"{d}:{p[len('/var/mnt/X'):].replace('/', chr(92))}"
        if p.startswith("/mnt/"):
            d = p[len("/mnt/") : len("/mnt/") + 1].upper()
            return f"{d}:{p[len('/mnt/X'):].replace('/', chr(92))}"
        return p

    iso_win = _to_win(str(args.iso))
    seed_win = _to_win(str(args.seed)) if getattr(args, "seed", "") else ""

    if not args.yes:
        _print({
            "dry_run": True,
            "iso": iso_win,
            "disk": args.disk,
            "seed": seed_win or None,
            "note": "Re-run with --yes to trigger elevated USB-only raw write.",
        }, args.json)
        return 0

    seed_block = ""
    if seed_win:
        seed_esc = seed_win.replace("'", "''")
        seed_block = (
            f"""
    Write-Host "Appending 16 MB FAT32 AWNIX_SEED partition from {seed_esc}..." -ForegroundColor Cyan
    $sp = New-Partition -DiskNumber $diskNum -Size 16MB -AssignDriveLetter
    Format-Volume -Partition $sp -FileSystem FAT32 -NewFileSystemLabel "AWNIX_SEED" """
            f"""-Confirm:$false | Out-Null
    $dstSeed = "$($sp.DriveLetter):\\"
    if (Test-Path '{seed_esc}' -PathType Container) {{
        Copy-Item (Join-Path '{seed_esc}' '*') -Destination $dstSeed -Force
    }} else {{
        Copy-Item '{seed_esc}' -Destination (Join-Path $dstSeed 'awnix-seed.json') -Force
    }}
    Write-Host "AWNIX_SEED partition ready on $($sp.DriveLetter): """
            """(single-stick zero-touch install!)" -ForegroundColor Green
"""
        )

    ps_body = (
        f"""
$ErrorActionPreference = 'Stop'
$diskNum = {int(args.disk)}
$isoPath = '{iso_win.replace("'", "''")}'
$d = Get-Disk -Number $diskNum
if ($d.BusType -ne 'USB') {{
    Write-Host "REFUSED: Disk $diskNum ($($d.FriendlyName)) """
        """has BusType=$($d.BusType), NOT USB!" -ForegroundColor Red
    Read-Host "Press Enter to close"
    exit 2
}
if (-not (Test-Path $isoPath)) {
    Write-Host "ISO not found: $isoPath" -ForegroundColor Red
    Read-Host "Press Enter to close"
    exit 1
}
$size = (Get-Item $isoPath).Length
Write-Host "Flashing $isoPath ($([math]::Round($size/1GB,2)) GB) -> """
        """Disk $diskNum ($($d.FriendlyName), USB)..." -ForegroundColor Cyan
Get-Partition -DiskNumber $diskNum -ErrorAction SilentlyContinue """
        """| Remove-Partition -Confirm:$false -ErrorAction SilentlyContinue
Clear-Disk -Number $diskNum -RemoveData -RemoveOEM -Confirm:$false -ErrorAction SilentlyContinue
Set-Disk -Number $diskNum -IsOffline $false -IsReadOnly $false -ErrorAction SilentlyContinue
$raw = "\\\\.\\PhysicalDrive$diskNum"
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RawDisk {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern SafeFileHandle CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    public static FileStream OpenWrite(string path) {
        SafeFileHandle h = CreateFile(path, 0xC0000000u, 0x00000003u, """
        """IntPtr.Zero, 3u, 0x80000000u, IntPtr.Zero);
        if (h.IsInvalid) throw new System.ComponentModel.Win32Exception("""
        """Marshal.GetLastWin32Error());
        return new FileStream(h, FileAccess.ReadWrite, 4 * 1024 * 1024, false);
    }
}
"@
$src = [System.IO.File]::OpenRead($isoPath)
$dst = [RawDisk]::OpenWrite($raw)
$buf = New-Object byte[] (4 * 1024 * 1024)
$written = [int64]0
$lastPct = -1
try {
    while (($n = $src.Read($buf, 0, $buf.Length)) -gt 0) {
        $pad = if (($n % 512) -eq 0) { $n } else { $n + (512 - ($n % 512)) }
        if ($pad -gt $n) { [Array]::Clear($buf, $n, $pad - $n) }
        $dst.Write($buf, 0, $pad)
        $written += $n
        $pct = [int](($written * 100) / $size)
        if ($pct -ne $lastPct -and ($pct % 5) -eq 0) {
            Write-Host ("  " + $pct + "% (" + [math]::Round($written/1MB,0) """
        """+ " MB / " + [math]::Round($size/1MB,0) + " MB)")
            $lastPct = $pct
        }
    }
    $dst.Flush()
    Write-Host "DONE! Flashed $([math]::Round($written/1GB,2)) GB to Disk $diskNum. """
        f"""Safe to eject and boot Framework laptops!" -ForegroundColor Green
}} finally {{
    $src.Close()
    $dst.Close()
    Update-Disk -Number $diskNum -ErrorAction SilentlyContinue
}}
{seed_block}
Read-Host "Press Enter to close"
"""
    )
    enc = base64.b64encode(ps_body.encode("utf-16le")).decode("ascii")
    ps_exe = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    if not os.path.exists(ps_exe):
        ps_exe = "powershell.exe"
    cmd = [
        ps_exe, "-NoProfile", "-Command",
        "Start-Process powershell.exe -Verb RunAs "
        f"-ArgumentList '-NoProfile','-EncodedCommand','{enc}'",
    ]
    subprocess.run(cmd, stdin=subprocess.DEVNULL, check=True)
    _print(
        {
            "launched": True,
            "iso": iso_win,
            "disk": args.disk,
            "note": "Approve the Windows UAC prompt to flash.",
        },
        args.json,
    )
    return 0


def cmd_host_logs(args: argparse.Namespace) -> int:
    from .models import normalize_mac
    mac = normalize_mac(args.mac)
    logs_dir = Path(args.state_dir) / "logs" / mac.replace(":", "-")
    files = sorted(logs_dir.glob("*.log")) if logs_dir.is_dir() else []
    if not files:
        _print({"mac": mac, "files": [], "tail": ""}, args.json)
        return 0
    latest = files[-1]
    lines = latest.read_text(encoding="utf-8", errors="replace").splitlines()
    tail = "\n".join(lines[-args.tail :])
    if args.json:
        _print(
            {
                "mac": mac,
                "files": [f.name for f in files],
                "latest_file": latest.name,
                "tail": tail,
            },
            True,
        )
    else:
        print(
            f"=== {latest.name} ({len(lines)} lines, "
            f"showing last {min(len(lines), args.tail)}) ==="
        )
        print(tail)
    return 0


def build_pxe_kickstart(
    *,
    name: str,
    base_url: str,
    osbuild_base_txt: str,
    osbuild_txt: str,
    has_container: bool = True,
    pubkey: str = "",
    ssh_password: str = "awnix",
    default_user: str = "",
    default_password_hash: str = "",
    unattended: bool = False,
    oobe_url: str = "https://aitherium.com/os/",
    llm_url: str = "http://127.0.0.1:10000/v1",
    timezone: str = "",
) -> str:
    """Assemble generic turnkey PXE kickstart from extracted osbuild-base.ks + osbuild.ks."""
    import base64 as _b64
    import re as _re

    def _validate_ks_token(field: str, val: str, *, allow_empty: bool = False) -> None:
        if not isinstance(val, str):
            raise ValueError(f"build_pxe_kickstart: {field} must be a string")
        if not val:
            if allow_empty:
                return
            raise ValueError(f"build_pxe_kickstart: {field} must not be empty")
        for ch in val:
            oc = ord(ch)
            if oc < 32 or oc == 127 or ch.isspace() or ch in "\"'\\$`":
                raise ValueError(
                    f"build_pxe_kickstart: {field} contains disallowed character {ch!r}"
                )

    _validate_ks_token("name", name)
    _validate_ks_token("base_url", base_url)
    _validate_ks_token("oobe_url", oobe_url)
    _validate_ks_token("llm_url", llm_url)
    _validate_ks_token("ssh_password", ssh_password, allow_empty=True)

    base = base_url.rstrip("/")
    base_txt = (
        osbuild_base_txt.replace("/run/install/repo/container", "/tmp/awnix-container")
        .replace("\r\n", "\n")
    )
    body = (
        osbuild_txt.replace("%include /run/install/repo/osbuild-base.ks\n", "")
        .replace("%include /run/install/repo/osbuild-base.ks\r\n", "")
        .replace("\r\n", "\n")
    )
    if (
        timezone
        and ".." not in timezone
        and _re.match(r"^[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+){0,2}$", timezone)
    ):
        if _re.search(r"(?m)^timezone\s+", body):
            body = _re.sub(r"(?m)^timezone\s+.*$", f"timezone {timezone} --utc", body)
        else:
            body = f"timezone {timezone} --utc\n" + body
    else:
        body = _re.sub(
            r"(?m)^timezone\s+(?:--utc\s+)?(?:UTC|Etc/UTC)\s*$",
            "timezone America/Los_Angeles --utc",
            body,
        )

    ssh_pw_line = f"sshpw --username=root --plaintext {ssh_password}\n" if ssh_password else ""
    if pubkey:
        b64_key = _b64.b64encode((pubkey.rstrip("\r\n") + "\n").encode("utf-8")).decode("ascii")
        key_inject = (
            "mkdir -p /root/.ssh && chmod 700 /root/.ssh "
            f"&& printf '%s' '{b64_key}' | base64 -d >> /root/.ssh/authorized_keys "
            "&& chmod 600 /root/.ssh/authorized_keys\n"
        )
    else:
        key_inject = ""
    fetch_block = ""
    if has_container:
        fetch_block = (
            "%pre --erroronfail --log=/tmp/awnix-pxe-fetch.log\n"
            "set -e\n"
            "(set -o pipefail) 2>/dev/null && set -o pipefail\n"
            f"{key_inject}"
            "mkdir -p /tmp/awnix-container\n"
            f'echo "awboot: streaming {name} OCI container from {base}..." '
            "> /dev/console 2>/dev/null || true\n"
            "for attempt in 1 2 3; do\n"
            "  rm -rf /tmp/awnix-container/*\n"
            "  if curl --retry 5 --retry-delay 2 --retry-all-errors -fSL "
            f"{base}/artifacts/{name}/container.tar "
            "| tar -xf - -C /tmp/awnix-container; then\n"
            "    break\n"
            "  fi\n"
            '  [ "$attempt" -eq 3 ] && exit 1\n'
            '  echo "awboot: container stream interrupted (attempt $attempt/3), '
            'retrying in 3s..." > /dev/console 2>/dev/null || true\n'
            "  sleep 3\n"
            "done\n"
            'echo "awboot: container ready in /tmp/awnix-container" '
            "> /dev/console 2>/dev/null || true\n"
            "%end\n\n"
        )
    elif key_inject:
        fetch_block = f"%pre --log=/tmp/awnix-pxe-ssh.log\n{key_inject}%end\n\n"

    # Generic HTTP awnix.seed= + optional --default-user / --unattended fallback.
    # Placed right BEFORE %include /tmp/awnix-storage.ks (after osbuild.ks's USB %pre
    # so osbuild.ks does not truncate the files when no USB seed is attached).
    def_user_lit = json.dumps(default_user)
    def_pwhash_lit = json.dumps(default_password_hash)
    def_pubkey_lit = json.dumps(pubkey)
    unatt_lit = "True" if unattended else "False"
    tz_lit = json.dumps(timezone)
    llm_lit = json.dumps(llm_url)

    http_seed_pre = (
        "%pre --interpreter=/usr/bin/python3 --log=/tmp/awnix-pxe-seed.log\n"
        "import json, os, re, subprocess, urllib.request\n"
        "STORAGE, USER, COPY = '/tmp/awnix-storage.ks', "
        "'/tmp/awnix-user.ks', '/tmp/awnix-seed-copy'\n"
        "DEFAULT_USER = " + def_user_lit + "\n"
        "DEFAULT_PW_HASH = " + def_pwhash_lit + "\n"
        "DEFAULT_PUBKEY = " + def_pubkey_lit + "\n"
        "UNATTENDED = " + unatt_lit + "\n"
        "DEFAULT_TZ = " + tz_lit + "\n"
        "DEFAULT_LLM = " + llm_lit + "\n"
        "USER_RE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}\\Z')\n"
        "KEY_RE = re.compile(r'^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|"
        "sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+(?: [^\\r\\n\"\\\\$`\\x00-\\x1f\\x7f]*)?\\Z')\n"
        "def safe_line_token(val):\n"
        "    if not isinstance(val, str) or not val:\n"
        "        return ''\n"
        "    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in val):\n"
        "        return ''\n"
        "    return val\n"
        "def sh(argv):\n"
        "    try:\n"
        "        return subprocess.run("
        "argv, capture_output=True, text=True, timeout=30).stdout.strip()\n"
        "    except Exception:\n"
        "        return ''\n"
        "seed = None\n"
        "if not os.path.exists(COPY + '/awnix-seed.json'):\n"
        "    try:\n"
        "        cmdline = open('/proc/cmdline').read()\n"
        "    except Exception:\n"
        "        cmdline = ''\n"
        "    m = re.search(r'(?:^|\\s)awnix\\.seed=(\\S+)', cmdline)\n"
        "    if m:\n"
        "        try:\n"
        "            raw = urllib.request.urlopen(m.group(1), timeout=15).read().decode('utf-8')\n"
        "            parsed = json.loads(raw)\n"
        "            if isinstance(parsed, dict) and parsed.get('schema') == 1:\n"
        "                seed = parsed\n"
        "                os.makedirs(COPY, exist_ok=True)\n"
        "                open(COPY + '/awnix-seed.json', 'w').write(raw)\n"
        "                os.chmod(COPY + '/awnix-seed.json', 0o600)\n"
        "        except Exception as exc:\n"
        "            print('awboot-pre: HTTP seed fetch failed:', exc)\n"
        "if isinstance(seed, dict):\n"
        "    os.makedirs(COPY, exist_ok=True)\n"
        "    adm = seed.get('admin') or {}\n"
        "    aname = str(adm.get('name') or DEFAULT_USER or '')\n"
        "    if USER_RE.match(aname) and aname != 'root':\n"
        "        keys = [k.strip() for k in (adm.get('ssh_keys') or []) "
        "if isinstance(k, str) and not any(ord(c) < 32 or ord(c) == 127 "
        "for c in k.strip()) and KEY_RE.match(k.strip())]\n"
        "        dpk = DEFAULT_PUBKEY.strip() if isinstance(DEFAULT_PUBKEY, str) else ''\n"
        "        if dpk and not any(ord(c) < 32 or ord(c) == 127 for c in dpk) "
        "and KEY_RE.match(dpk) and dpk not in keys:\n"
        "            keys.append(dpk)\n"
        "        raw_ph = adm.get('password_hash')\n"
        "        ph = safe_line_token(raw_ph if raw_ph is not None else DEFAULT_PW_HASH)\n"
        "        cred = ('--iscrypted --password=%s' % ph) if ph.startswith('$') else '--lock'\n"
        "        lines = ['rootpw --lock', 'user --name=%s --groups=wheel %s' % (aname, cred)]\n"
        "        lines += ['sshkey --username=%s \"%s\"' % (aname, k) for k in keys]\n"
        "        open(USER, 'w').write('\\n'.join(lines) + '\\n')\n"
        "        open(COPY + '/admin', 'w').write(aname)\n"
        "    if seed.get('wipe') is True or UNATTENDED:\n"
        "        rows = json.loads("
        "sh(['lsblk', '-J', '-d', '-o', 'NAME,TYPE,RM,TRAN,RO']) or '{\"blockdevices\": []}')\n"
        "        cands = [r['name'] for r in rows.get('blockdevices', []) "
        "if r.get('type') == 'disk' and not r.get('rm') and not r.get('ro') "
        "and (r.get('tran') or '') != 'usb' "
        "and not r['name'].startswith(('loop', 'sr', 'zram', 'ram'))]\n"
        "        req_disk = str(seed.get('disk') or '').strip()\n"
        "        if req_disk.startswith('/dev/'):\n"
        "            req_disk = req_disk[5:]\n"
        "        target_disk = None\n"
        "        if req_disk and req_disk != 'auto':\n"
        "            if re.match(r'^[A-Za-z0-9_.-]+$', req_disk) and req_disk in cands:\n"
        "                target_disk = req_disk\n"
        "            else:\n"
        "                print('awboot-pre: requested disk %r not in candidates %s; "
        "refusing wipe' % (req_disk, cands))\n"
        "        elif len(cands) == 1:\n"
        "            target_disk = cands[0]\n"
        "        else:\n"
        "            print('awboot-pre: refusing unattended clearpart with %d "
        "candidate disks: %s' % (len(cands), cands))\n"
        "        if target_disk:\n"
        "            open(STORAGE, 'w').write("
        "f'ignoredisk --only-use={target_disk}\\n"
        "clearpart --all --initlabel --disklabel=gpt --drives={target_disk}\\n"
        "reqpart --add-boot\\npart / --grow --fstype=xfs --ondisk={target_disk}\\n')\n"
        "            open(COPY + '/disk', 'w').write('/dev/' + target_disk)\n"
        "    tz = str(seed.get('timezone') or DEFAULT_TZ or '').strip()\n"
        "    if tz and '..' not in tz and "
        "re.match(r'^[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+){0,2}$', tz):\n"
        "        open(COPY + '/timezone', 'w').write(tz)\n"
        "    raw_llm = seed.get('llm_url')\n"
        "    llm = safe_line_token(raw_llm if raw_llm is not None else DEFAULT_LLM)\n"
        "    if llm:\n"
        "        open(COPY + '/llm_url', 'w').write(llm)\n"
        "elif not os.path.exists(COPY + '/awnix-seed.json') "
        "and (UNATTENDED or DEFAULT_USER or DEFAULT_TZ):\n"
        "    os.makedirs(COPY, exist_ok=True)\n"
        "    if DEFAULT_USER and USER_RE.match(DEFAULT_USER) and DEFAULT_USER != 'root' "
        "and (not os.path.exists(USER) or os.path.getsize(USER) == 0):\n"
        "        dph = safe_line_token(DEFAULT_PW_HASH)\n"
        "        cred = ('--iscrypted --password=%s' % dph) if dph.startswith('$') else '--lock'\n"
        "        lines = ['rootpw --lock', "
        "'user --name=%s --groups=wheel %s' % (DEFAULT_USER, cred)]\n"
        "        dpk = DEFAULT_PUBKEY.strip() if isinstance(DEFAULT_PUBKEY, str) else ''\n"
        "        if dpk and not any(ord(c) < 32 or ord(c) == 127 for c in dpk) "
        "and KEY_RE.match(dpk):\n"
        "            lines.append('sshkey --username=%s \"%s\"' % (DEFAULT_USER, dpk))\n"
        "        open(USER, 'w').write('\\n'.join(lines) + '\\n')\n"
        "        open(COPY + '/admin', 'w').write(DEFAULT_USER)\n"
        "    if UNATTENDED and (not os.path.exists(STORAGE) or os.path.getsize(STORAGE) == 0):\n"
        "        rows = json.loads("
        "sh(['lsblk', '-J', '-d', '-o', 'NAME,TYPE,RM,TRAN,RO']) or '{\"blockdevices\": []}')\n"
        "        cands = [r['name'] for r in rows.get('blockdevices', []) "
        "if r.get('type') == 'disk' and not r.get('rm') and not r.get('ro') "
        "and (r.get('tran') or '') != 'usb' "
        "and not r['name'].startswith(('loop', 'sr', 'zram', 'ram'))]\n"
        "        if len(cands) == 1:\n"
        "            t = cands[0]\n"
        "            open(STORAGE, 'w').write("
        "f'ignoredisk --only-use={t}\\nclearpart --all --initlabel --disklabel=gpt --drives={t}\\n"
        "reqpart --add-boot\\npart / --grow --fstype=xfs --ondisk={t}\\n')\n"
        "            open(COPY + '/disk', 'w').write('/dev/' + t)\n"
        "        else:\n"
        "            print('awboot-pre: refusing unattended clearpart with %d "
        "candidate disks: %s' % (len(cands), cands))\n"
        "    if DEFAULT_TZ and '..' not in DEFAULT_TZ and "
        "re.match(r'^[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+){0,2}$', DEFAULT_TZ):\n"
        "        open(COPY + '/timezone', 'w').write(DEFAULT_TZ)\n"
        "%end\n\n"
    )
    if "%include /tmp/awnix-storage.ks" in body:
        body = body.replace(
            "%include /tmp/awnix-storage.ks",
            http_seed_pre + "%include /tmp/awnix-storage.ks",
            1,
        )
    else:
        body = http_seed_pre + body

    nochroot_block = (
        "\n%post --nochroot --log=/tmp/awnix-pxe-nochroot.log\n"
        f"# Remove installer-only nomodeset from bootc/ostree loader entries for {name}\n"
        "for d in /mnt/sysroot/boot/loader/entries /mnt/sysimage/boot/loader/entries "
        "/boot/loader/entries; do\n"
        '  if [ -d "$d" ]; then\n'
        '    for f in "$d"/*.conf; do\n'
        '      [ -f "$f" ] && sed -i "s/ nomodeset//g; s/nomodeset //g" "$f" || true\n'
        "    done\n"
        "  fi\n"
        "done\n"
        "ETC=\"\"\n"
        "for d in /mnt/sysroot/ostree/deploy/*/deploy/*.0/etc; do\n"
        '  [ -d "$d" ] && { ETC="$d"; break; }\n'
        "done\n"
        '[ -n "$ETC" ] || { [ -d /mnt/sysimage/etc ] && ETC=/mnt/sysimage/etc; }\n'
        '[ -n "$ETC" ] || ETC=/mnt/sysroot/etc\n'
        "C=/tmp/awnix-seed-copy\n"
        'TZ="$(cat $C/timezone 2>/dev/null || true)"\n'
        'if [ -n "$TZ" ] && { [ -f "/mnt/sysroot/usr/share/zoneinfo/$TZ" ] '
        '|| [ -f "/usr/share/zoneinfo/$TZ" ]; }; then\n'
        '  ln -sfn "../usr/share/zoneinfo/$TZ" "$ETC/localtime"\n'
        "fi\n"
        'if [ -f "$C/llm_url" ]; then\n'
        '  cp -f "$C/llm_url" "$ETC/awnix/llm_url" 2>/dev/null || true\n'
        "fi\n"
        "%end\n"
    )

    post_block = (
        "\n%post --log=/tmp/awnix-pxe-post.log\n"
        f"# Turnkey graphical OOBE configuration for {name} (generic, zero user/host hardcoding)\n"
        "if command -v grubby >/dev/null 2>&1; then\n"
        '  grubby --update-kernel=ALL --remove-args="nomodeset" || true\n'
        "fi\n"
        "for f in /boot/loader/entries/*.conf; do\n"
        '  [ -f "$f" ] && sed -i "s/ nomodeset//g; s/nomodeset //g" "$f" || true\n'
        "done\n"
        "systemctl set-default graphical.target\n"
        "if [ ! -e /var/lib/awnix/tz-auto.done ]; then\n"
        "  if [ -x /usr/libexec/awnix/awnix-tz-auto ]; then\n"
        "    /usr/libexec/awnix/awnix-tz-auto || true\n"
        "  elif command -v timedatectl >/dev/null 2>&1; then\n"
        "    timedatectl set-timezone America/Los_Angeles || true\n"
        "  fi\n"
        "fi\n"
        'ADMIN=""\n'
        'if [ -f /etc/awnix/install.json ]; then\n'
        '  ADMIN=$(python3 -c \'import json; print(json.load(open('
        '"/etc/awnix/install.json")).get("admin_user",""))\' 2>/dev/null || true)\n'
        "fi\n"
        'if [ -z "$ADMIN" ]; then\n'
        '  ADMIN=$(awk -F: \'$3>=1000 && $1!="nobody" && $1!="greetd" '
        "{print $1; exit}' /etc/passwd)\n"
        "fi\n"
        'if [ -n "$ADMIN" ]; then\n'
        "  cat > /etc/greetd/config.toml <<GREETD\n"
        "[terminal]\n"
        "vt = 1\n\n"
        "[initial_session]\n"
        "command = \"awnix-session\"\n"
        "user = \"${ADMIN}\"\n\n"
        "[default_session]\n"
        'command = "tuigreet --time --asterisks --remember --remember-session '
        "--greeting 'AitherOS (awnix) | Desktop: Alt+Space = Commands' "
        '--sessions /usr/share/wayland-sessions --cmd awnix-session"\n'
        "user = \"greetd\"\n"
        "GREETD\n"
        '  HOME_DIR=$(getent passwd "$ADMIN" | cut -d: -f6)\n'
        '  [ -n "$HOME_DIR" ] || HOME_DIR="/home/$ADMIN"\n'
        '  mkdir -p "$HOME_DIR/.config/hypr" "$HOME_DIR/.local/state/awnix"\n'
        '  touch "$HOME_DIR/.local/state/awnix/desktop-firstrun.done"\n'
        '  cat > "$HOME_DIR/.config/hypr/awnix-user.conf" <<HYPRUSER\n'
        "# Provisioned by awboot: AitherBrowser Living Desktop on first boot\n"
        f'exec-once = sh -c "sleep 2 && awnix-browser {oobe_url}"\n'
        "HYPRUSER\n"
        '  UID_NUM=$(id -u "$ADMIN" 2>/dev/null || echo 1000)\n'
        '  GID_NUM=$(id -g "$ADMIN" 2>/dev/null || echo 1000)\n'
        '  chown -R "${UID_NUM}:${GID_NUM}" "$HOME_DIR/.config" "$HOME_DIR/.local" || true\n'
        "  if [ ! -f /etc/awnix/setup.json ]; then\n"
        "    mkdir -p /etc/awnix\n"
        '    python3 - "$ADMIN" <<\'SETUPJSON\'\n'
        "import datetime, json, socket, sys\n"
        "doc = {\n"
        '    "version": 2,\n'
        '    "hostname": socket.gethostname() or "awnix",\n'
        '    "admin_user": sys.argv[1],\n'
        '    "ssh_key_fingerprints": [],\n'
        '    "core": [],\n'
        '    "installed": [],\n'
        '    "linked": False,\n'
        '    "link_host": None,\n'
        '    "steps": {},\n'
        '    "completed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(\n'
        '        timespec="seconds"\n'
        "    ),\n"
        "}\n"
        'with open("/etc/awnix/setup.json", "w", encoding="utf-8") as fh:\n'
        "    json.dump(doc, fh, indent=2)\n"
        '    fh.write("\\n")\n'
        "SETUPJSON\n"
        "    chmod 0644 /etc/awnix/setup.json\n"
        "  fi\n"
        "fi\n"
        "mkdir -p /etc/skel/.config/hypr /etc/skel/.local/state/awnix\n"
        "touch /etc/skel/.local/state/awnix/desktop-firstrun.done\n"
        "cat > /etc/skel/.config/hypr/awnix-user.conf <<SKELHYPR\n"
        "# Provisioned by awboot: AitherBrowser Living Desktop on first boot\n"
        f'exec-once = sh -c "sleep 2 && awnix-browser {oobe_url}"\n'
        "SKELHYPR\n"
        f'LLM_URL="{llm_url}"\n'
        'if [ -s /etc/awnix/llm_url ]; then LLM_URL=$(cat /etc/awnix/llm_url); fi\n'
        "mkdir -p /etc/awsh\n"
        "cat > /etc/awsh/shell.yaml <<AWSH\n"
        "offline: false\n"
        "inference_mode: auto\n"
        "llm_url: ${LLM_URL}\n"
        "identity_url: https://idp.aitherium.com/identity\n"
        "default_agent: aither\n"
        "AWSH\n"
        "%end\n"
    )

    ack_block = (
        "\n%post --nochroot --log=/tmp/awnix-ack.log\n"
        'ACK_URL=""\n'
        'MAC=""\n'
        "for tok in $(cat /proc/cmdline 2>/dev/null); do\n"
        '  case "$tok" in\n'
        '    awnix.ack=*) ACK_URL="${tok#awnix.ack=}" ;;\n'
        '    awnix.mac=*) MAC="${tok#awnix.mac=}" ;;\n'
        "  esac\n"
        "done\n"
        f'[ -z "$ACK_URL" ] && ACK_URL="{base}/api/v1/boot/ack"\n'
        '[ -z "$MAC" ] && MAC=$(cat /sys/class/net/e*/address 2>/dev/null | head -n 1)\n'
        'if [ -n "$MAC" ]; then\n'
        '  KVER=$(uname -r 2>/dev/null || echo "")\n'
        '  curl -fsS --max-time 10 -X POST -H "Content-Type: application/json" \\\n'
        '    -d "{\\"mac\\":\\"$MAC\\",\\"status\\":\\"ok\\",'
        '\\"os\\":\\"awnix-installer\\",\\"kernel\\":\\"$KVER\\"}" \\\n'
        '    "$ACK_URL" || true\n'
        "fi\n"
        "%end\n"
    )

    onerror_block = (
        "\n%onerror\n"
        'MAC=$(cat /sys/class/net/e*/address 2>/dev/null | head -n 1)\n'
        '[ -z "$MAC" ] && MAC="00:00:00:00:00:00"\n'
        "{ echo '=== anaconda.log ==='; tail -n 120 /tmp/anaconda.log 2>/dev/null; "
        "echo '=== packaging.log ==='; tail -n 80 /tmp/packaging.log 2>/dev/null; "
        "echo '=== awnix-pxe-fetch.log ==='; cat /tmp/awnix-pxe-fetch.log 2>/dev/null; "
        "echo '=== awnix-pxe-seed.log ==='; cat /tmp/awnix-pxe-seed.log 2>/dev/null; "
        "echo '=== dmesg ==='; dmesg | tail -n 80; } "
        f'| curl -fsS -X POST --data-binary @- "{base}/api/v1/hosts/$MAC/logs?source=onerror" '
        "|| true\n"
        "%end\n"
    )
    return (
        ssh_pw_line
        + base_txt.rstrip()
        + "\n\n"
        + fetch_block
        + body
        + nochroot_block
        + post_block
        + ack_block
        + onerror_block
    )


def cmd_image_import_iso(args: argparse.Namespace) -> int:
    import shutil
    import subprocess
    import tarfile
    import tempfile

    iso_path = Path(args.iso).resolve()
    if not iso_path.is_file():
        print(f"awboot: ISO not found: {iso_path}", file=sys.stderr)
        return 2
    state_dir = Path(args.state_dir)
    artifacts_dir = Path(args.artifacts_dir) if args.artifacts_dir else state_dir / "artifacts"
    target_dir = artifacts_dir / args.name
    target_dir.mkdir(parents=True, exist_ok=True)

    if shutil.which("bsdtar"):
        subprocess.run(["bsdtar", "-xf", str(iso_path), "-C", str(target_dir)], check=True)
    elif shutil.which("7z"):
        subprocess.run(["7z", "x", "-y", f"-o{target_dir}", str(iso_path)], check=True)
    elif shutil.which("xorriso"):
        subprocess.run(
            [
                "xorriso", "-osirrox", "on", "-indev", str(iso_path),
                "-extract", "/", str(target_dir),
            ],
            check=True,
        )
    elif sys.platform.startswith("linux") and shutil.which("mount"):
        mnt_dir = tempfile.mkdtemp(prefix="awboot-iso-mnt-")
        sudo_prefix = (
            ["sudo"]
            if (hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo"))
            else []
        )
        mounted = False
        try:
            subprocess.run(
                [*sudo_prefix, "mount", "-o", "loop,ro", str(iso_path), mnt_dir], check=True
            )
            mounted = True
            subprocess.run([*sudo_prefix, "cp", "-a", f"{mnt_dir}/.", f"{target_dir}/"], check=True)
        finally:
            if mounted:
                subprocess.run([*sudo_prefix, "umount", mnt_dir], check=False)
            with contextlib.suppress(OSError):
                os.rmdir(mnt_dir)
        if sudo_prefix and hasattr(os, "getuid") and hasattr(os, "getgid"):
            subprocess.run(
                [*sudo_prefix, "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(target_dir)],
                check=False,
            )
        subprocess.run(["chmod", "-R", "u+rwX,go+rX", str(target_dir)], check=False)
    else:
        print("awboot: need bsdtar, 7z, xorriso, or Linux mount to extract ISO", file=sys.stderr)
        return 2

    base_url = args.http_url.rstrip("/")
    container_dir = target_dir / "container"
    has_container = container_dir.is_dir()
    if has_container:
        tar_path = target_dir / "container.tar"
        with tarfile.open(tar_path, "w") as tf:
            for item in sorted(container_dir.iterdir()):
                tf.add(item, arcname=item.name)

    pubkey = ""
    if args.ssh_pubkey:
        pk = Path(args.ssh_pubkey).expanduser()
        if pk.is_file():
            pubkey = pk.read_text(encoding="utf-8").strip().splitlines()[0].strip()

    ks_base = target_dir / "osbuild-base.ks"
    ks_orig = target_dir / "osbuild.ks"
    ks_url = ""
    if ks_orig.is_file():
        ks_text = build_pxe_kickstart(
            name=args.name,
            base_url=base_url,
            osbuild_base_txt=ks_base.read_text(encoding="utf-8") if ks_base.is_file() else "",
            osbuild_txt=ks_orig.read_text(encoding="utf-8"),
            has_container=has_container,
            pubkey=pubkey,
            ssh_password=args.ssh_password,
            default_user=getattr(args, "default_user", "") or "",
            default_password_hash=getattr(args, "default_password_hash", "") or "",
            unattended=bool(getattr(args, "unattended", False)),
            oobe_url=getattr(args, "oobe_url", "https://aitherium.com/os/") or "https://aitherium.com/os/",
            llm_url=getattr(args, "llm_url", "http://127.0.0.1:10000/v1") or "http://127.0.0.1:10000/v1",
            timezone=getattr(args, "timezone", "") or "",
        )
        (target_dir / "pxe.ks").write_text(ks_text, encoding="utf-8")
        ks_url = f"{base_url}/artifacts/{args.name}/pxe.ks"

    kargs_parts = [f"inst.stage2={base_url}/artifacts/{args.name}"]
    if ks_url:
        kargs_parts.append(f"inst.ks={ks_url}")
    kargs_parts += ["inst.sshd", "nomodeset", "modprobe.blacklist=nouveau"]
    if args.extra_kargs:
        kargs_parts.append(args.extra_kargs)

    store = _store_for(args)
    img = BootImage(
        name=args.name,
        arch=Arch.parse(args.arch),
        layer=args.layer,
        kernel=f"{args.name}/images/pxeboot/vmlinuz",
        initrd=f"{args.name}/images/pxeboot/initrd.img",
        kernel_args=" ".join(kargs_parts),
        notes=f"imported from {iso_path.name}",
    )
    saved = store.register_image(img)
    _print(
        {
            "imported": True,
            "image": saved.to_dict(),
            "has_container_tar": has_container,
            "pxe_ks": ks_url,
        },
        args.json,
    )
    return 0


def cmd_image_render_ks(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    artifacts_dir = Path(args.artifacts_dir) if args.artifacts_dir else state_dir / "artifacts"
    target_dir = artifacts_dir / args.name
    ks_base = target_dir / "osbuild-base.ks"
    ks_orig = target_dir / "osbuild.ks"
    if not ks_orig.is_file():
        print(f"awboot: osbuild.ks not found in {target_dir}", file=sys.stderr)
        return 2
    pubkey = ""
    if args.ssh_pubkey:
        pk = Path(args.ssh_pubkey).expanduser()
        if pk.is_file():
            pubkey = pk.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    has_container = (target_dir / "container.tar").is_file() or (target_dir / "container").is_dir()
    ks_text = build_pxe_kickstart(
        name=args.name,
        base_url=args.http_url.rstrip("/"),
        osbuild_base_txt=ks_base.read_text(encoding="utf-8") if ks_base.is_file() else "",
        osbuild_txt=ks_orig.read_text(encoding="utf-8"),
        has_container=has_container,
        pubkey=pubkey,
        ssh_password=args.ssh_password,
        default_user=args.default_user,
        default_password_hash=args.default_password_hash,
        unattended=bool(args.unattended),
        oobe_url=args.oobe_url,
        llm_url=args.llm_url,
        timezone=args.timezone,
    )
    pxe_path = target_dir / "pxe.ks"
    pxe_path.write_text(ks_text, encoding="utf-8")
    _print({"rendered": True, "pxe_ks": str(pxe_path), "bytes": len(ks_text)}, args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="awboot",
        description="Verifiable PXE, iPXE, UEFI HTTP Boot & bootc provisioning.",
    )
    p.add_argument(
        "--state-dir", default=str(DEFAULT_STATE_DIR), help="State directory (default: ~/.awboot)"
    )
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

    phlog = ph_sub.add_parser("logs", help="Show uploaded remote installer logs for a host")
    phlog.add_argument("mac")
    phlog.add_argument("--tail", type=int, default=120)
    phlog.set_defaults(func=cmd_host_logs)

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

    pii = pi_sub.add_parser(
        "import-iso",
        help="Extract a bootc/awnix ISO, build pxe.ks + container.tar, and register it",
    )
    pii.add_argument("iso", help="Path to local .iso file")
    pii.add_argument("--name", required=True, help="Image name (e.g. awnix-hypr, awnix-ai)")
    pii.add_argument("--arch", default="x86_64", choices=["x86_64", "aarch64"])
    pii.add_argument("--layer", default="awnix")
    pii.add_argument(
        "--http-url",
        required=True,
        help="Public awboot HTTP base URL (e.g. http://192.0.2.10:8141)",
    )
    pii.add_argument("--artifacts-dir")
    pii.add_argument(
        "--ssh-pubkey",
        default="~/.ssh/authorized_keys",
        help="SSH pubkey file injected into installer RAM disk",
    )
    pii.add_argument(
        "--ssh-password",
        default="awnix",
        help="Ephemeral installer root password for inst.sshd",
    )
    pii.add_argument("--extra-kargs", default="")
    pii.add_argument(
        "--default-user", default="", help="Fallback admin username when no seed is present"
    )
    pii.add_argument(
        "--default-password-hash", default="", help="Fallback SHA-512 crypt password hash"
    )
    pii.add_argument(
        "--unattended",
        action="store_true",
        help="Emit unattended fallback storage+user in %pre when no seed is present",
    )
    pii.add_argument("--oobe-url", default="https://aitherium.com/os/", help="OOBE browser URL")
    pii.add_argument(
        "--llm-url",
        default="http://127.0.0.1:10000/v1",
        help="Default local LLM URL in /etc/awsh/shell.yaml",
    )
    pii.add_argument(
        "--timezone", default="", help="Default kickstart timezone (e.g. America/Los_Angeles)"
    )
    pii.set_defaults(func=cmd_image_import_iso)

    prks = pi_sub.add_parser(
        "render-ks",
        help="Regenerate pxe.ks from existing extracted osbuild-base.ks + osbuild.ks",
    )
    prks.add_argument("name", help="Image artifact folder name (e.g. awnix-hypr)")
    prks.add_argument("--http-url", required=True, help="Public awboot HTTP base URL")
    prks.add_argument("--artifacts-dir")
    prks.add_argument("--ssh-pubkey", default="~/.ssh/authorized_keys")
    prks.add_argument("--ssh-password", default="awnix")
    prks.add_argument("--default-user", default="")
    prks.add_argument("--default-password-hash", default="")
    prks.add_argument("--unattended", action="store_true")
    prks.add_argument("--oobe-url", default="https://aitherium.com/os/")
    prks.add_argument("--llm-url", default="http://127.0.0.1:10000/v1")
    prks.add_argument("--timezone", default="")
    prks.set_defaults(func=cmd_image_render_ks)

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
    ps.add_argument(
        "--default-image",
        default="",
        help="Default registered image to serve for un-enrolled MACs",
    )
    ps.add_argument("--default-admin", default="", help="Default seed admin username")
    ps.add_argument(
        "--default-ssh-pubkey",
        default="",
        help="Default SSH pubkey string or file path for seeds",
    )
    ps.add_argument(
        "--default-password-hash",
        default="",
        help="Default SHA-512 crypt password hash for seeds",
    )
    ps.add_argument("--default-wipe", action="store_true", help="Default seed wipe=true, disk=auto")
    ps.add_argument("--default-timezone", default="", help="Default seed timezone")
    ps.add_argument("--default-llm-url", default="", help="Default seed llm_url")
    ps.add_argument("--seed-file", default="", help="JSON file of default seed fields")
    ps.set_defaults(func=cmd_serve)

    # reimage
    pr = sub.add_parser("reimage", help="Remote in-place bootc reimage over SSH")
    pr.add_argument("target", help="SSH target (user@host)")
    pr.add_argument(
        "--image",
        required=True,
        help="Staged OCI image (e.g. localhost/awnix-hypr-gpu:arm64)",
    )
    pr.add_argument("--confirm-serial", default="")
    pr.add_argument("--ssh-key", default="")
    pr.add_argument(
        "--apply", action="store_true", help="Apply reimage (default is read-only preflight)"
    )
    pr.add_argument(
        "--reboot", action="store_true", help="Reboot host after staging and verification"
    )
    pr.add_argument(
        "--print-script", action="store_true", help="Print the remote script without running SSH"
    )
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

    # usb-write (Windows/WSL2 elevated USB-only raw ISO flasher)
    pu = sub.add_parser(
        "usb-write", help="Flash a verified ISO to a USB disk (USB-only safety guard)"
    )
    pu.add_argument("iso", help="Path to ISO (Windows C:\\... or WSL /var/mnt/c/...)")
    pu.add_argument(
        "--disk",
        type=int,
        required=True,
        help="Target Windows PhysicalDrive number (must be BusType=USB)",
    )
    pu.add_argument(
        "--seed",
        default="",
        help="Optional AWNIX_SEED folder or awnix-seed.json to append on the SAME stick",
    )
    pu.add_argument("--yes", action="store_true", help="Confirm destructive write to the USB disk")
    pu.set_defaults(func=cmd_usb_write)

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
