"""Standalone HTTP Boot / iPXE / seed / greenboot-ack server for awboot."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .ipxe import render_ipxe, render_seed
from .models import Arch, BootImage, HostRecord, HostState, normalize_mac
from .store import BootStore


def _req_opt_str(body: Dict[str, Any], key: str, default: str = "") -> str:
    """Return optional string field from a JSON dict, rejecting None or non-str values."""
    if key not in body:
        return default
    val = body[key]
    if not isinstance(val, str):
        raise ValueError(f"{key} must be a string")
    return val


class BootHTTPServer:
    """Zero-dependency HTTP Boot, iPXE, seed, artifact, and control-plane server."""

    def __init__(
        self,
        store: BootStore,
        artifacts_dir: Path | str,
        *,
        bind_host: str = "0.0.0.0",
        port: int = 8141,
        public_base_url: Optional[str] = None,
        default_image: Optional[str] = None,
        seed_defaults: Optional[Dict[str, Any]] = None,
    ):
        self.store = store
        self.artifacts_dir = Path(artifacts_dir).resolve()
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir = (self.artifacts_dir.parent / "logs").resolve()
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.bind_host = bind_host
        self.port = port
        self._public_base_url = public_base_url
        self.default_image = default_image
        self.seed_defaults = dict(seed_defaults or {}) if seed_defaults else None
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        if self._public_base_url:
            return self._public_base_url.rstrip("/")
        host = "127.0.0.1" if self.bind_host in ("0.0.0.0", "") else self.bind_host
        return f"http://{host}:{self.port}"

    def start(self) -> int:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:  # noqa: D401
                return

            def _send_json(self, code: int, obj: Any) -> None:
                body = json.dumps(obj, indent=2).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_text(self, code: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
                body = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _parse_int_param(
                self,
                raw: str,
                name: str,
                *,
                minimum: int = 0,
                maximum: Optional[int] = None,
            ) -> int:
                try:
                    val = int((raw or "").strip())
                except ValueError as exc:
                    raise ValueError(f"invalid {name}: must be an integer") from exc
                if val < minimum:
                    raise ValueError(f"invalid {name}: must be >= {minimum}")
                if maximum is not None and val > maximum:
                    raise ValueError(f"invalid {name}: exceeds maximum {maximum}")
                return val

            def _read_json(self) -> Dict[str, Any]:
                max_json_bytes = 1024 * 1024
                raw_len = (self.headers.get("Content-Length") or "0").strip()
                try:
                    length = int(raw_len)
                except ValueError as exc:
                    raise ValueError("invalid Content-Length") from exc
                if length < 0 or length > max_json_bytes:
                    raise ValueError(
                        f"Content-Length {length} exceeds maximum {max_json_bytes}"
                    )
                raw = self.rfile.read(length) if length > 0 else b"{}"
                parsed = json.loads(raw.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("JSON body must be an object")
                return parsed

            def _parse_byte_range(self, range_hdr: str, size: int) -> Optional[Tuple[int, int]]:
                spec = range_hdr.strip()
                if not spec.lower().startswith("bytes="):
                    return None
                val = spec[6:].strip()
                if not val or "," in val or "-" not in val:
                    raise ValueError("invalid range")
                start_s, end_s = val.split("-", 1)
                start_s = start_s.strip()
                end_s = end_s.strip()
                if size <= 0:
                    raise ValueError("empty resource")
                if not start_s:
                    if not end_s:
                        raise ValueError("empty suffix range")
                    suffix = int(end_s)
                    if suffix <= 0:
                        raise ValueError("non-positive suffix range")
                    start = max(0, size - suffix)
                    end = size - 1
                    return start, end
                start = int(start_s)
                if start < 0 or start >= size:
                    raise ValueError("range start out of bounds")
                if not end_s:
                    end = size - 1
                else:
                    end = int(end_s)
                    if end < start:
                        raise ValueError("range end before start")
                    end = min(end, size - 1)
                return start, end

            def _serve_artifact(self, path: str, *, head_only: bool = False) -> None:
                from urllib.parse import unquote

                rel = unquote(path[len("/artifacts/") :]).lstrip("/")
                if not rel or ".." in rel or "\\" in rel or "\x00" in rel:
                    self._send_json(400, {"error": "invalid artifact path"})
                    return
                target = (parent.artifacts_dir / rel).resolve()
                if not target.is_relative_to(parent.artifacts_dir):
                    self._send_json(403, {"error": "forbidden"})
                    return
                if not target.is_file():
                    self._send_json(404, {"error": "artifact not found"})
                    return
                size = target.stat().st_size
                range_hdr = self.headers.get("Range")
                if range_hdr:
                    try:
                        parsed_range = self._parse_byte_range(range_hdr, size)
                    except ValueError:
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{size}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                else:
                    parsed_range = None

                if parsed_range is not None:
                    start, end = parsed_range
                    length = end - start + 1
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                    self.send_header("Content-Length", str(length))
                    self.end_headers()
                    if head_only:
                        return
                    with target.open("rb") as fh:
                        fh.seek(start)
                        remaining = length
                        while remaining > 0:
                            chunk = fh.read(min(1024 * 1024, remaining))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            remaining -= len(chunk)
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                if head_only:
                    return
                with target.open("rb") as fh:
                    while True:
                        chunk = fh.read(1024 * 1024)
                        if not chunk:
                            break
                        self.wfile.write(chunk)

            def do_HEAD(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path.startswith("/artifacts/"):
                    self._serve_artifact(parsed.path, head_only=True)
                    return
                if parsed.path == "/health":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "service": "awboot",
                            "base_url": parent.base_url,
                            "hosts": len(parent.store.list_hosts()),
                            "images": len(parent.store.list_images()),
                        },
                    )
                    return

                if path == "/boot/default.ipxe":
                    mac_q = (qs.get("mac") or [""])[0]
                    if mac_q:
                        self._serve_ipxe_for_mac(mac_q)
                    else:
                        self._send_text(200, render_ipxe(None, None, base_url=parent.base_url, allow_unknown=True))
                    return

                if path.startswith("/boot/") and path.endswith(".ipxe"):
                    mac_raw = path[len("/boot/") : -len(".ipxe")]
                    self._serve_ipxe_for_mac(mac_raw)
                    return

                if path.startswith("/seed/") and path.endswith(".json"):
                    mac_raw = path[len("/seed/") : -len(".json")]
                    if mac_raw == "default":
                        if not parent.default_image:
                            self._send_json(404, {"error": "no default_image configured"})
                            return
                        img = parent.store.get_image(parent.default_image)
                        host = HostRecord(
                            mac="00:00:00:00:00:00",
                            hostname="awnix-default",
                            arch=img.arch if img else Arch.X86_64,
                            image_name=parent.default_image,
                            state=HostState.PXE_ONCE,
                            ssh_authorized_keys=list((parent.seed_defaults or {}).get("ssh_keys") or []),
                        )
                        seed = render_seed(host, img, base_url=parent.base_url, seed_defaults=parent.seed_defaults)
                        parent.store.record_event("-", "seed_served_default", {"peer": self.client_address[0]})
                        self._send_json(200, seed)
                        return
                    try:
                        mac_norm = normalize_mac(mac_raw)
                        host = parent.store.get_host(mac_norm)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    if not host:
                        if not parent.default_image:
                            self._send_json(404, {"error": f"host {mac_raw} not enrolled"})
                            return
                        img = parent.store.get_image(parent.default_image)
                        host = HostRecord(
                            mac=mac_norm,
                            hostname=f"awnix-{mac_norm.replace(':', '')[-6:]}",
                            arch=img.arch if img else Arch.X86_64,
                            image_name=parent.default_image,
                            state=HostState.PXE_ONCE,
                            ssh_authorized_keys=list((parent.seed_defaults or {}).get("ssh_keys") or []),
                        )
                    else:
                        img = parent.store.get_image(host.image_name) if host.image_name else None
                    seed = render_seed(host, img, base_url=parent.base_url, seed_defaults=parent.seed_defaults)
                    parent.store.record_event(host.mac, "seed_served", {"peer": self.client_address[0]})
                    self._send_json(200, seed)
                    return

                if path.startswith("/artifacts/"):
                    self._serve_artifact(path, head_only=False)
                    return

                if path == "/api/v1/hosts":
                    self._send_json(200, {"hosts": [h.to_dict() for h in parent.store.list_hosts()]})
                    return

                if path == "/api/v1/images":
                    self._send_json(200, {"images": [i.to_dict() for i in parent.store.list_images()]})
                    return

                if path == "/api/v1/events":
                    mac_q = (qs.get("mac") or [None])[0]
                    raw_limit = (qs.get("limit") or ["50"])[0]
                    try:
                        if mac_q is not None:
                            mac_q = normalize_mac(mac_q)
                        limit = self._parse_int_param(
                            raw_limit, "limit", minimum=1, maximum=10000
                        )
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    events = [
                        e.to_dict()
                        for e in parent.store.list_events(mac=mac_q, limit=limit)
                    ]
                    self._send_json(200, {"events": events})
                    return

                if path.startswith("/api/v1/hosts/") and path.endswith("/logs"):
                    mac_raw = path[len("/api/v1/hosts/") : -len("/logs")]
                    try:
                        mac = normalize_mac(mac_raw)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    host_dir = parent.logs_dir / mac.replace(":", "-")
                    files = sorted(host_dir.glob("*.log")) if host_dir.is_dir() else []
                    if (qs.get("raw") or ["0"])[0] in ("1", "true"):
                        latest = (
                            files[-1].read_text(encoding="utf-8", errors="replace")
                            if files
                            else ""
                        )
                        self._send_text(200, latest)
                        return
                    raw_tail = (qs.get("tail") or ["200"])[0]
                    try:
                        tail_lines = self._parse_int_param(
                            raw_tail, "tail", minimum=1, maximum=100000
                        )
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    latest_text = ""
                    if files:
                        lines = files[-1].read_text(encoding="utf-8", errors="replace").splitlines()
                        latest_text = "\n".join(lines[-tail_lines:])
                    self._send_json(
                        200,
                        {
                            "mac": mac,
                            "files": [f.name for f in files],
                            "latest_file": files[-1].name if files else None,
                            "tail": latest_text,
                        },
                    )
                    return

                self._send_json(404, {"error": "not found"})

            def _serve_ipxe_for_mac(self, mac_raw: str) -> None:
                try:
                    mac = normalize_mac(mac_raw)
                except ValueError as exc:
                    self._send_text(400, f"#!ipxe\necho invalid mac: {exc}\nexit 1\n")
                    return
                host = parent.store.get_host(mac)
                if host is None and parent.default_image:
                    img = parent.store.get_image(parent.default_image)
                    if img and img.kernel:
                        # Auto-enroll unknown MAC in INSTALLING before serving the default
                        # installer iPXE script so a post-install reboot exits to local disk
                        # instead of boot-looping.
                        short = mac.replace(":", "")[-6:]
                        enrolled = HostRecord(
                            mac=mac,
                            hostname=f"awnix-{short}",
                            arch=img.arch,
                            image_name=img.name,
                            state=HostState.INSTALLING,
                            ssh_authorized_keys=list((parent.seed_defaults or {}).get("ssh_keys") or []),
                            last_ip=self.client_address[0],
                        )
                        parent.store.upsert_host(enrolled)
                        script = render_ipxe(
                            None,
                            None,
                            base_url=parent.base_url,
                            default_image=img,
                            default_mac=mac,
                        )
                        parent.store.record_event(
                            mac,
                            "ipxe_served_default",
                            {"peer": self.client_address[0], "image": img.name},
                        )
                        self._send_text(200, script)
                        return
                img = parent.store.get_image(host.image_name) if (host and host.image_name) else None
                if host and host.state == HostState.PXE_ONCE and img and img.kernel:
                    # Atomic one-shot guard: only the first concurrent request gets the installer
                    # script; any simultaneous second fetch sees INSTALLING and exits to local disk.
                    claimed = parent.store.claim_pxe_once(
                        host.mac,
                        reason="pxe_once script served",
                        last_ip=self.client_address[0],
                    )
                    if claimed is None:
                        host = parent.store.get_host(mac)
                script = render_ipxe(host, img, base_url=parent.base_url)
                parent.store.record_event(mac, "ipxe_served", {"peer": self.client_address[0], "state": host.state.value if host else "unknown"})
                self._send_text(200, script)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path.startswith("/api/v1/hosts/") and path.endswith("/logs"):
                    mac_raw = path[len("/api/v1/hosts/") : -len("/logs")]
                    try:
                        mac = normalize_mac(mac_raw)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    max_log_bytes = 4 * 1024 * 1024
                    raw_len = self.headers.get("Content-Length", "0")
                    try:
                        length = self._parse_int_param(
                            raw_len, "Content-Length", minimum=0, maximum=max_log_bytes
                        )
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    raw = self.rfile.read(length) if length > 0 else b""
                    ctype = (self.headers.get("Content-Type") or "").lower()
                    source = (qs.get("source") or ["installer"])[0]
                    content = raw.decode("utf-8", errors="replace")
                    if "application/json" in ctype:
                        try:
                            j = json.loads(content or "{}")
                        except ValueError as exc:
                            self._send_json(400, {"error": f"invalid json: {exc}"})
                            return
                        if not isinstance(j, dict):
                            self._send_json(
                                400,
                                {"error": "invalid json: JSON body must be an object"},
                            )
                            return
                        source = str(j.get("source") or source)
                        content = str(j.get("content") or "")
                    safe_source = "".join(c if c.isalnum() or c in "-_." else "_" for c in source)[:40] or "installer"
                    import time as _time
                    ts = _time.strftime("%Y%m%dT%H%M%SZ", _time.gmtime())
                    host_dir = parent.logs_dir / mac.replace(":", "-")
                    host_dir.mkdir(parents=True, exist_ok=True)
                    out_file = host_dir / f"{ts}-{safe_source}.log"
                    suffix = 1
                    while out_file.exists():
                        out_file = host_dir / f"{ts}-{safe_source}-{suffix}.log"
                        suffix += 1
                    out_file.write_text(content, encoding="utf-8")
                    parent.store.record_event(
                        mac,
                        "log_uploaded",
                        {"peer": self.client_address[0], "file": out_file.name, "bytes": len(raw), "source": safe_source},
                    )
                    self._send_json(200, {"ok": True, "mac": mac, "file": out_file.name, "bytes": len(raw)})
                    return

                try:
                    body = self._read_json()
                except ValueError as exc:
                    self._send_json(400, {"error": f"invalid json: {exc}"})
                    return

                if path == "/api/v1/boot/ack":
                    try:
                        mac_val = body["mac"]
                        if not isinstance(mac_val, str):
                            raise ValueError("mac must be a string")
                        status_val = _req_opt_str(body, "status", "ok")
                        kernel_val = _req_opt_str(body, "kernel", "")
                        os_val = _req_opt_str(body, "os", "")
                        detail_val = body.get("detail")
                        if detail_val is not None and not isinstance(detail_val, dict):
                            raise ValueError("detail must be a JSON object")
                        host = parent.store.record_boot_ack(
                            mac_val,
                            status_val,
                            kernel=kernel_val,
                            os_name=os_val,
                            detail=detail_val,
                        )
                    except (KeyError, ValueError, TypeError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"ok": True, "host": host.to_dict()})
                    return

                if path == "/api/v1/hosts":
                    try:
                        mac_val = body["mac"]
                        hostname_val = body["hostname"]
                        arch_val = body["arch"]
                        if not all(
                            isinstance(v, str)
                            for v in (mac_val, hostname_val, arch_val)
                        ):
                            raise ValueError(
                                "mac, hostname, and arch must be strings"
                            )
                        raw_keys = body.get("ssh_authorized_keys", [])
                        if not isinstance(raw_keys, list) or not all(
                            isinstance(k, str) for k in raw_keys
                        ):
                            raise ValueError(
                                "ssh_authorized_keys must be a list of strings"
                            )
                        rec = HostRecord(
                            mac=mac_val,
                            hostname=hostname_val,
                            arch=Arch.parse(arch_val),
                            serial=_req_opt_str(body, "serial", ""),
                            image_name=_req_opt_str(body, "image_name", ""),
                            state=HostState(_req_opt_str(body, "state", "localboot")),
                            ssh_authorized_keys=list(raw_keys),
                            tailscale_auth_key_ref=_req_opt_str(body, "tailscale_auth_key_ref", ""),
                            wifi_ssid=_req_opt_str(body, "wifi_ssid", ""),
                            extra_kargs=_req_opt_str(body, "extra_kargs", ""),
                            secure_boot_note=_req_opt_str(body, "secure_boot_note", ""),
                        )
                        saved = parent.store.upsert_host(rec)
                    except (KeyError, ValueError, TypeError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"host": saved.to_dict()})
                    return

                if path.startswith("/api/v1/hosts/") and path.endswith("/pxe-once"):
                    mac_raw = path[len("/api/v1/hosts/") : -len("/pxe-once")]
                    try:
                        raw_img = body.get("image_name")
                        if raw_img is not None and not isinstance(raw_img, str):
                            raise ValueError("image_name must be a string")
                        updated = parent.store.set_host_state(
                            mac_raw,
                            HostState.PXE_ONCE,
                            image_name=raw_img,
                            reason=_req_opt_str(body, "reason", "api pxe-once"),
                        )
                    except (KeyError, ValueError, TypeError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"host": updated.to_dict()})
                    return

                if path.startswith("/api/v1/hosts/") and path.endswith("/localboot"):
                    mac_raw = path[len("/api/v1/hosts/") : -len("/localboot")]
                    try:
                        updated = parent.store.set_host_state(
                            mac_raw,
                            HostState.LOCALBOOT,
                            reason=_req_opt_str(body, "reason", "api localboot"),
                        )
                    except (KeyError, ValueError, TypeError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"host": updated.to_dict()})
                    return

                if path == "/api/v1/images":
                    try:
                        name_val = body["name"]
                        arch_val = body["arch"]
                        if not isinstance(name_val, str) or not isinstance(
                            arch_val, str
                        ):
                            raise ValueError("name and arch must be strings")
                        img = BootImage(
                            name=name_val,
                            arch=Arch.parse(arch_val),
                            layer=_req_opt_str(body, "layer", "awnix"),
                            kernel=_req_opt_str(body, "kernel", ""),
                            initrd=_req_opt_str(body, "initrd", ""),
                            rootfs_url=_req_opt_str(body, "rootfs_url", ""),
                            oci_ref=_req_opt_str(body, "oci_ref", ""),
                            kernel_args=_req_opt_str(body, "kernel_args", ""),
                            sha256=_req_opt_str(body, "sha256", ""),
                            secure_boot_signed=bool(body.get("secure_boot_signed", False)),
                            notes=_req_opt_str(body, "notes", ""),
                        )
                        saved = parent.store.register_image(img)
                    except (KeyError, ValueError, TypeError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"image": saved.to_dict()})
                    return

                self._send_json(404, {"error": "not found"})

        httpd = ThreadingHTTPServer((self.bind_host, self.port), Handler)
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, name="awboot-http", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread:
            self._thread.join(timeout=2.0)
