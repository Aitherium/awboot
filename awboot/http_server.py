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
    ):
        self.store = store
        self.artifacts_dir = Path(artifacts_dir).resolve()
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.bind_host = bind_host
        self.port = port
        self._public_base_url = public_base_url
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

            def _read_json(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                return json.loads(raw.decode("utf-8"))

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
                    try:
                        host = parent.store.get_host(mac_raw)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    if not host:
                        self._send_json(404, {"error": f"host {mac_raw} not enrolled"})
                        return
                    img = parent.store.get_image(host.image_name) if host.image_name else None
                    seed = render_seed(host, img, base_url=parent.base_url)
                    parent.store.record_event(host.mac, "seed_served", {"peer": self.client_address[0]})
                    self._send_json(200, seed)
                    return

                if path.startswith("/artifacts/"):
                    rel = path[len("/artifacts/") :].lstrip("/")
                    if not rel or ".." in rel or "\\" in rel:
                        self._send_json(400, {"error": "invalid artifact path"})
                        return
                    target = (parent.artifacts_dir / rel).resolve()
                    try:
                        target.relative_to(parent.artifacts_dir)
                    except ValueError:
                        self._send_json(403, {"error": "forbidden"})
                        return
                    if not target.is_file():
                        self._send_json(404, {"error": "artifact not found"})
                        return
                    data = target.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if path == "/api/v1/hosts":
                    self._send_json(200, {"hosts": [h.to_dict() for h in parent.store.list_hosts()]})
                    return

                if path == "/api/v1/images":
                    self._send_json(200, {"images": [i.to_dict() for i in parent.store.list_images()]})
                    return

                if path == "/api/v1/events":
                    mac_q = (qs.get("mac") or [None])[0]
                    limit = int((qs.get("limit") or ["50"])[0])
                    self._send_json(200, {"events": [e.to_dict() for e in parent.store.list_events(mac=mac_q, limit=limit)]})
                    return

                self._send_json(404, {"error": "not found"})

            def _serve_ipxe_for_mac(self, mac_raw: str) -> None:
                try:
                    mac = normalize_mac(mac_raw)
                except ValueError as exc:
                    self._send_text(400, f"#!ipxe\necho invalid mac: {exc}\nexit 1\n")
                    return
                host = parent.store.get_host(mac)
                img = parent.store.get_image(host.image_name) if (host and host.image_name) else None
                script = render_ipxe(host, img, base_url=parent.base_url)
                if host and host.state == HostState.PXE_ONCE and img and img.kernel:
                    # One-shot guard: transition to installing immediately so a reboot cannot loop
                    parent.store.set_host_state(
                        host.mac,
                        HostState.INSTALLING,
                        reason="pxe_once script served",
                        last_ip=self.client_address[0],
                    )
                parent.store.record_event(mac, "ipxe_served", {"peer": self.client_address[0], "state": host.state.value if host else "unknown"})
                self._send_text(200, script)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                try:
                    body = self._read_json()
                except ValueError as exc:
                    self._send_json(400, {"error": f"invalid json: {exc}"})
                    return

                if path == "/api/v1/boot/ack":
                    try:
                        host = parent.store.record_boot_ack(
                            body["mac"],
                            body.get("status", "ok"),
                            kernel=body.get("kernel", ""),
                            os_name=body.get("os", ""),
                            detail=body.get("detail"),
                        )
                    except (KeyError, ValueError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"ok": True, "host": host.to_dict()})
                    return

                if path == "/api/v1/hosts":
                    try:
                        rec = HostRecord(
                            mac=body["mac"],
                            hostname=body["hostname"],
                            arch=Arch.parse(body["arch"]),
                            serial=body.get("serial", ""),
                            image_name=body.get("image_name", ""),
                            state=HostState(body.get("state", "localboot")),
                            ssh_authorized_keys=list(body.get("ssh_authorized_keys", [])),
                            tailscale_auth_key_ref=body.get("tailscale_auth_key_ref", ""),
                            wifi_ssid=body.get("wifi_ssid", ""),
                            extra_kargs=body.get("extra_kargs", ""),
                            secure_boot_note=body.get("secure_boot_note", ""),
                        )
                        saved = parent.store.upsert_host(rec)
                    except (KeyError, ValueError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"host": saved.to_dict()})
                    return

                if path.startswith("/api/v1/hosts/") and path.endswith("/pxe-once"):
                    mac_raw = path[len("/api/v1/hosts/") : -len("/pxe-once")]
                    try:
                        updated = parent.store.set_host_state(
                            mac_raw,
                            HostState.PXE_ONCE,
                            image_name=body.get("image_name"),
                            reason=body.get("reason", "api pxe-once"),
                        )
                    except (KeyError, ValueError) as exc:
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
                            reason=body.get("reason", "api localboot"),
                        )
                    except (KeyError, ValueError) as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    self._send_json(200, {"host": updated.to_dict()})
                    return

                if path == "/api/v1/images":
                    try:
                        img = BootImage(
                            name=body["name"],
                            arch=Arch.parse(body["arch"]),
                            layer=body.get("layer", "awnix"),
                            kernel=body.get("kernel", ""),
                            initrd=body.get("initrd", ""),
                            rootfs_url=body.get("rootfs_url", ""),
                            oci_ref=body.get("oci_ref", ""),
                            kernel_args=body.get("kernel_args", ""),
                            sha256=body.get("sha256", ""),
                            secure_boot_signed=bool(body.get("secure_boot_signed", False)),
                            notes=body.get("notes", ""),
                        )
                        saved = parent.store.register_image(img)
                    except (KeyError, ValueError) as exc:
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
