"""SQLite-backed state store for awboot hosts, verified images, and boot audit events."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import Arch, BootEvent, BootImage, HostRecord, HostState, normalize_mac


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class BootStore:
    """Durable state store for MAC-bound netboot provisioning and audit trails."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS images (
                    name TEXT PRIMARY KEY,
                    arch TEXT NOT NULL,
                    layer TEXT NOT NULL DEFAULT 'awnix',
                    kernel TEXT NOT NULL DEFAULT '',
                    initrd TEXT NOT NULL DEFAULT '',
                    rootfs_url TEXT NOT NULL DEFAULT '',
                    oci_ref TEXT NOT NULL DEFAULT '',
                    kernel_args TEXT NOT NULL DEFAULT '',
                    sha256 TEXT NOT NULL DEFAULT '',
                    secure_boot_signed INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS hosts (
                    mac TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    arch TEXT NOT NULL,
                    serial TEXT NOT NULL DEFAULT '',
                    image_name TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL DEFAULT 'localboot',
                    ssh_authorized_keys_json TEXT NOT NULL DEFAULT '[]',
                    tailscale_auth_key_ref TEXT NOT NULL DEFAULT '',
                    wifi_ssid TEXT NOT NULL DEFAULT '',
                    extra_kargs TEXT NOT NULL DEFAULT '',
                    secure_boot_note TEXT NOT NULL DEFAULT '',
                    last_ip TEXT NOT NULL DEFAULT '',
                    last_ack_at TEXT NOT NULL DEFAULT '',
                    last_ack_verdict TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS boot_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    mac TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    detail_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_boot_events_mac ON boot_events(mac, id DESC);
                """
            )

    # ── Images ────────────────────────────────────────────────────────────────

    def register_image(self, image: BootImage) -> BootImage:
        now = _utc_now()
        created = image.created_at or now
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO images (
                    name, arch, layer, kernel, initrd, rootfs_url, oci_ref,
                    kernel_args, sha256, secure_boot_signed, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    arch=excluded.arch,
                    layer=excluded.layer,
                    kernel=excluded.kernel,
                    initrd=excluded.initrd,
                    rootfs_url=excluded.rootfs_url,
                    oci_ref=excluded.oci_ref,
                    kernel_args=excluded.kernel_args,
                    sha256=excluded.sha256,
                    secure_boot_signed=excluded.secure_boot_signed,
                    notes=excluded.notes
                """,
                (
                    image.name,
                    image.arch.value,
                    image.layer,
                    image.kernel,
                    image.initrd,
                    image.rootfs_url,
                    image.oci_ref,
                    image.kernel_args,
                    image.sha256,
                    1 if image.secure_boot_signed else 0,
                    image.notes,
                    created,
                ),
            )
            conn.execute(
                "INSERT INTO boot_events (ts, mac, event_type, detail_json) VALUES (?, ?, ?, ?)",
                (now, "-", "image_registered", json.dumps({"name": image.name, "arch": image.arch.value, "sha256": image.sha256})),
            )
        image.created_at = created
        return image

    def get_image(self, name: str) -> Optional[BootImage]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM images WHERE name = ?", (name,)).fetchone()
        return self._row_to_image(row) if row else None

    def list_images(self) -> List[BootImage]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM images ORDER BY name ASC").fetchall()
        return [self._row_to_image(r) for r in rows]

    def verify_image_files(self, name: str, artifacts_dir: Path) -> Dict[str, Any]:
        """Verify an image's local artifacts exist and match its recorded SHA-256."""
        img = self.get_image(name)
        if not img:
            return {"ok": False, "error": f"image {name!r} not registered"}
        root = artifacts_dir.resolve()
        checks: List[Dict[str, Any]] = []
        ok = True
        for label, rel in (("kernel", img.kernel), ("initrd", img.initrd)):
            if not rel:
                continue
            p = (root / rel).resolve()
            if not p.is_relative_to(root):
                ok = False
                checks.append({"artifact": label, "path": rel, "ok": False, "error": "path escapes artifacts_dir"})
                continue
            if not p.is_file():
                ok = False
                checks.append({"artifact": label, "path": rel, "ok": False, "error": "missing"})
                continue
            checks.append({"artifact": label, "path": rel, "ok": True, "size": p.stat().st_size, "sha256": sha256_file(p)})
        if img.sha256 and img.rootfs_url and not img.rootfs_url.startswith(("http://", "https://")):
            p = (root / img.rootfs_url).resolve()
            if not p.is_relative_to(root):
                ok = False
                checks.append(
                    {
                        "artifact": "rootfs",
                        "path": img.rootfs_url,
                        "ok": False,
                        "error": "path escapes artifacts_dir",
                    }
                )
            elif not p.is_file():
                ok = False
                checks.append({"artifact": "rootfs", "path": img.rootfs_url, "ok": False, "error": "missing"})
            else:
                got = sha256_file(p)
                matched = got.lower() == img.sha256.lower()
                if not matched:
                    ok = False
                checks.append({"artifact": "rootfs", "path": img.rootfs_url, "ok": matched, "expected": img.sha256, "actual": got})
        return {"ok": ok, "image": name, "arch": img.arch.value, "checks": checks}

    @staticmethod
    def _row_to_image(row: sqlite3.Row) -> BootImage:
        return BootImage(
            name=row["name"],
            arch=Arch.parse(row["arch"]),
            layer=row["layer"],
            kernel=row["kernel"],
            initrd=row["initrd"],
            rootfs_url=row["rootfs_url"],
            oci_ref=row["oci_ref"],
            kernel_args=row["kernel_args"],
            sha256=row["sha256"],
            secure_boot_signed=bool(row["secure_boot_signed"]),
            notes=row["notes"],
            created_at=row["created_at"],
        )

    # ── Hosts ─────────────────────────────────────────────────────────────────

    def upsert_host(self, host: HostRecord) -> HostRecord:
        mac = normalize_mac(host.mac)
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hosts (
                    mac, hostname, arch, serial, image_name, state,
                    ssh_authorized_keys_json, tailscale_auth_key_ref, wifi_ssid,
                    extra_kargs, secure_boot_note, last_ip, last_ack_at,
                    last_ack_verdict, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    hostname=excluded.hostname,
                    arch=excluded.arch,
                    serial=excluded.serial,
                    image_name=excluded.image_name,
                    state=excluded.state,
                    ssh_authorized_keys_json=excluded.ssh_authorized_keys_json,
                    tailscale_auth_key_ref=excluded.tailscale_auth_key_ref,
                    wifi_ssid=excluded.wifi_ssid,
                    extra_kargs=excluded.extra_kargs,
                    secure_boot_note=excluded.secure_boot_note,
                    updated_at=excluded.updated_at
                """,
                (
                    mac,
                    host.hostname,
                    host.arch.value,
                    host.serial,
                    host.image_name,
                    host.state.value,
                    json.dumps(host.ssh_authorized_keys),
                    host.tailscale_auth_key_ref,
                    host.wifi_ssid,
                    host.extra_kargs,
                    host.secure_boot_note,
                    host.last_ip,
                    host.last_ack_at,
                    host.last_ack_verdict,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO boot_events (ts, mac, event_type, detail_json) VALUES (?, ?, ?, ?)",
                (now, mac, "host_upserted", json.dumps({"hostname": host.hostname, "arch": host.arch.value, "state": host.state.value, "image": host.image_name})),
            )
        host.mac = mac
        host.updated_at = now
        return host

    def get_host(self, mac: str) -> Optional[HostRecord]:
        norm = normalize_mac(mac)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm,)).fetchone()
        return self._row_to_host(row) if row else None

    def get_host_by_hostname(self, hostname: str) -> Optional[HostRecord]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM hosts WHERE hostname = ?", (hostname,)).fetchone()
        return self._row_to_host(row) if row else None

    def list_hosts(self) -> List[HostRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM hosts ORDER BY hostname ASC").fetchall()
        return [self._row_to_host(r) for r in rows]

    def remove_host(self, mac: str) -> bool:
        norm = normalize_mac(mac)
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM hosts WHERE mac = ?", (norm,))
            if cur.rowcount:
                conn.execute(
                    "INSERT INTO boot_events (ts, mac, event_type, detail_json) VALUES (?, ?, ?, ?)",
                    (now, norm, "host_removed", "{}"),
                )
            return cur.rowcount > 0

    def set_host_state(
        self,
        mac: str,
        state: HostState,
        *,
        image_name: Optional[str] = None,
        reason: str = "",
        last_ip: Optional[str] = None,
    ) -> HostRecord:
        norm = normalize_mac(mac)
        now = _utc_now()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm,)).fetchone()
            if not row:
                raise KeyError(f"host {norm} not found")
            new_image = image_name if image_name is not None else row["image_name"]
            new_ip = last_ip if last_ip is not None else row["last_ip"]
            if state == HostState.PXE_ONCE:
                if not new_image:
                    raise ValueError(f"cannot arm pxe_once for {norm}: no image assigned")
                img_row = conn.execute("SELECT arch FROM images WHERE name = ?", (new_image,)).fetchone()
                if img_row and img_row["arch"] != row["arch"]:
                    raise ValueError(
                        f"arch mismatch: host {norm} is {row['arch']} but image {new_image!r} is {img_row['arch']}"
                    )
            conn.execute(
                "UPDATE hosts SET state = ?, image_name = ?, last_ip = ?, updated_at = ? WHERE mac = ?",
                (state.value, new_image, new_ip, now, norm),
            )
            conn.execute(
                "INSERT INTO boot_events (ts, mac, event_type, detail_json) VALUES (?, ?, ?, ?)",
                (
                    now,
                    norm,
                    "state_change",
                    json.dumps({"from": row["state"], "to": state.value, "image": new_image, "reason": reason}),
                ),
            )
            updated = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm,)).fetchone()
        return self._row_to_host(updated)

    def claim_pxe_once(
        self,
        mac: str,
        *,
        reason: str = "pxe_once script served",
        last_ip: Optional[str] = None,
    ) -> Optional[HostRecord]:
        """Atomically transition a host from pxe_once -> installing.

        Returns the updated HostRecord if this caller won the one-shot claim,
        or None if the host was no longer in pxe_once (preventing concurrent
        iPXE fetches from both booting an installer).
        """
        norm = normalize_mac(mac)
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE hosts
                SET state = ?, last_ip = COALESCE(?, last_ip), updated_at = ?
                WHERE mac = ? AND state = ?
                """,
                (HostState.INSTALLING.value, last_ip, now, norm, HostState.PXE_ONCE.value),
            )
            if cur.rowcount != 1:
                return None
            updated = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm,)).fetchone()
            conn.execute(
                "INSERT INTO boot_events (ts, mac, event_type, detail_json) VALUES (?, ?, ?, ?)",
                (
                    now,
                    norm,
                    "state_change",
                    json.dumps(
                        {
                            "from": HostState.PXE_ONCE.value,
                            "to": HostState.INSTALLING.value,
                            "image": updated["image_name"],
                            "reason": reason,
                        }
                    ),
                ),
            )
        return self._row_to_host(updated)

    def record_boot_ack(
        self,
        mac: str,
        status: str,
        *,
        kernel: str = "",
        os_name: str = "",
        detail: Optional[Dict[str, Any]] = None,
    ) -> HostRecord:
        """Process a first-boot greenboot ack: flip host to localboot on ok, failed on error."""
        norm = normalize_mac(mac)
        now = _utc_now()
        verdict = (status or "").strip().lower()
        if verdict not in ("ok", "failed"):
            raise ValueError("ack status must be 'ok' or 'failed'")
        next_state = HostState.LOCALBOOT if verdict == "ok" else HostState.FAILED
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm,)).fetchone()
            if not row:
                raise KeyError(f"host {norm} not found")
            conn.execute(
                """
                UPDATE hosts
                SET state = ?, last_ack_at = ?, last_ack_verdict = ?, updated_at = ?
                WHERE mac = ?
                """,
                (next_state.value, now, verdict, now, norm),
            )
            payload = {"status": verdict, "kernel": kernel, "os": os_name}
            if detail:
                payload.update(detail)
            conn.execute(
                "INSERT INTO boot_events (ts, mac, event_type, detail_json) VALUES (?, ?, ?, ?)",
                (now, norm, f"ack_{verdict}", json.dumps(payload)),
            )
            updated = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm,)).fetchone()
        return self._row_to_host(updated)

    def record_event(self, mac: str, event_type: str, detail: Optional[Dict[str, Any]] = None) -> None:
        now = _utc_now()
        norm = normalize_mac(mac) if mac and mac != "-" else "-"
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO boot_events (ts, mac, event_type, detail_json) VALUES (?, ?, ?, ?)",
                (now, norm, event_type, json.dumps(detail or {})),
            )

    def list_events(self, mac: Optional[str] = None, limit: int = 50) -> List[BootEvent]:
        with self._connect() as conn:
            if mac:
                norm = normalize_mac(mac)
                rows = conn.execute(
                    "SELECT * FROM boot_events WHERE mac = ? ORDER BY id DESC LIMIT ?",
                    (norm, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM boot_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [
            BootEvent(
                id=r["id"],
                ts=r["ts"],
                mac=r["mac"],
                event_type=r["event_type"],
                detail=json.loads(r["detail_json"] or "{}"),
            )
            for r in rows
        ]

    @staticmethod
    def _row_to_host(row: sqlite3.Row) -> HostRecord:
        return HostRecord(
            mac=row["mac"],
            hostname=row["hostname"],
            arch=Arch.parse(row["arch"]),
            serial=row["serial"],
            image_name=row["image_name"],
            state=HostState(row["state"]),
            ssh_authorized_keys=json.loads(row["ssh_authorized_keys_json"] or "[]"),
            tailscale_auth_key_ref=row["tailscale_auth_key_ref"],
            wifi_ssid=row["wifi_ssid"],
            extra_kargs=row["extra_kargs"],
            secure_boot_note=row["secure_boot_note"],
            last_ip=row["last_ip"],
            last_ack_at=row["last_ack_at"],
            last_ack_verdict=row["last_ack_verdict"],
            updated_at=row["updated_at"],
        )
